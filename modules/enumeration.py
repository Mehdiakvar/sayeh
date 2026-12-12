# -*- coding: utf-8 -*-
"""فاز ۱ — شکار اطلاعات: کاربران (۶ بردار)، افزونه‌ها و قالب‌ها (جاروی مخزن + غیرفعال)"""
import asyncio
import re
from urllib.parse import quote

from core.config import load_data, SECURITY_PLUGINS
from core.utils import rand_suffix


def _login_error(text):
    m = re.search(r'<div id="login_error"[^>]*>(.*?)</div>', text, re.S)
    if not m:
        return ""
    from core.utils import strip_tags
    return strip_tags(m.group(1))[:160]


async def run(engine, ctx, cfg, log):
    log("")
    log("── فاز ۱: شکار اطلاعات ──────────────────────────────────")
    findings = ctx["findings"]

    # ================================================================
    # ۱) کاربران — شش بردار
    # ================================================================
    users = {}  # name -> set(sources)

    def add_user(name, source):
        if not name or len(name) > 60:
            return
        users.setdefault(name, set()).add(source)

    # بردار ۱: ?author=N
    author_blocked = False
    for n in range(1, cfg["author_scan_limit"] + 1):
        r = await engine.get(f"/?author={n}")
        found = False
        if r.status in (301, 302):
            m = re.search(r"/author/([^/?&#]+)/?", r.location)
            if m:
                add_user(m.group(1), "?author=N")
                found = True
        elif r.status == 200:
            m = re.search(r"/author/([^/\"'?#]+)/", r.text)
            if m:
                add_user(m.group(1), "آرشیو نویسنده")
                found = True
        if n == 1 and not found and r.status in (403, 404):
            author_blocked = True
            break
        if r.status == 0:
            break

    # بردار ۲: REST API
    rest_status = None
    r = await engine.get("/wp-json/wp/v2/users?per_page=100")
    rest_status = r.status
    if r.status == 200:
        try:
            data = r.json()
            for u in (data if isinstance(data, list) else []):
                add_user(u.get("slug") or u.get("name"), "REST API")
        except Exception:
            pass

    # بردار ۳: فید RSS
    r = await engine.get("/feed/")
    for m in re.finditer(r"<dc:creator>(?:<!\[CDATA\[)?([^]<]+)", r.text):
        add_user(m.group(1).strip(), "فید RSS")

    # بردار ۴: oEmbed
    r = await engine.get("/wp-json/oembed/1.0/embed?url=" + quote(engine.base + "/", safe=""))
    if r.status == 200:
        try:
            name = r.json().get("author_name")
            if name:
                add_user(name, "oEmbed")
        except Exception:
            pass

    # بردار ۵: نقشه سایت کاربران
    r = await engine.get("/wp-sitemap-users.xml")
    if r.status == 200:
        for m in re.finditer(r"/author/([^/<]+)/", r.text):
            add_user(m.group(1), "sitemap")

    # بردار ۶: پیام خطای ورود (تفکیک نام کاربری)
    diff_open = False
    if cfg["login_tests"]:
        canary = "sayeh-" + rand_suffix(4)
        base_r = await engine.post_login(canary, "x~" + rand_suffix(3))
        base_err = _login_error(base_r.text)
        if base_err:
            candidates = ["admin", "administrator", "manager", "modir", "info",
                          "editor", "test", "demo", "wordpress", "wp"]
            domain_base = ctx["domain"].split(".")[0].replace("-", "")
            if domain_base:
                candidates.insert(0, domain_base)
            for c in candidates[:13]:
                rr = await engine.post_login(c, "x~" + rand_suffix(3))
                err = _login_error(rr.text)
                if err and err != base_err:
                    add_user(c, "پیام خطای ورود")
                    diff_open = True

    ctx["users"] = [{"name": n, "sources": sorted(s)} for n, s in users.items()]
    ctx["rest_users_status"] = rest_status
    ctx["author_scan_blocked"] = author_blocked
    ctx["login_diff_open"] = diff_open

    if users:
        src_summary = sorted({s for srcs in users.values() for s in srcs})
        sev = "HIGH" if len(src_summary) >= 3 else "MEDIUM"
        findings.add(
            fid="users-enum", title=f"شناسایی نام کاربری از {len(src_summary)} بردار ممکن است",
            severity=sev, category="افشای اطلاعات",
            description="نیمی از رمزِ بروت‌فورس، دانستن نام کاربری است. مهاجم حالا دقیقاً می‌داند کدام نام‌ها واقعی‌اند و لیست رمز را متمرکز می‌کند.",
            evidence="نام‌های کشف‌شده:\n" + "\n".join(
                f"  {u['name']}  ←  {'، '.join(u['sources'])}" for u in ctx["users"][:12]),
            source="enumeration",
            fix="افزونه‌ای نصب کنید که همه بردارها را ببندد (مثلاً محدودسازی REST و بستن author scan با فیلتر rewrite در .htaccess):\n"
                "RewriteCond %{QUERY_STRING} author=\\d [NC]\nRewriteRule ^ - [F,L]\n"
                "و در تنظیمات افزونه امنیتی، گزینه «Disable user enumeration» را فعال کنید.")
        log(f"[!] نام‌های کاربری لو رفت: {', '.join(list(users)[:8])}")
    else:
        log("[+] هیچ نام کاربری‌ای از بردارهای بیرونی لو نرفت")

    # ================================================================
    # ۲) افزونه‌ها — غیرفعال (از HTML) + فعال (جاروی مخزن)
    # ================================================================
    pages = ["/", "/feed/", "/wp-login.php"]
    passive_html = ""
    for p in pages:
        r = await engine.get(p)
        if r.status == 200:
            passive_html += r.text[:200000]

    passive_plugins = set(re.findall(r"/wp-content/(?:mu-)?plugins/([a-z0-9\-_]+)/", passive_html, re.I))
    passive_themes = set(re.findall(r"/wp-content/themes/([a-z0-9\-_]+)/", passive_html, re.I))
    log(f"[i] از HTML: {len(passive_plugins)} افزونه و {len(passive_themes)} قالب دیده شد")

    # اسلاگ‌های محبوب مخزن
    slugs = load_data("plugins_popular.json") or []
    if cfg.get("full_plugins"):
        fetched = await _fetch_more_slugs(engine, log)
        slugs = list(dict.fromkeys(slugs + fetched))
        log(f"[i] حالت کامل: {len(slugs)} اسلاگ برای جارو")

    # کالیبراسیون پاسخ ۴۰۴ (ضد هاست‌های دروغینِ ۲۰۰)
    calib = await engine.get(f"/wp-content/plugins/sayeh-calib-{rand_suffix(4)}/readme.txt")
    calib_status = calib.status

    plugins = {}
    sem_done = 0
    total = len(slugs)

    async def probe_plugin(slug):
        nonlocal sem_done
        r = await engine.get(f"/wp-content/plugins/{slug}/readme.txt")
        hit = None
        if r.status == 200 and "stable tag" in r.text.lower():
            m = re.search(r"Stable tag:\s*([0-9a-zA-Z.\-]+)", r.text, re.I)
            hit = {"slug": slug, "version": m.group(1) if m else "?", "source": "readme.txt"}
        elif cfg["plugin_dir_fallback"] and slug not in passive_plugins:
            rd = await engine.get(f"/wp-content/plugins/{slug}/")
            if rd.status not in (calib_status, 0) and rd.status in (200, 301, 302, 403):
                hit = {"slug": slug, "version": None, "source": "فقط وجود پوشه"}
        if hit:
            plugins[slug] = hit
            log(f"    [+] افزونه: {slug}" + (f" نسخه {hit['version']}" if hit["version"] else ""))
        sem_done += 1
        if sem_done % 100 == 0:
            log(f"    … {sem_done}/{total} افزونه بررسی شد")

    tasks = [probe_plugin(s) for s in slugs]
    if tasks:
        await asyncio.gather(*tasks)

    # افزودن افزونه‌های غیرفعال کشف‌شده
    for slug in passive_plugins:
        if slug not in plugins:
            plugins[slug] = {"slug": slug, "version": None, "source": "HTML (غیرفعال)"}

    # نسخه‌های پلاگین‌های غیرفعال از ?ver=
    for slug, p in plugins.items():
        if p["version"] is None:
            m = re.search(rf"/wp-content/plugins/{re.escape(slug)}/[^\"']+\?ver=([0-9.]+)", passive_html)
            if m:
                p["version"] = m.group(1)
                p["source"] += " + نسخه از ?ver="

    ctx["plugins"] = sorted(plugins.values(), key=lambda x: x["slug"])
    log(f"[i] جمع افزونه‌های قابل مشاهده: {len(ctx['plugins'])}")

    # افزونه‌های خارج از مخزن (nulled/premium)
    repo_slugs = set(slugs)
    offrepo = [p["slug"] for p in ctx["plugins"] if p["slug"] not in repo_slugs]
    if offrepo:
        findings.add(
            fid="plugins-offrepo", title="افزونه خارج از مخزن رسمی دیده شد",
            severity="MEDIUM", category="اعتماد زنجیره",
            description="افزونه‌ای که در مخزن wordpress.org نیست (premium/nulled/سفارشی). نسخه‌های نال‌شده منبع رایج بکدور و نرخ بالای آلودگی‌اند و CVE رسمی هم ندارند که بتوانید رصدشان کنید.",
            evidence="اسلاگ‌ها: " + ", ".join(offrepo[:15]), source="enumeration",
            fix="در پروژه‌های مشتری فقط افزونه خریداری‌شده از سازنده یا مخزن رسمی. اگر نال لازم است، هرگز؛ جایگزین متن‌باز پیدا کنید.")

    # افزونه‌های امنیتی — مهاجم انتظار لاک‌اوت دارد
    sec_found = [p["slug"] for p in ctx["plugins"] if p["slug"] in SECURITY_PLUGINS]
    ctx["security_plugins"] = sec_found
    if sec_found:
        findings.add(
            fid="sec-plugin-present", title="افزونه امنیتی نصب است: " + ", ".join(sec_found),
            severity="INFO", category="دفاع",
            description="ابزار با این فاز به مهاجم گفته سایت محافظ دارد؛ مهاجم تاکتیک را تغییر می‌دهد (کندتر، از IPهای مختلف). مطمئن شوید قفل ورود و فایروال افزونه فعال باشد.",
            evidence=", ".join(sec_found), source="enumeration",
            fix="تنظیمات لاک‌اوت و ۲FA ورود افزونه امنیتی را فعال و سخت‌گیرانه تنظیم کنید.")

    # ================================================================
    # ۳) قالب‌ها
    # ================================================================
    theme_slugs = sorted(passive_themes | set(load_data("themes_popular.json") or []))
    themes = {}

    async def probe_theme(slug):
        r = await engine.get(f"/wp-content/themes/{slug}/style.css")
        if r.status == 200 and "theme name" in r.text.lower():
            m = re.search(r"Version:\s*([0-9.]+)", r.text, re.I)
            themes[slug] = {"slug": slug, "version": m.group(1) if m else None, "source": "style.css"}

    await asyncio.gather(*(probe_theme(s) for s in theme_slugs))
    for slug in passive_themes:
        if slug not in themes:
            themes[slug] = {"slug": slug, "version": None, "source": "HTML"}
    ctx["themes"] = sorted(themes.values(), key=lambda x: x["slug"])
    log(f"[i] قالب‌های قابل مشاهده: {', '.join(t['slug'] for t in ctx['themes']) or 'هیچ'}")

    log("[i] فاز ۱ کامل شد.")


async def _fetch_more_slugs(engine, log, max_pages=30):
    """حالت --full: اسلاگ‌های پرکاربرد مخزن از API رسمی"""
    out = []
    try:
        import httpx
        async with httpx.AsyncClient(timeout=10) as c:
            for page in range(1, max_pages + 1):
                r = await c.get(
                    "https://api.wordpress.org/plugins/info/1.2/",
                    params={"action": "query_plugins", "request[per_page]": 100,
                            "request[browse]": "active", "request[page]": page})
                data = r.json()
                plugins = data.get("plugins", [])
                if not plugins:
                    break
                out.extend(p["slug"] for p in plugins if p.get("slug"))
    except Exception as e:
        log(f"[-] دریافت اسلاگ‌های مخزن ممکن نشد ({type(e).__name__}) — ادامه با لیست داخلی")
    return out
