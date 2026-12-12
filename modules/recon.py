# -*- coding: utf-8 -*-
"""فاز ۰ — شناسایی محیط: وردپرس؟ نسخه؟ WAF؟ استک؟ staging؟ پنل هاست؟"""
import asyncio
import re
import socket
import ssl
from urllib.parse import urlparse

from core.config import KNOWN_LATEST_WP
from core.utils import is_ip, rand_suffix, wp_version_tuple


def _extract_generator_version(text):
    m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"<generator>https://wordpress\.org/\?v=([0-9.]+)</generator>", text)
    if m:
        return m.group(1)
    return None


async def run(engine, ctx, cfg, log):
    log("")
    log("── فاز ۰: شناسایی محیط ──────────────────────────────────")

    # --- صفحه اصلی + دنبال‌کردن تغییر مسیر دامنه (حداکثر ۳ گام)
    r = await engine.get("/", follow=False)
    for _ in range(3):
        if r.status in (301, 302, 307, 308) and r.location:
            new = r.location
            if new.startswith("/"):
                break
            origin = f"{urlparse(new).scheme}://{urlparse(new).netloc}"
            if origin != engine.base and origin.startswith("http"):
                log(f"[i] دامنه به {origin} تغییر مسیر می‌دهد — ادامه با مقصد نهایی")
                engine.base = origin
                ctx["base"] = origin
            r = await engine.get("/", follow=False)
        else:
            break
    homepage = r

    ctx["headers"] = {k.lower(): v for k, v in homepage.headers.items()}
    server = ctx["headers"].get("server", "")
    xpowered = ctx["headers"].get("x-powered-by", "")
    ctx["server"], ctx["php_version"] = server, ""
    if xpowered and "php" in xpowered.lower():
        m = re.search(r"PHP/([0-9.]+)", xpowered, re.I)
        ctx["php_version"] = m.group(1) if m else xpowered

    if server:
        ctx["findings"].add(
            fid="server-version", title="افشای نوع/نسخه وب‌سرور",
            severity="LOW", category="زیرساخت",
            description=f"هدر Server مقدار «{server}» را لو می‌دهد. مهاجم با این اطلاعات حملات مختص وب‌سرور را کوتاه‌لیست می‌کند.",
            evidence=f"Server: {server}", source="recon",
            fix="در nginx: server_tokens off؛ در Apache/LiteSpeed: ServerTokens Prod و ServerSignature Off")
    if ctx["php_version"]:
        ctx["findings"].add(
            fid="php-version", title="افشای نسخه PHP",
            severity="LOW", category="زیرساخت",
            description=f"هدر X-Powered-By نسخه PHP ({ctx['php_version']}) را لو می‌دهد.",
            evidence=f"X-Powered-By: {xpowered}", source="recon",
            fix="در php.ini: expose_php = Off")

    # --- تشخیص WAF / CDN
    waf = None
    h = ctx["headers"]
    if "cf-ray" in h or "cloudflare" in server.lower():
        waf = "Cloudflare"
    elif "sucuri" in str(h).lower() or "sucuri" in server.lower():
        waf = "Sucuri"
    elif "x-cdn" in h or ("cloudfront" in server.lower()):
        waf = "CDN"
    elif h.get("x-litespeed-cache"):
        waf = "LiteSpeed (سرور)"
    elif "mod_security" in homepage.text[:2000].lower():
        waf = "ModSecurity"
    ctx["waf"] = waf
    if waf:
        ctx["findings"].add(
            fid="waf-detected", title=f"سد امنیتی/WAF فعال: {waf}",
            severity="INFO", category="زیرساخت",
            description="مهاجم متوجه وجود سد امنیتی می‌شود و تاکتیکش را کندتر و پنهان‌تر می‌چیند؛ همچنین احتمال شناسایی و مسدود شدن IP اسکنر وجود دارد.",
            evidence=f"نشانه‌های {waf} در هدرها", source="recon",
            fix="ندارد — نکته مثبت است؛ فقط مطمئن شوید قواعدش به‌روز است")

    # --- آیا وردپرس است؟
    signals = 0
    wp_login = await engine.get("/wp-login.php")
    if wp_login.status == 200 and ("wp-submit" in wp_login.text or "user_login" in wp_login.text):
        signals += 1
        ctx["wp_login_ok"] = True
    wp_inc = await engine.get("/wp-includes/js/jquery/jquery.min.js")
    if wp_inc.status == 200:
        signals += 1
    gen_ver = _extract_generator_version(homepage.text)
    if gen_ver or "wp-content" in homepage.text or "wp-json" in homepage.text:
        signals += 1
    readme = await engine.get("/readme.html")
    readme_ver = None
    if readme.status == 200:
        m = re.search(r"Version ([0-9.]+)", readme.text)
        if m:
            readme_ver = m.group(1)
            signals += 1
    ctx["is_wp"] = signals >= 2

    if not ctx["is_wp"]:
        log("[-] این سایت با اطمینان کافی وردپرس تشخیص داده نشد — اسکن متوقف شد.")
        return
    log(f"[+] وردپرس تشخیص داده شد ({signals} نشانه)")

    # --- نسخه هسته
    wp_version = readme_ver or gen_ver
    src = "readme.html" if readme_ver else ("generator" if gen_ver else "")
    if not wp_version:
        m = re.search(r"/wp-includes/[^\"']+\?ver=([0-9]+\.[0-9.]+)", homepage.text)
        if m:
            wp_version, src = m.group(1), "?ver= در HTML"
    ctx["wp_version"], ctx["wp_version_source"] = wp_version, src
    if wp_version:
        log(f"[+] نسخه هسته: {wp_version} (از {src})")

    # آخرین نسخه رسمی (تلاش آنلاین، در صورت شکست مقدار ذخیره)
    latest = KNOWN_LATEST_WP
    try:
        import httpx
        rr = await httpx.AsyncClient(timeout=6).get(
            "https://api.wordpress.org/core/version-check/1.7/")
        offers = rr.json().get("offers", [])
        if offers:
            latest = offers[0].get("current", latest)
    except Exception:
        pass
    ctx["latest_wp"] = latest

    if readme.status == 200:
        ctx["findings"].add(
            fid="readme-exposed", title="فایل readme.html در دسترس است",
            severity="LOW", category="افشای اطلاعات",
            description="شماره نسخه وردپرس را افشا می‌کند؛ مهاجم را از حدس زدن بی‌نیاز می‌کند.",
            evidence=f"https://{ctx['domain']}/readme.html → نسخه {readme_ver or 'نامشخص'}",
            source="recon",
            fix="فایل readme.html را از ریشه هاست حذف کنید (بعد از هر بروزرسانی دوباره می‌آید؛ با دستور cron حذفش کنید).")

    if wp_version and latest and wp_version_tuple(wp_version) < wp_version_tuple(latest):
        ctx["findings"].add(
            fid="wp-old-core", title=f"نسخه هسته قدیمی است ({wp_version} < {latest})",
            severity="HIGH", category="هسته",
            description="نسخه هسته پشت آخرین نسخه رسمی است؛ هر CVE منتشرشده برای نسخه‌های میانی، مستقیماً در سایت شما قابل استفاده است.",
            evidence=f"نسخه سایت: {wp_version} ({src}) | آخرین نسخه: {latest}", source="recon",
            fix="بروزرسانی هسته از پیشخوان → بروزرسانی‌ها. قبل از تحویل حتماً انجام شود.")

    # --- robots.txt (اطلاعات مهاجم)
    robots = await engine.get("/robots.txt")
    if robots.status == 200:
        disallows = re.findall(r"Disallow:\s*(\S+)", robots.text, re.I)
        ctx["robots_disallow"] = disallows
        interesting = [d for d in disallows if any(x in d for x in ("admin", "backup", "private", "test", "dev", "old"))]
        if interesting:
            ctx["findings"].add(
                fid="robots-hint", title="robots.txt مسیرهای حساس را لو می‌دهد",
                severity="LOW", category="افشای اطلاعات",
                description="فایل robots.txt فهرستی از مسیرهای «ممنوع» را به مهاجم نشان می‌دهد؛ این فایل قراردادی است نه محافظ.",
                evidence="\n".join(interesting[:6]), source="recon",
                fix="مسیرهای واقعاً حساس را از robots حذف و با احراز هویت/دسترسی IP محافظت کنید.")

    # --- سایت‌های موازی (staging) با سابدامین — فقط DNS بعد HTTP
    staging_hosts = []
    if not is_ip(ctx["domain"]):
        async def resolve(host):
            try:
                return await asyncio.to_thread(socket.gethostbyname, host)
            except socket.gaierror:
                return None

        rand_host = f"sayeh-rand-{rand_suffix(4)}.{ctx['domain']}"
        wildcard_ip = await resolve(rand_host)
        subs = ["staging", "dev", "test", "old", "new", "demo", "beta", "backup", "v2"]
        for s in subs:
            ip = await resolve(f"{s}.{ctx['domain']}")
            if ip and ip != wildcard_ip:
                for scheme in ("https", "http"):
                    try:
                        rr = await engine.get(f"{scheme}://{s}.{ctx['domain']}/", timeout=8)
                        if 0 < rr.status < 500 and ("<html" in rr.text.lower() or rr.status == 200):
                            staging_hosts.append({"host": f"{s}.{ctx['domain']}", "status": rr.status})
                            break
                    except Exception:
                        continue
    ctx["staging_hosts"] = staging_hosts

    # --- مسیرهای staging داخل خود دامنه
    staging_paths = []
    for p in ["staging", "backup", "backups", "old", "old-site", "new", "demo", "test", "dev", "beta"]:
        rr = await engine.get(f"/{p}/")
        if rr.status == 200 and "<html" in rr.text.lower() and len(rr.text) > 300:
            wl = await engine.get(f"/{p}/wp-login.php")
            if wl.status == 200 and "wp-submit" in wl.text:
                staging_paths.append(f"/{p}/")
    ctx["staging_paths"] = staging_paths

    if staging_hosts or staging_paths:
        found = ", ".join([s["host"] for s in staging_hosts] + staging_paths)
        ctx["findings"].add(
            fid="staging-found", title=f"نسخه موازی/توسعه‌ای سایت پیدا شد: {found}",
            severity="HIGH", category="سطح حمله",
            description="کپی‌های staging/دمو معمولاً بروزرسانی نمی‌شوند، افزونه قدیمی دارند و اغلب بدون محافظت‌اند؛ بهترین نقطه ورود مهاجم همین‌ها هستند.",
            evidence=found, source="recon",
            fix="قبل از تحویل: حذف کامل، یا محافظت با رمز (پوشه‌ی protected در cPanel / Basic Auth در nginx) + بروز نگه‌داشتن.")

    # --- پنل‌های هاست
    panels = []
    for port, scheme, name in [(2082, "http", "cPanel"), (2083, "https", "cPanel"),
                               (2087, "https", "WHM"), (2222, "http", "DirectAdmin"),
                               (8443, "https", "Plesk")]:
        try:
            rr = await engine.get(f"{scheme}://{ctx['domain']}:{port}/", timeout=6)
            if 0 < rr.status < 500:
                panels.append({"name": name, "url": f"{scheme}://{ctx['domain']}:{port}/", "status": rr.status})
        except Exception:
            continue
    ctx["panels"] = panels
    if panels:
        ctx["findings"].add(
            fid="panel-exposed", title="درگاه پنل هاست روی دامنه باز است",
            severity="MEDIUM", category="سطح حمله",
            description="پنل هاست (cPanel/DirectAdmin و...) یکی از اهداف اصلی مهاجم است؛ با رمز ضعیف یا نشت اعتبارنامه، کل سایت تسلیم می‌شود. phpMyAdmin در همین پنل یعنی ریست‌شدن رمز ادمین وردپرس.",
            evidence="\n".join([f"{p['name']}: {p['url']} ({p['status']})" for p in panels]), source="recon",
            fix="دسترسی پنل را با فایروال به IP خودتان محدود کنید، ورود دومرحله‌ای پنل را فعال کنید و در صورت نیاز پورت را تغییر دهید.")

    # --- وضعیت TLS
    if engine.base.startswith("https://"):
        try:
            def tls_check():
                ctxs = ssl.create_default_context()
                with socket.create_connection((ctx["domain"], 443), timeout=8) as sock:
                    with ctxs.wrap_socket(sock, server_hostname=ctx["domain"]) as tls:
                        cert = tls.getpeercert()
                        import datetime
                        not_after = cert.get("notAfter")
                        exp = None
                        if not_after:
                            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        return tls.version(), exp

            ver, expiry = await asyncio.to_thread(tls_check)
            ctx["tls"] = {"protocol": ver}
            if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                ctx["findings"].add(
                    fid="tls-weak", title=f"پروتکل رمزنگاری قدیمی: {ver}",
                    severity="MEDIUM", category="زیرساخت",
                    description="پروتکل TLS قدیمی در برابر حملات downgrade آسیب‌پذیر است.",
                    evidence=ver, source="recon",
                    fix="در تنظیمات وب‌سرور فقط TLS 1.2 و 1.3 را مجاز کنید.")
            if expiry:
                import datetime
                days = (expiry - datetime.datetime.utcnow()).days
                ctx["tls"]["days_left"] = days
                if days < 15:
                    ctx["findings"].add(
                        fid="tls-expiring", title=f"گواهی SSL تا {days} روز دیگر منقضی می‌شود",
                        severity="MEDIUM", category="زیرساخت",
                        description="بعد از انقضا مرورگرها هشدار می‌دهند و اعتماد مشتری از بین می‌رود؛ مهاجم هم می‌تواند از شرایط سردرگمی استفاده کند.",
                        evidence=f"انقضا: {expiry}", source="recon",
                        fix="گواهی را تمدید کنید (Let's Encrypt با تمدید خودکار).")
        except Exception:
            ctx["tls"] = {"protocol": "بررسی نشد"}

    log("[i] فاز ۰ کامل شد.")
