# -*- coding: utf-8 -*-
"""تولید گزارش HTML فارسی RTL — خروجی نهایی سایه"""
import html as _html

from core.findings import SEVERITY_FA, STATUS_FA


def _e(s):
    return _html.escape(str(s or ""), quote=False)


def _nl2br(s):
    return _e(s).replace("\n", "<br>")


_CSS = """
:root{--ink:#1e293b;--mut:#64748b;--line:#e2e8f0;--bg:#f8fafc;
--crit:#dc2626;--high:#ea580c;--med:#d97706;--low:#2563eb;--info:#64748b;
--ok:#16a34a;}
*{box-sizing:border-box}
body{font-family:Vazirmatn,Tahoma,'Iranian Sans',sans-serif;background:var(--bg);
color:var(--ink);margin:0;direction:rtl;line-height:1.9;font-size:14px}
.wrap{max-width:980px;margin:0 auto;padding:24px 16px 60px}
header.hero{background:linear-gradient(135deg,#0f172a,#1e3a5f);color:#fff;
border-radius:16px;padding:28px 26px;margin-bottom:22px}
header.hero h1{margin:0 0 6px;font-size:22px}
header.hero .sub{color:#cbd5e1;font-size:13px}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.meta span{background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.18);
padding:3px 12px;border-radius:99px;font-size:12px}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;
padding:20px 22px;margin-bottom:18px}
h2{font-size:17px;margin:0 0 14px;padding-right:12px;border-right:4px solid #1e3a5f}
h3{font-size:15px;margin:16px 0 8px}
.verdict{border-radius:14px;padding:18px 20px;margin-bottom:18px;font-size:15px;font-weight:600}
.verdict.bad{background:#fef2f2;border:1px solid #fecaca;color:#991b1b}
.verdict.warn{background:#fffbeb;border:1px solid #fde68a;color:#92400e}
.verdict.good{background:#f0fdf4;border:1px solid #bbf7d0;color:#166534}
.toprow{display:flex;gap:16px;flex-wrap:wrap;align-items:stretch}
.score-box{flex:0 0 190px;text-align:center;background:#fff;border:1px solid var(--line);
border-radius:14px;padding:16px}
.ring{width:110px;height:110px;border-radius:50%;margin:0 auto 8px;display:flex;
align-items:center;justify-content:center;font-size:26px;font-weight:800}
.counts{flex:1;display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}
.count{border-radius:10px;padding:10px 14px;color:#fff;font-weight:600;font-size:13px}
.count small{display:block;font-weight:400;opacity:.9;font-size:11px}
.c-CRITICAL{background:var(--crit)}.c-HIGH{background:var(--high)}
.c-MEDIUM{background:var(--med)}.c-LOW{background:var(--low)}.c-INFO{background:var(--info)}
.path{border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:12px;background:#fff}
.path .head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.path .head b{font-size:14px}
.badge{padding:2px 14px;border-radius:99px;font-size:12px;font-weight:700;color:#fff;white-space:nowrap}
.b-VERIFIED{background:var(--crit)}.b-FEASIBLE{background:var(--high)}
.b-BLOCKED{background:var(--ok)}.b-NA{background:var(--info)}
.chain{margin:10px 0;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.step{background:#f1f5f9;border:1px solid var(--line);border-radius:8px;
padding:3px 10px;font-size:12px}
.arrow{color:var(--mut);font-size:12px}
.path .rec{background:#f0fdf4;border:1px dashed #86efac;border-radius:8px;
padding:8px 12px;font-size:13px;margin-top:8px}
.path .det{font-size:12px;color:var(--mut);margin-top:6px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:right;vertical-align:top}
th{background:#f1f5f9;font-size:12px}
tr:nth-child(even) td{background:#fafbfc}
details.finding{border:1px solid var(--line);border-radius:10px;margin-bottom:8px;
background:#fff;overflow:hidden}
details.finding summary{cursor:pointer;padding:10px 14px;font-weight:600;
display:flex;align-items:center;gap:10px;flex-wrap:wrap;list-style:none}
details.finding summary::-webkit-details-marker{display:none}
details.finding .body{padding:4px 16px 14px;border-top:1px solid var(--line)}
.sev{width:10px;height:10px;border-radius:50%;display:inline-block}
.s-CRITICAL{background:var(--crit)}.s-HIGH{background:var(--high)}
.s-MEDIUM{background:var(--med)}.s-LOW{background:var(--low)}.s-INFO{background:var(--info)}
.evidence{background:#0f172a;color:#a5f3fc;border-radius:8px;padding:10px 14px;
font-family:monospace;font-size:12px;direction:ltr;text-align:left;white-space:pre-wrap;
word-break:break-all;margin:8px 0}
.fix{background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:10px 14px;font-size:13px}
.fix b{color:#1d4ed8}
.cve a{color:#1d4ed8;font-family:monospace;direction:ltr;display:inline-block}
footer{color:var(--mut);font-size:12px;text-align:center;margin-top:26px}
.pledge{background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;border-radius:10px;
padding:10px 16px;font-size:13px;margin-top:14px}
.partial{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:10px;
padding:10px 16px;font-size:13px;margin-bottom:16px}
ul.clean{margin:6px 0;padding-right:20px}
@media print{.card,.path{break-inside:avoid}}
"""


def _score_ring(score):
    color = "#dc2626" if score < 40 else ("#ea580c" if score < 70 else "#16a34a")
    return (f'<div class="ring" style="background:conic-gradient({color} {score * 3.6}deg,'
            f'#e2e8f0 0deg)"><span style="background:#fff;width:84px;height:84px;border-radius:50%;'
            f'display:flex;align-items:center;justify-content:center;color:{color}">{score}</span></div>')


def _badge(status):
    cls = {"VERIFIED": "b-VERIFIED", "FEASIBLE": "b-FEASIBLE",
           "BLOCKED": "b-BLOCKED", "N-A": "b-NA"}.get(status, "b-NA")
    return f'<span class="badge {cls}">{STATUS_FA.get(status, status)}</span>'


def render_report(ctx, paths, verdict, score):
    meta = ctx["scan_meta"]
    counts = ctx["findings"].counts()
    n_paths_v = sum(1 for p in paths if p.status == "VERIFIED")
    n_paths_f = sum(1 for p in paths if p.status == "FEASIBLE")

    v_cls = "bad" if n_paths_v else ("warn" if n_paths_f else "good")

    parts = []
    parts.append(f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>گزارش امنیتی سایه — {_e(ctx['domain'])}</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css">
<style>{_CSS}</style>
</head>
<body><div class="wrap">

<header class="hero">
<h1>گزارش ممیزی امنیتی «سایه»</h1>
<div class="sub">شبیه‌سازی مهاجم سیاه‌جعبه — آیا می‌شود به پیشخوان وردپرس رسید؟</div>
<div class="meta">
<span>هدف: {_e(ctx['domain'])}</span>
<span>تاریخ: {_e(meta.get('jalali_date'))}</span>
<span>حالت: {_e(meta.get('mode'))}</span>
<span>مدت اسکن: {meta.get('duration', 0)} ثانیه</span>
<span>تعداد درخواست: {meta.get('requests', 0)}</span>
</div>
</header>""")

    if meta.get("partial"):
        parts.append(f'<div class="partial">این اسکن ناتمام است و گزارش «بخشی» است — علت: '
                     f'{_e(meta.get("partial_reason"))}. یافته‌های ثبت‌شده معتبرند ولی فازهای بعدی اجرا نشدند.</div>')

    # ---------- حکم و امتیاز
    parts.append(f'<div class="verdict {v_cls}">حکم نهایی: {verdict}</div>')
    parts.append(f"""
<div class="toprow">
<div class="score-box">{_score_ring(score)}<div>امتیاز امنیت از ۱۰۰</div></div>
<div class="counts">
<div class="count c-CRITICAL"><small>بحرانی</small>{counts['CRITICAL']}</div>
<div class="count c-HIGH"><small>بالا</small>{counts['HIGH']}</div>
<div class="count c-MEDIUM"><small>متوسط</small>{counts['MEDIUM']}</div>
<div class="count c-LOW"><small>کم</small>{counts['LOW']}</div>
<div class="count c-INFO"><small>اطلاعاتی</small>{counts['INFO']}</div>
</div>
</div>""")

    # ---------- مسیرهای حمله
    parts.append('<div class="card"><h2>نقشه مسیرهای حمله به پیشخوان</h2>')
    for p in paths:
        steps = ""
        for i, s in enumerate(p.chain):
            if i:
                steps += '<span class="arrow">◄</span>'
            steps += f'<span class="step">{i + 1}. {_e(s)}</span>'
        parts.append(f"""
<div class="path">
<div class="head"><b>{_e(p.pid)} — {_e(p.name)}</b>{_badge(p.status)}</div>
<div style="font-size:13px;margin-top:6px">{_e(p.description)}</div>
<div class="chain">{steps}</div>
<div class="rec"><b>اصلاح:</b> {_nl2br(p.recommendation)}</div>
{f'<div class="det">{_nl2br(p.details)}</div>' if p.details else ''}
</div>""")
    parts.append("</div>")

    # ---------- یافته‌ها
    parts.append('<div class="card"><h2>یافته‌های امنیتی (به ترتیب شدت)</h2>')
    if not ctx["findings"].items:
        parts.append("<p>هیچ یافته‌ای ثبت نشد.</p>")
    for f in ctx["findings"].sorted():
        cves = ""
        if f.cve:
            cves = '<div class="cve">مرجع: ' + "، ".join(
                f'<a href="https://nvd.nist.gov/vuln/detail/{_e(c)}">{_e(c)}</a>' for c in f.cve) + "</div>"
        parts.append(f"""
<details class="finding">
<summary><span class="sev s-{f.severity}"></span>
[{SEVERITY_FA[f.severity]}] {_e(f.title)}
<span style="color:var(--mut);font-size:12px;font-weight:400">{_e(f.category)}</span></summary>
<div class="body">
<p>{_nl2br(f.description)}</p>
{f'<div class="evidence">{_e(f.evidence)}</div>' if f.evidence else ''}
{cves}
<div class="fix"><b>راهکار اصلاح:</b><br>{_nl2br(f.fix)}</div>
</div>
</details>""")
    parts.append("</div>")

    # ---------- جزئیات فازها
    parts.append('<div class="card"><h2>جزئیات جمع‌آوری اطلاعات</h2>')

    parts.append("<h3>نسخه‌ها و زیرساخت</h3><table>")
    parts.append(f"<tr><th>مورد</th><th>مقدار</th></tr>")
    rows = [
        ("نسخه هسته وردپرس", f"{ctx.get('wp_version') or 'نامشخص'}"
         + (f" (از {ctx.get('wp_version_source')})" if ctx.get("wp_version_source") else "")),
        ("آخرین نسخه رسمی", ctx.get("latest_wp") or "-"),
        ("وب‌سرور", ctx.get("server") or "نامشخص"),
        ("نسخه PHP (لو رفته)", ctx.get("php_version") or "-"),
        ("WAF/CDN", ctx.get("waf") or "مشاهده نشد"),
        ("TLS", (ctx.get("tls") or {}).get("protocol") or "-"),
        ("هدرهای امنیتی غایب", "، ".join(ctx.get("headers_missing", [])) or "هیچ"),
    ]
    for k, v in rows:
        parts.append(f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>")
    parts.append("</table>")

    users = ctx.get("users", [])
    parts.append("<h3>کاربران کشف‌شده از بیرون</h3>")
    if users:
        parts.append("<table><tr><th>نام کاربری</th><th>بردارهای افشا</th></tr>")
        for u in users:
            parts.append(f"<tr><td>{_e(u['name'])}</td><td>{_e('، '.join(u['sources']))}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p>هیچ نام کاربری از بردارهای بیرونی (author، REST، فید، oEmbed، sitemap، پیام خطای ورود) لو نرفت.</p>")

    parts.append("<h3>وضعیت دروازه‌های ورود</h3><table><tr><th>گزینه</th><th>وضعیت</th></tr>")
    xr = ctx.get("xmlrpc", {})
    lk = ctx.get("lockout", {})
    br = ctx.get("brute", {})
    gate_rows = [
        ("wp-login.php", "در دسترس" if ctx.get("wp_login_ok") else "بسته/محافظت‌شده"),
        ("xmlrpc.php", ("فعال" + (" — multicall اثبات‌شده" if xr.get("multicall_confirmed") else ""))
         if xr.get("enabled") else "بسته"),
        ("قفل تلاش ورود (لاک‌اوت)",
         (f"فعال (واکنش بعد از {lk.get('after')} تلاش)" if lk.get("detected")
          else ("غیرفعال" if lk.get("probed") else "آزمایش نشد"))),
        ("ثبت‌نام کاربر", "باز است" if ctx.get("registration_open") else "بسته"),
        ("افشای نام کاربری با پیام خطای ورود", "ممکن" if ctx.get("login_diff_open") else "نه"),
        ("Directory Listing در uploads", "باز است" if (ctx.get("uploads") or {}).get("listing") else "بسته"),
        ("افزونه‌های امنیتی نصب‌شده", "، ".join(ctx.get("security_plugins", [])) or "هیچ دیده نشد"),
        ("بروت‌فورس سایه",
         (f"موفق — کاربر {br.get('user')} سطح {br.get('level')}" if br.get("success")
          else (f"{br.get('tried', 0)} تلاش؛ توقف: {br.get('reason')}" if br.get("attempted")
                else f"اجرا نشد ({br.get('reason')})"))),
    ]
    for k, v in gate_rows:
        parts.append(f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>")
    parts.append("</table>")

    plugins = ctx.get("plugins", [])
    parts.append(f"<h3>افزونه‌های قابل مشاهده از بیرون ({len(plugins)})</h3>")
    if plugins:
        parts.append("<table><tr><th>اسلاگ</th><th>نسخه</th><th>روش کشف</th><th>CVE تطبیقی</th></tr>")
        vuln_slugs = {v["slug"] for v in ctx.get("vulns", [])}
        for p in plugins:
            n_vuln = sum(1 for v in ctx.get("vulns", []) if v["slug"] == p["slug"])
            parts.append(f"<tr><td>{_e(p['slug'])}</td><td>{_e(p.get('version') or '؟')}</td>"
                         f"<td>{_e(p['source'])}</td>"
                         f"<td>{f'{n_vuln} مورد' if p['slug'] in vuln_slugs else '-'}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p>هیچ افزونه‌ای از بیرون قابل شناسایی نبود.</p>")

    themes = ctx.get("themes", [])
    if themes:
        parts.append("<h3>قالب‌ها</h3><table><tr><th>اسلاگ</th><th>نسخه</th></tr>")
        for t in themes:
            parts.append(f"<tr><td>{_e(t['slug'])}</td><td>{_e(t.get('version') or '؟')}</td></tr>")
        parts.append("</table>")

    sens = ctx.get("sensitive_found", [])
    if sens:
        parts.append("<h3>فایل‌های حساس در دسترس</h3><table><tr><th>مسیر</th><th>شدت</th></tr>")
        for f in sens:
            parts.append(f"<tr><td dir='ltr'>{_e(f['path'])}</td><td>{SEVERITY_FA.get(f['severity'])}</td></tr>")
        parts.append("</table>")

    st = ctx.get("staging_hosts", []) + [{"host": p} for p in ctx.get("staging_paths", [])]
    if st:
        parts.append("<h3>محیط‌های موازی</h3><ul class='clean'>" +
                     "".join(f"<li dir='ltr'>{_e(s['host'])}</li>" for s in st) + "</ul>")
    panels = ctx.get("panels", [])
    if panels:
        parts.append("<h3>پنل‌های هاست باز</h3><ul class='clean'>" +
                     "".join(f"<li>{_e(p['name'])} — <span dir='ltr'>{_e(p['url'])}</span></li>"
                             for p in panels) + "</ul>")

    parts.append("</div>")

    parts.append(f"""
<div class="pledge"><b>منشور بدون ردپای سایه در این اسکن رعیت شد:</b>
هیچ فایلی آپلود نشد، هیچ داده‌ای تغییر نکرد، هیچ حسابی ساخته نشد، ورودِ موفق فقط برای اثبات انجام شد و
بلافاصله خارج شدیم؛ همه اثبات‌ها با کمترین داده ممکن (ماسک‌شده) ثبت شده‌اند.
این گزارش فقط برای مالک سایت تهیه شده است.</div>

<footer>سایه (Sayeh) — ابزار ممیزی پیش از تحویل وردپرس | تاریخ گزارش: {_e(meta.get('jalali_date'))} |
ساعت: {_e(meta.get('started_at'))} | حاکمیت داده: تمام بررسی‌ها از بیرون و بدون هیچ دسترسی اولیه انجام شد.</footer>
</div></body></html>""")

    return "".join(parts)
