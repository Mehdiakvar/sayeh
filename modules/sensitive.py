# -*- coding: utf-8 -*-
"""فاز ۳-الف — جست‌وجوی فایل‌های حساس و نشت‌کرده"""
import asyncio
import re

from core.config import load_data
from core.utils import rand_suffix


def _mask_config(text):
    """ماسک کردن مقادیر حساس داخل محتوای wp-config"""
    t = re.sub(r"(define\s*\(\s*['\"][A-Z_]+['\"]\s*,\s*['\"])[^'\"]{2,}(['\"])",
               r"\1***ماسک‌شده***\2", text)
    t = re.sub(r"(['\"](?:password|passwd|secret|key)['\"]\s*[:=]\s*['\"])[^'\"]{2,}(['\"])",
               r"\1***ماسک‌شده***\2", t, flags=re.I)
    return t[:500]


async def run(engine, ctx, cfg, log):
    log("")
    log("── فاز ۳: شکار فایل‌های حساس ────────────────────────────")
    findings = ctx["findings"]

    entries = load_data("sensitive_paths.json") or []
    seen, paths = set(), []
    for e in entries:
        p = e["path"].replace("{wp_config}", "wp-config.php")
        if p not in seen:
            seen.add(p)
            paths.append({**e, "path": p})

    # کالیبراسیون ۴۰۴
    calib = await engine.get(f"/sayeh-calib-{rand_suffix(4)}.{rand_suffix(3)}")
    calib_status = calib.status

    found = []
    done = 0
    total = len(paths)

    async def probe(entry):
        nonlocal done
        r = await engine.get(entry["path"])
        done += 1
        if done % 60 == 0:
            log(f"    … {done}/{total} مسیر بررسی شد")
        if r.status != 200 or r.status == calib_status and not entry.get("contains"):
            return
        body = r.text or ""
        contains = entry.get("contains") or []
        if contains and not any(c.lower() in body.lower() for c in contains):
            return
        found.append({**entry, "evidence_raw": body, "size": len(body)})

    await asyncio.gather(*(probe(e) for e in paths))

    ctx["sensitive_found"] = found
    for f in found:
        ev = _mask_config(f["evidence_raw"]) if "DB_PASSWORD" in f.get("contains", []) \
            else (f["evidence_raw"] or "")[:300]
        findings.add(
            fid="file-" + f["path"].strip("/").replace("/", "_"),
            title=f"{f['name']}: {f['path']}",
            severity=f["severity"], category="افشای فایل",
            description=_describe(f),
            evidence=ev, source="sensitive",
            fix=_fix_for(f))
        log(f"[!] فایل حساس در دسترس: {f['path']} ({f['severity']})")

    if not found:
        log("[+] هیچ فایل حساس شناخته‌شده‌ای بیرون نریخت")
    log("[i] فاز ۳ (فایل‌ها) کامل شد.")


def _describe(f):
    d = {
        "بکاپ فایل پیکربندی وردپرس":
            "این فایل همه رازهای سایت را دارد: نام و رمز دیتابیس، کلیدهای Salt (ابزار جعل کوکی ورود) و پیشوند جدول. پیدا شدنش یعنی مهاجم عملاً کلید خانه را برداشته.",
        "فایل محیط (.env)": "مقادیر محیطی و اعتبارنامه‌ها (دیتابیس/سرویس‌ها) به‌صورت خام قابل خواندن است.",
        "بکاپ دیتابیس": "دامپ کامل دیتابیس: جدول کاربران، هش رمزها، ایمیل‌ها و محتوا. با دامپ، شکستن هش رمز ادمین آفلاین انجام می‌شود.",
        "بکاپ فشرده سایت": "آرشیو zip که معمولاً wp-config و دیتابیس را هم دارد؛ کل جعبه‌ابزار مهاجم یک‌جا.",
        "گزارش خطای دیباگ": "مسیرهای داخلی سرور (path disclosure)، گاهی کوئری‌ها و داده حساس در stack traceها نشت می‌کند.",
        "پیکربندی git": "پوشه .git باز است؛ با ابزارهایی مثل git-dumper کل تاریخچه و فایل‌ها (از جمله رازهای حذف‌شده) بازیابی می‌شود.",
        "فایل phpinfo": "نسخه دقیق PHP، مسیرها، ماژول‌ها و متغیرهای محیطی را افشا می‌کند؛ نقشه کامل زیرساخت برای مهاجم.",
        "ابزار Adminer": "رابط مدیریت دیتابیس باز است؛ با هر اعتبارنامه‌ای که مهاجم به دست آورد (مثلاً از wp-config لو رفته) مستقیم به دیتابیس وصل می‌شود.",
        "فایل htpasswd": "هش رمز محافظت پوشه — قابل شکستن آفلاین.",
        "کلید خصوصی SSH": "کلید خصوصی در دسترس است؛ اگر بدون رمز باشد دسترسی مستقیم به سرور می‌دهد.",
        "فایل readme هسته": "شماره نسخه وردپرس را لو می‌دهد.",
    }
    return d.get(f["name"], "این فایل نباید از وب قابل خواندن باشد؛ افشایش اطلاعات مهاجم را کامل می‌کند.")


def _fix_for(f):
    return {
        "بکاپ فایل پیکربندی وردپرس": "فایل را فوراً از وب‌روت حذف کنید (یا خارج از public_html نگه دارید). قاعده کلی: هیچ بکاپی داخل پوشه‌ای که وب سرو می‌کند نماند.",
        "فایل محیط (.env)": "فایل را از وب‌روت خارج کنید و در وب‌سرور دسترسی به نام‌های نقطه‌دار را ببندید.",
        "بکاپ دیتابیس": "فایل را حذف کنید؛ بکاپ دیتابیس را فقط خارج از public_html و رمزگذاری‌شده نگه دارید.",
        "بکاپ فشرده سایت": "همان — حذف فایل و نظم دادن به فرایند بکاپ (UpdraftPlus با مسیر خارج از وب).",
        "گزارش خطای دیباگ": "در wp-config.php: define('WP_DEBUG_LOG', false); و فایل debug.log موجود را حذف کنید.",
        "پیکربندی git": "پوشه .git را از وب‌روت حذف کنید یا در nginx: location ~ /\\.git { deny all; } و در Apache: RedirectMatch 404 /\\.git",
        "فایل phpinfo": "فایل‌های تستی/phpinfo را حذف کنید.",
        "ابزار Adminer": "Adminer را حذف کنید یا با محدودیت IP و رمز قفل کنید؛ نسخه‌های قدیمی خودش CVE دارند.",
        "فایل htpasswd": "فایل را خارج از پوشه وب قرار دهید و رمز محافظت را عوض کنید.",
        "کلید خصوصی SSH": "کلید لو رفته را باطل (جایگزین) کنید و از پوشه وب حذفش کنید.",
        "فایل readme هسته": "readme.html را حذف کنید.",
    }.get(f["name"], "فایل را حذف کنید یا دسترسی وب به آن را ببندید.")
