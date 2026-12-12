#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
سایه (Sayeh) — شبیه‌ساز مهاجم سیاه‌جعبه برای ممیزی امنیتی وردپرس پیش از تحویل

ورودی: فقط آدرس دامنه. سایه مثل یک هکر واقعی، بدون هیچ دانش اولیه،
همه مسیرهای رسیدن به پیشخوان را می‌سنجد و گزارش فارسی می‌دهد.

فرمان‌ها:
  python sayeh.py scan <url> [گزینه‌ها]     اجرای ممیزی کامل
  python sayeh.py update-vulndb             دانلود اسنپ‌شات آسیب‌پذیری‌ها
"""
import argparse
import asyncio
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from core.utils import normalize_url, extract_domain, jalali_now

BANNER = """
╔══════════════════════════════════════════════════════════════╗
║  سـایـه  —  Sayeh                                            ║
║  شبیه‌ساز مهاجم سیاه‌جعبه برای وردپرس (ممیزی پیش از تحویل)   ║
║  بدون ردپا: بدون آپلود، بدون تغییر داده، بدون ساخت حساب     ║
╚══════════════════════════════════════════════════════════════╝
"""


def cmd_scan(args):
    print(BANNER)
    try:
        base = normalize_url(args.url)
    except ValueError as e:
        print(f"[-] {e}")
        return 1
    # ---- تأیید نهایی انسانی
    if not args.yes:
        print()
        print(f"هدف اسکن: {base}   |   حالت: {args.mode}")
        print("هشدارها:")
        print("  * اسکن ممکن است قفل ورود (لاک‌اوت) را فعال کند و IP شما موقتاً مسدود شود.")
        print("  * روی هاست اشتراکی، فایروال هاست ممکن است ترافیک را مشکل‌دار ببیند.")
        print("  * بروت‌فورس کنترل‌شده فقط تا سقف تعیین‌شده و با شرایط توقف اجرا می‌شود.")
        ans = input("برای شروع ممیزی بنویسید yes و اینتر بزنید: ").strip().lower()
        if ans != "yes":
            print("لغو شد.")
            return 1

    from core.scanner import Scanner
    opts = {
        "mode": args.mode,
        "skip_bruteforce": args.skip_bruteforce,
        "no_login_tests": args.no_login_tests,
        "full": args.full,
        "max_requests": args.max_requests,
        "output": args.output,
    }
    scanner = Scanner(base, opts)
    try:
        result = asyncio.run(scanner.run())
    except KeyboardInterrupt:
        print("\n[-] با Ctrl+C لغو شد.")
        return 1

    print()
    print("═" * 62)
    if not result["is_wp"]:
        print("نتیجه: سایت وردپرس تشخیص داده نشد — گزارش حداقلی ذخیره شد.")
        print(f"گزارش: {result['report']}")
        return 2

    print(f"حکم نهایی: {result['verdict']}")
    print(f"امتیاز امنیت: {result['score']}/100")
    c = result["counts"]
    print(f"یافته‌ها — بحرانی: {c['CRITICAL']} | بالا: {c['HIGH']} | متوسط: {c['MEDIUM']} "
          f"| کم: {c['LOW']} | اطلاعاتی: {c['INFO']}")
    print(f"درخواست‌ها: {result['requests']} | مدت: {result['duration']} ثانیه")
    if result["partial"]:
        print("[!] اسکن ناتمام ماند — گزارش بخشی است.")
    print(f"گزارش کامل: {result['report']}")
    print("═" * 62)
    return 0


def cmd_update_vulndb(args):
    print(BANNER)
    import json
    import os
    import httpx
    from core.config import VULNDB_DIR
    from modules.exploit import compact_vulndb

    raw = None
    if args.from_file:
        print(f"در حال ایمپورت فایل فید: {args.from_file}")
        try:
            raw = json.loads(open(args.from_file, encoding="utf-8").read())
        except Exception as e:
            print(f"[-] خواندن فایل ناموفق: {e}")
            return 1
    else:
        api_key = args.api_key or os.environ.get("SAYEH_WF_API_KEY", "")
        if not api_key:
            print("[-] کلید API لازم است. دریافت رایگان از wordfence.com/intelligence (ثبت‌نام رایگان).")
            print("    سپس: python sayeh.py update-vulndb --api-key YOUR_KEY")
            print("    یا متغیر محیطی SAYEH_WF_API_KEY را تنظیم کنید.")
            print("    اگر دانلود مستقیم ممکن نیست (محدودیت شبکه)، فایل فید را دستی دانلود و با")
            print("    گزینه --from-file ایمپورت کنید.")
            return 1
        url = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"
        print("در حال دانلود فید Wordfence Intelligence V3 (تا ~۱۲۰ مگابایت؛ صبور باشید)…")
        try:
            with httpx.Client(timeout=httpx.Timeout(60, read=900), follow_redirects=True) as c:
                r = c.get(url, headers={"Authorization": f"Bearer {api_key}"})
                r.raise_for_status()
                raw = r.json()
        except httpx.HTTPStatusError as e:
            code = e.response.status_code
            print(f"[-] خطای HTTP {code} از سرور Wordfence.")
            if code == 401:
                print("    کلید API نامعتبر است؛ از صفحه Wordfence Intelligence کلید جدید بگیرید.")
            return 1
        except Exception as e:
            print(f"[-] دانلود ناموفق: {e}")
            print("    فید را دستی دانلود و با --from-file ایمپورت کنید.")
            return 1

    print("در حال فشرده‌سازی فید…")
    records = compact_vulndb(raw)
    if not records:
        print("[-] فید قابل تفسیر نبود — ساختار فایل را بررسی کنید.")
        return 1
    VULNDB_DIR.mkdir(parents=True, exist_ok=True)
    out = VULNDB_DIR / "vulndb_compact.json"
    out.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    size_mb = out.stat().st_size / 1024 / 1024
    print(f"[+] ذخیره شد: {len(records)} رکورد بازه آسیب‌پذیری → {out} ({size_mb:.1f} MB)")
    print("اسکن بعدی به‌صورت کاملاً آفلاین از این دیتابیس استفاده می‌کند.")
    return 0


def main():
    p = argparse.ArgumentParser(
        prog="sayeh",
        description="سایه — شبیه‌ساز مهاجم سیاه‌جعبه برای ممیزی امنیتی وردپرس (فقط برای سایت‌های خودتان)")
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("scan", help="اجرای ممیزی کامل روی یک دامنه")
    ps.add_argument("url", help="آدرس سایت (مثلاً example.com)")
    ps.add_argument("--mode", choices=["fast", "stealth"], default="fast",
                    help="fast: پرسرعت پرصدما | stealth: کند و کم‌صدما مثل مهاجم واقعی")
    ps.add_argument("--full", action="store_true",
                    help="جاروی کامل اسلاگ‌های پرکاربرد مخزن (کندتر)")
    ps.add_argument("--skip-bruteforce", action="store_true",
                    help="بروت‌فورس دیکشنری انجام نشود")
    ps.add_argument("--no-login-tests", action="store_true",
                    help="هیچ درخواست ورودی به wp-login ارسال نشود (بدون تست لاک‌اوت/بروت‌فورس)")
    ps.add_argument("--max-requests", type=int, default=6000)
    ps.add_argument("--output", help="مسیر فایل گزارش HTML")
    ps.add_argument("--yes", action="store_true", help="رد کردن سوال تأیید شروع")
    ps.set_defaults(func=cmd_scan)

    pu = sub.add_parser("update-vulndb", help="دانلود اسنپ‌شات دیتابیس آسیب‌پذیری (Wordfence V3)")
    pu.add_argument("--api-key", help="کلید API رایگان Wordfence Intelligence (یا متغیر SAYEH_WF_API_KEY)")
    pu.add_argument("--from-file", help="ایمپورت فایل فید JSON دانلودشده به‌صورت دستی")
    pu.set_defaults(func=cmd_update_vulndb)

    args = p.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
