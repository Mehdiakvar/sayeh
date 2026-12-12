# -*- coding: utf-8 -*-
"""فاز ۴ — موتور مسیر حمله: تبدیل یافته‌ها به زنجیره‌های رسیدن به پیشخوان"""
from core.findings import AttackPath, STATUS_FA, SEVERITY_SCORE


def build(ctx):
    findings = ctx["findings"]
    paths = []
    xmlrpc = ctx.get("xmlrpc", {})
    lockout = ctx.get("lockout", {})
    brute = ctx.get("brute", {})
    users = ctx.get("users", [])
    vulns = ctx.get("vulns", [])
    sensitive = ctx.get("sensitive_found", [])
    uploads = ctx.get("uploads", {})

    config_leak = [f for f in sensitive if f["severity"] == "CRITICAL"]
    aux_leak = [f for f in sensitive if f["severity"] in ("HIGH", "MEDIUM")]

    # ================================================================
    # P1 — مسیر رمز عبور (بروت‌فورس)
    # ================================================================
    if brute.get("success"):
        chain = []
        if users:
            chain.append("شناسایی نام کاربری: " + "، ".join(u["name"] for u in users[:3]))
        chain.append("دروازه ورود: wp-login.php")
        if not lockout.get("detected"):
            chain.append("بدون لاک‌اوت")
        chain.append("رمز حدس زده شد: " + str(brute.get("user")))
        chain.append("سطح دسترسی: " + str(brute.get("level") or "نامشخص"))
        if brute.get("level") and "مدیر" in str(brute.get("level")):
            status = "VERIFIED"
        else:
            status = "FEASIBLE"
        paths.append(AttackPath(
            "P1", "مسیر رمز عبور (بروت‌فورس)",
            "حدس رمز از طریق فرم ورود — رایج‌ترین مسیر ورود مهاجم به پیشخوان.",
            status, chain,
            "رمز را با یک راندوم قوی عوض کنید (۱۶+ کاراکتر)، ۲FA فعال کنید، لاک‌اوت و کپچا را روشن کنید."))
    elif not ctx.get("wp_login_ok"):
        paths.append(AttackPath(
            "P1", "مسیر رمز عبور (بروت‌فورس)",
            "فرم ورود از بیرون در دسترس نیست.",
            "BLOCKED", ["صفحه ورود از بیرون پاسخ نمی‌دهد (مخفی/محافظت‌شده)"],
            "همین محافظت را نگه دارید؛ مطمئن شوید صفحه ورود با رمز دوم (مثلاً WPS Hide Login + Basic Auth) پوشیده است."))
    elif lockout.get("detected") and not xmlrpc.get("multicall_confirmed"):
        paths.append(AttackPath(
            "P1", "مسیر رمز عبور (بروت‌فورس)",
            "حدس رمز از طریق فرم ورود.",
            "BLOCKED",
            ["دروازه ورود: wp-login.php",
             f"لاک‌اوت فعال (بعد از {lockout.get('after')} تلاش واکنش دیده شد)",
             "بروت‌فورس سایه متوقف شد"],
            "آستانه لاک‌اوت را کم و مدت بلوک را طولانی نگه دارید؛ کپچا اضافه کنید."))
    elif lockout.get("detected") and xmlrpc.get("multicall_confirmed"):
        paths.append(AttackPath(
            "P1", "مسیر رمز عبور (بروت‌فورس)",
            "فرم ورود قفل دارد ولی xmlrpc با multicall باز است — برخی افزونه‌های لاک‌اوت، xmlrpc را پوشش نمی‌دهند.",
            "FEASIBLE",
            ["شناسایی نام کاربری" if users else "فرض نام کاربری admin",
             "لاک‌اوت روی فرم ورود فعال",
             "اما xmlrpc.php با multicall اثبات‌شده باز است (N رمز در یک درخواست)"],
            "xmlrpc.php را کاملاً ببندید (اگر Jetpack لازم ندارید) تا دور زدن لاک‌اوت ناممکن شود."))
    else:
        chain = []
        if users:
            chain.append("شناسایی نام کاربری: " + "، ".join(u["name"] for u in users[:3]))
        else:
            chain.append("فرض نام کاربری admin (مرسوم‌ترین حدس)")
        chain.append("دروازه ورود: wp-login.php باز")
        chain.append("هیچ لاک‌اوتی فعال نیست" if not lockout.get("detected") else "لاک‌اوت ضعیف")
        if xmlrpc.get("multicall_confirmed"):
            chain.append("تقویت: multicall در xmlrpc اثبات شد")
        chain.append("وردلیست محدود سایه موفق نشد — وردلیست مهاجم واقعی بزرگ‌تر است")
        paths.append(AttackPath(
            "P1", "مسیر رمز عبور (بروت‌فورس)",
            "حدس رمز از طریق فرم ورود — هیچ سدی دیده نشد؛ این گلوگاه اصلی امنیت سایت شماست.",
            "FEASIBLE", chain,
            "۱) لاک‌اوت ورود + کپچا فعال کنید ۲) ۲FA برای همه ادمین‌ها ۳) رمزهای قوی و یکتا ۴) بستن xmlrpc."))

    # ================================================================
    # P2 — مسیر آسیب‌پذیری افزونه/قالب/هسته
    # ================================================================
    relevant = []
    for v in vulns:
        blob = (v["title"] + v["description"]).lower()
        if any(k in blob for k in ("privilege escalation", "auth", "upload", "rce",
                                   "sql injection", "inclusion", "unauthorized", "admin",
                                   "remote code")):
            relevant.append(v)
    if relevant:
        paths.append(AttackPath(
            "P2", "مسیر آسیب‌پذیری افزونه/قالب",
            "نسخه‌های کشف‌شده، CVEهای ثبت‌شده‌ای دارند که مستقیماً به تصاحب حساب یا اجرای کد منجر می‌شوند. سایه طبق منشور اکسپلویت واقعی اجرا نکرد؛ مهاجم واقعی اجرا می‌کند.",
            "FEASIBLE",
            [f"کشف {v['kind']} «{v['slug']}» نسخه {v['found_version']}" for v in relevant[:6]] +
            ["تطبیق با دیتابیس CVE → " + "; ".join(
                [f"{v['title'][:70]}" + (f" ({v['cve']})" if v["cve"] else "") for v in relevant[:4]])],
            "همه موارد زیر را فوراً بروزرسانی یا حذف کنید؛ قبل از تحویل، هر افزونه‌ای که استفاده نمی‌شود را کاملاً پاک کنید (نه فقط غیرفعال).",
            details="\n".join(f"• {v['kind']} {v['slug']}@{v['found_version']}: {v['title']}" for v in relevant[:12])))
    elif ctx["findings"].get("vulndb-missing"):
        paths.append(AttackPath(
            "P2", "مسیر آسیب‌پذیری افزونه/قالب",
            "دیتابیس آفلاین آسیب‌پذیری موجود نبود؛ تطبیق CVE انجام نشد.",
            "N-A", ["دیتابیس CVE دانلود نشده (python sayeh.py update-vulndb)"],
            "قبل از تحویل، دیتابیس را دانلود و اسکن را تکرار کنید."))
    else:
        paths.append(AttackPath(
            "P2", "مسیر آسیب‌پذیری افزونه/قالب",
            "با نسخه‌های قابل مشاهده از بیرون، آسیب‌پذیری شناخته‌شده‌ای تطبیق نشد (دقت کنید: نسخه افزونه‌هایی که از بیرون مخفی‌اند قابل تطبیق نبود).",
            "BLOCKED",
            ["فهرست افزونه/قالب با نسخه", "تطبیق با دیتابیس آفلاین → بدون نتیجه"],
            "بروزرسانی‌ها را همیشه فعال نگه دارید؛ افزونه‌های بلااستفاده را حذف کنید."))

    # ================================================================
    # P3 — مسیر افشای اعتبارنامه‌ها
    # ================================================================
    if config_leak:
        paths.append(AttackPath(
            "P3", "مسیر افشای اعتبارنامه‌ها",
            "فایل حاوی رازهای سایت (رمز دیتابیس/Salt) از وب قابل خواندن است. خواندنش توسط سایه اثبات شد؛ استفاده از آن برای نفوذ، طبق منشور انجام نشد.",
            "VERIFIED",
            ["پروب مسیرهای بکاپ/حساس", "پیدا شدن: " + "، ".join(f["path"] for f in config_leak[:4])],
            "فایل‌ها را فوراً حذف و رازها (رمز DB و Saltها) را عوض کنید؛ مسیرهای بکاپ را از وب‌روت خارج کنید."))
    elif aux_leak:
        paths.append(AttackPath(
            "P3", "مسیر افشای اعتبارنامه‌ها",
            "اطلاعات کمکی (لاگ، git، phpinfo و…) بیرون نریخته نه‌کامل؛ به‌تنهایی ورود نمی‌دهد ولی نقشه مهاجم را کامل می‌کند.",
            "FEASIBLE", ["پیدا شدن: " + "، ".join(f["path"] for f in aux_leak[:4])],
            "این فایل‌ها را حذف/ببندید تا سطح اطلاعات مهاجم صفر شود."))
    else:
        paths.append(AttackPath(
            "P3", "مسیر افشای اعتبارنامه‌ها",
            "هیچ فایل رازداری از مسیرهای شناخته‌شده بیرون نریخت.",
            "BLOCKED", ["پروب مسیرهای حساس → همه مسدود/غیرموجود"],
            "همین نظم را نگه دارید؛ قبل از تحویل یک بار دیگر چک کنید که بکاپ تازه‌ای جا نمانده باشد."))

    # ================================================================
    # P4 — مسیر محیط موازی (staging)
    # ================================================================
    st = ctx.get("staging_hosts", []) + [{"host": p} for p in ctx.get("staging_paths", [])]
    if st:
        paths.append(AttackPath(
            "P4", "مسیر محیط موازی (staging)",
            "نسخه موازی سایت پیدا شد؛ معمولاً قدیمی‌تر، بدون لاک‌اوت و با رمزهای بی‌دقت. مهاجم از ضعیف‌ترین کپی وارد می‌شود.",
            "FEASIBLE",
            ["شناسایی DNS/مسیر staging", "وجود wp-login.php در: " + "، ".join(s["host"] for s in st[:4])],
            "staging را حذف یا با Basic Auth + محدودیت IP قفل کنید و بروز نگه دارید."))
    else:
        paths.append(AttackPath(
            "P4", "مسیر محیط موازی (staging)",
            "هیچ نسخه موازی قابل مشاهده‌ای روی سابدامین‌ها و مسیرهای رایج پیدا نشد.",
            "BLOCKED", ["بررسی سابدامین‌ها و مسیرهای staging → هیچ"],
            "نگه دارید؛ دقت کنید بعد از تحویل هم نسخه دمویی جا نگذارید."))

    # ================================================================
    # P5 — مسیر ثبت‌نام
    # ================================================================
    if ctx.get("registration_open"):
        reg_chain = ["فرم ثبت‌نام باز است", "حساب با نقش مشترک ساخته می‌شود"]
        if relevant:
            reg_chain.append("در ترکیب با آسیب‌پذیری‌های کشف‌شده → ارتقای نقش محتمل")
            status = "FEASIBLE"
            rec = "ثبت‌نام را ببندید؛ تا بسته نشود، نقش پیش‌فرض Subscriber و بدون هیچ دسترسی بماند."
        else:
            status = "N-A"
            rec = "اگر لازم نیست، ثبت‌نام را ببندید. پایه ورود مهاجم را حذف کنید."
        paths.append(AttackPath(
            "P5", "مسیر ثبت‌نام کاربر", "ثبت‌نام باز، به مهاجم حساب سطح‌پایین می‌دهد.", status,
            reg_chain, rec))
    else:
        paths.append(AttackPath(
            "P5", "مسیر ثبت‌نام کاربر", "ثبت‌نام بسته است.", "BLOCKED",
            ["wp-login.php?action=register → غیرفعال"], "ندارد."))

    # ================================================================
    # P6 — مسیر ابزار مدیریت (phpMyAdmin/پنل هاست)
    # ================================================================
    pma = [f for f in sensitive if "phpmyadmin" in f["path"].lower() or "adminer" in f["path"].lower()]
    panels = ctx.get("panels", [])
    if pma and config_leak:
        paths.append(AttackPath(
            "P6", "مسیر ابزار مدیریت دیتابیس",
            "phpMyAdmin/Adminer باز است و رمز دیتابیس هم لو رفته — این دو با هم یعنی ورود به دیتابیس و ریست رمز ادمین وردپرس. زنجیره کامل و باز است.",
            "VERIFIED",
            ["افشای wp-config (رمز دیتابیس)", "ابزار مدیریت دیتابیس در دسترس: " + "، ".join(f["path"] for f in pma),
             "ورود با اعتبارنامه لو رفته → تغییر جدول wp_users"],
            "فوراً: حذف فایل‌های بکاپ + تغییر رمز دیتابیس + قفل‌کردن phpMyAdmin با IP/رمز دوم."))
    elif pma:
        paths.append(AttackPath(
            "P6", "مسیر ابزار مدیریت دیتابیس",
            "رابط دیتابیس روی وب باز است؛ به‌تنهایی نفوذ نیست ولی با هر نشتی اعتبارنامه، مسیر مستقیم می‌شود.",
            "FEASIBLE",
            ["phpMyAdmin/Adminer در دسترس: " + "، ".join(f["path"] for f in pma)],
            "phpMyAdmin را با محدودیت IP/رمز دوم قفل کنید یا از پنل هاست فقط داخل آن استفاده کنید."))
    elif panels:
        paths.append(AttackPath(
            "P6", "مسیر ابزار مدیریت دیتابیس",
            "پنل هاست باز است ولی رابط دیتابیس مستقیم دیده نشد.",
            "BLOCKED",
            ["پنل‌ها: " + "، ".join(p["name"] for p in panels)],
            "دسترسی پنل هاست را با فایروال IP محدود کنید."))
    else:
        paths.append(AttackPath(
            "P6", "مسیر ابزار مدیریت دیتابیس", "رابط دیتابیس از بیرون دیده نشد.",
            "BLOCKED", ["پروب پورت‌ها و مسیرهای رایج → هیچ"], "نداده."))

    # ================================================================
    # P7 — مسیر فایل آپلودی مشکوک
    # ================================================================
    if uploads.get("php_files"):
        paths.append(AttackPath(
            "P7", "مسیر فایل آپلودی مشکوک",
            "در فهرست uploads فایل PHP دیده می‌شود. اجرای PHP در uploads بررسی‌ی‌نشده باقی مانده (تست اجرا نیاز به آپلود دارد که منشور سایه ممنوع کرد).",
            "FEASIBLE",
            ["Directory Listing باز", "فایل‌های PHP: " + "، ".join(uploads["php_files"][:5])],
            "فایل‌ها را بررسی/حذف کنید و اجرای PHP در uploads را قطعی ببندید."))
    else:
        paths.append(AttackPath(
            "P7", "مسیر فایل آپلودی مشکوک",
            "هیچ فایل PHP مشکوکی در uploads دیده نشد.",
            "BLOCKED",
            [] if not uploads.get("listing") else ["فهرست uploads باز بود ولی بدون فایل PHP"],
            "اجرای PHP در uploads را پیش‌گیرانه ببندید (.htaccess)."))

    # ================================================================
    # حکم نهایی و امتیاز
    # ================================================================
    verified = [p for p in paths if p.status == "VERIFIED"]
    feasible = [p for p in paths if p.status == "FEASIBLE"]

    if verified:
        verdict = ("مهاجم می‌تواند به پیشخوان دسترسی پیدا کند — " +
                   f"{len(verified)} مسیر اثبات‌شده وجود دارد: " +
                   "، ".join(p.name for p in verified))
    elif feasible:
        verdict = ("در وضعیت فعلی، زنجیره‌های حمله باز است ولی سایه نتوانست مستقیم وارد شود " +
                   f"({len(feasible)} مسیر «ممکن»): " + "، ".join(p.name for p in feasible) +
                   ". مهاجم با اکسپلویت واقعی یا منابع بیشتر شانس دارد.")
    else:
        verdict = ("در محدوده این ممیزی، هیچ مسیر اثبات‌شده یا بازِ متصوری به پیشخوان پیدا نشد. " +
                   "دفاع‌های فعلی در برابر سناریوهای آزموده‌شده ایستادگی کردند.")

    score = 100 - sum(SEVERITY_SCORE[f.severity] for f in findings.items)
    if verified:
        score = min(score, 10)
    elif feasible:
        score = min(score, 45)
    score = max(0, min(100, score))

    return paths, verdict, score


def status_fa(s):
    return STATUS_FA.get(s, s)
