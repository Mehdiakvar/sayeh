# -*- coding: utf-8 -*-
"""فاز ۲ — سنجش دفاع‌ها: xmlrpc، قفل ورود، ثبت‌نام، uploads، هدرها"""
import re

from core.config import LOCKOUT_MARKERS
from core.utils import rand_suffix


def _looks_locked(status, text):
    low = (text or "").lower()
    if status in (403, 429):
        return True
    return any(m in low for m in LOCKOUT_MARKERS)


def _build_multicall(user, password, times=5):
    calls = ""
    single = (f"<value><struct>"
              f"<member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>"
              f"<member><name>params</name><value><array><data>"
              f"<value><string>{user}</string></value><value><string>{password}</string></value>"
              f"</data></array></value></member></struct></value>")
    for _ in range(times):
        calls += single
    return ("<?xml version=\"1.0\"?><methodCall><methodName>system.multicall</methodName>"
            "<params><param><value><array><data>" + calls +
            "</data></array></value></param></params></methodCall>")


async def run(engine, ctx, cfg, log):
    log("")
    log("── فاز ۲: سنجش دفاع‌ها ──────────────────────────────────")
    findings = ctx["findings"]

    # ================================================================
    # xmlrpc.php
    # ================================================================
    xmlrpc = {"enabled": False, "multicall": False, "multicall_confirmed": False,
              "pingback": False, "methods": 0}
    r = await engine.post_xml(
        "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName>"
        "<params></params></methodCall>")
    if r.status == 200 and "system.listMethods" in r.text:
        xmlrpc["enabled"] = True
        methods = re.findall(r"<string>([a-zA-Z]+\.[a-zA-Z]+)</string>", r.text)
        xmlrpc["methods"] = len(methods)
        xmlrpc["multicall"] = "system.multicall" in methods
        xmlrpc["pingback"] = "pingback.ping" in methods

        if xmlrpc["multicall"]:
            canary = "sayeh-" + rand_suffix(4)
            body = _build_multicall(canary, "x~" + rand_suffix(4), times=5)
            rr = await engine.post_xml(body)
            # پاسخ multicall هر خطا را داخل struct با اعضای faultCode/faultString برمی‌گرداند
            faults = max(rr.text.count("<fault>"), rr.text.count("faultCode"))
            if rr.status == 200 and faults >= 5:
                xmlrpc["multicall_confirmed"] = True

    ctx["xmlrpc"] = xmlrpc
    if xmlrpc["enabled"]:
        sev = "HIGH" if xmlrpc["multicall_confirmed"] else "MEDIUM"
        desc = ("فایل xmlrpc.php فعال است و مهاجم بدون دیدن صفحه ورود، با آن احراز هویت می‌کند. ")
        if xmlrpc["multicall_confirmed"]:
            desc += ("آزمون بی‌خطر ما اثبات کرد system.multicall جواب می‌دهد: در «یک» درخواست HTTP می‌توان "
                     "صدها رمز را امتحان کرد؛ قفل‌های ورود مبتنی بر فرم را دور می‌زند و لاگ معمولی هم ندارد.")
        elif xmlrpc["multicall"]:
            desc += "multicall هم در فهرست متدهاست ولی پاسخ آزمون ما قطعی نبود."
        if xmlrpc["pingback"]:
            desc += " متد pingback.ping هم باز است (ابزار سوءاستفاده برای DDoS بازتابی و SSRF)."
        findings.add(
            fid="xmlrpc-enabled", title="xmlrpc.php فعال است" + (
                " — تقویت بروت‌فورس اثبات شد" if xmlrpc["multicall_confirmed"] else ""),
            severity=sev, category="دروازه ورود",
            description=desc,
            evidence=(f"متدهای قابل‌فراخوانی: {xmlrpc['methods']}" +
                      (" | پاسخ multicall آزمونی: ۵ fault در یک درخواست" if xmlrpc["multicall_confirmed"] else "")),
            source="defenses",
            fix="در .htaccess ریشه:\n"
                "<Files xmlrpc.php>\n  Require all denied\n</Files>\n"
                "یا در nginx:\n"
                "location = /xmlrpc.php { deny all; return 403; }\n"
                "اگر افزونه‌ای مثل Jetpack لازمش دارد، فقط همان متدها را باز بگذارید (فیلتر xmlrpc_methods).")
        log(f"[!] xmlrpc.php فعال است (multicall={'اثبات‌شده' if xmlrpc['multicall_confirmed'] else xmlrpc['multicall']})")
    else:
        log("[+] xmlrpc.php بسته/غیرفعال است")

    # ================================================================
    # قفل تلاش ورود (لاک‌اوت) — با کاربر ساختگی، نه کاربر واقعی
    # ================================================================
    lockout = {"probed": False, "detected": False, "after": 0, "evidence": ""}
    if cfg["login_tests"] and ctx.get("wp_login_ok"):
        lockout["probed"] = True
        canary = "sayeh-" + rand_suffix(4)
        for i in range(1, 5):
            r = await engine.post_login(canary, "x~" + rand_suffix(3))
            if _looks_locked(r.status, r.text):
                lockout["detected"] = True
                lockout["after"] = i
                lockout["evidence"] = f"پاسخ تلاش {i}: HTTP {r.status}"
                break
        if not lockout["detected"]:
            lockout["evidence"] = "۴ تلاش شکست‌خورده بدون هیچ واکنشی (بلوک/کپچا) انجام شد"
    ctx["lockout"] = lockout

    if lockout["probed"]:
        if lockout["detected"]:
            findings.add(
                fid="login-lockout-ok", title="قفل تلاش‌های ورود فعال است (نکته مثبت)",
                severity="INFO", category="دفاع",
                description=f"بعد از {lockout['after']} تلاش ناموفق، واکنش دفاعی (بلوک/کپچا) ظاهر شد. بروت‌فورس ساده را گران‌کار می‌کند.",
                evidence=lockout["evidence"], source="defenses",
                fix="ندارد؛ آستانه را روی ۳ تا ۵ تلاش و مدت بلوک روی حداقل ۳۰ دقیقه نگه دارید.")
            log("[+] قفل ورود فعال است — بروت‌فورس گران می‌شود")
        else:
            findings.add(
                fid="no-login-lockout", title="هیچ قفلی روی تلاش‌های ورود دیده نشد",
                severity="HIGH", category="دروازه ورود",
                description=("۴ تلاش ورود ناموفق ما هیچ بلوک، کپچا یا محدودیتی فعال نکرد. یعنی مهاجم می‌تواند "
                             "بی‌وقفه رمز امتحان کند" +
                             (" و با multicall پیکان دیجیتال بزند." if xmlrpc["multicall_confirmed"] else ".")),
                evidence=lockout["evidence"], source="defenses",
                fix="افزونه لاک‌اوت نصب کنید (Limit Login Attempts Reloaded یا Wordfence) و کپچا/turnstile را در فرم ورود فعال کنید.")
            log("[!] هیچ لاک‌اوتی روی ورود فعال نیست")

    # ================================================================
    # ثبت‌نام کاربر
    # ================================================================
    reg_open = False
    r = await engine.get("/wp-login.php?action=register")
    if r.status == 200 and re.search(r'name="user_(login|email)"', r.text):
        reg_open = True
    if not reg_open:
        r2 = await engine.get("/wp-signup.php")
        if r2.status == 200 and 'name="user_name"' in r2.text:
            reg_open = True
    ctx["registration_open"] = reg_open
    if reg_open:
        findings.add(
            fid="registration-open", title="ثبت‌نام کاربر جدید باز است",
            severity="MEDIUM", category="دروازه ورود",
            description="هر کس می‌تواند حساب بسازد (معمولاً با نقش مشترک). این «پایه ورود» مهاجم است: به محتوای مخصوص اعضا و APIهای داخلی دسترسی پیدا می‌کند و اگر افزونه‌ای با باگ سطح‌دسترسی داشته باشد، از همین نقش ارتقا می‌گیرد.",
            evidence="فرم ثبت‌نام در wp-login.php?action=register یا wp-signup.php فعال است",
            source="defenses",
            fix="تنها اگر واقعاً لازم است باز بماند: نقش پیش‌فرض را Subscriber نگه دارید و ثبت‌نام را با کپچا قفل کنید. در غیر این صورت در تنظیمات → همگانی خاموشش کنید.")
        log("[!] ثبت‌نام کاربر باز است")

    # ================================================================
    # پوشه uploads
    # ================================================================
    uploads = {"listing": False, "php_files": []}
    r = await engine.get("/wp-content/uploads/")
    if r.status == 200 and re.search(r"<title>Index of|>Index of /", r.text, re.I):
        uploads["listing"] = True
        uploads["php_files"] = re.findall(r'href="([^"]+\.php)"', r.text, re.I)[:15]
    ctx["uploads"] = uploads
    if uploads["listing"]:
        findings.add(
            fid="uploads-listing", title="فهرست‌کردن پوشه uploads باز است",
            severity="MEDIUM", category="افشای اطلاعات",
            description="Directory Listing فعال است؛ فایل‌های آپلودی مشتری‌ها (رسانه، فاکتور، فرم‌ها) برای مهاجم قابل مرور است.",
            evidence="GET /wp-content/uploads/ → فهرست فایل‌ها", source="defenses",
            fix="در .htaccess ریشه یا پوشه uploads: Options -Indexes")
    if uploads["php_files"]:
        findings.add(
            fid="uploads-php", title="فایل PHP در پوشه uploads دیده شد!",
            severity="CRITICAL", category="نفوذ بالقوه",
            description="پوشه uploads نباید فایل PHP داشته باشد. یا وب‌شل قبلاً آپلود شده، یا فایل تستی رها شده. اگر اجرای PHP در این پوشه باز باشد، این یعنی درِ اجرای کد arbitrary برای مهاجم.",
            evidence="فایل‌ها: " + ", ".join(uploads["php_files"][:10]), source="defenses",
            fix="۱) فایل‌ها را بررسی و حذف کنید (اگر وب‌شل است، کل سایت را تمیزکاری کنید). ۲) اجرای PHP در uploads را با .htaccess ببندید:\n"
                "<FilesMatch \"\\.(php|phtml|php5)$\">\n  Require all denied\n</FilesMatch>")
        log(f"[!!] فایل PHP در uploads: {', '.join(uploads['php_files'][:5])}")

    # ================================================================
    # هدرهای امنیتی
    # ================================================================
    h = {k.lower(): v for k, v in ctx.get("headers", {}).items()}
    want = {
        "x-content-type-options": "جلوگیری از MIME-sniffing",
        "x-frame-options": "جلوگیری از clickjacking (یا CSP frame-ancestors)",
        "referrer-policy": "کنترل نشت آدرس",
        "content-security-policy": "سپر اصلی against XSS",
        "strict-transport-security": "اجبار HTTPS (فقط روی https)",
    }
    if not engine.base.startswith("https://"):
        want.pop("strict-transport-security")
    if "content-security-policy" in h:
        want.pop("x-frame-options", None)
    missing = [k for k in want if k not in h]
    ctx["headers_missing"] = missing
    if missing:
        findings.add(
            fid="headers-missing", title="هدرهای امنیتی ارسال نمی‌شوند",
            severity="LOW", category="سخت‌سازی",
            description="هدرهای غایب: " + ", ".join(missing) + ". به‌تنهایی حکم تعیین‌کننده ندارند ولی سپرهای شناخته‌شده در برابر XSS، clickjacking و downgrade هستند.",
            evidence="غایب: " + ", ".join(missing), source="defenses",
            fix="در .htaccess:\n"
                "Header always set X-Content-Type-Options \"nosniff\"\n"
                "Header always set X-Frame-Options \"SAMEORIGIN\"\n"
                "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
                "Header always set Strict-Transport-Security \"max-age=31536000\" (فقط با HTTPS پایدار)")

    # ================================================================
    # فایل نصب و نمونه
    # ================================================================
    r = await engine.get("/wp-admin/install.php")
    if r.status == 200 and ("select language" in r.text.lower() or "installation" in r.text.lower()) \
            and "already installed" not in r.text.lower():
        findings.add(
            fid="install-open", title="صفحه نصب وردپرس در دسترس است!",
            severity="CRITICAL", category="نقص پیکربندی",
            description="install.php فرم نصب نشان می‌دهد؛ اگر دیتابیس در وضعیت خاصی باشد مهاجم می‌تواند نصب را از نو اجرا کند و سایت را تصاحب کند.",
            evidence="GET /wp-admin/install.php → فرم نصب", source="defenses",
            fix="فایل wp-admin/install.php را حذف/ببندید و مطمئن شوید wp-config.php و دیتابیس سالم‌اند.")

    log("[i] فاز ۲ کامل شد.")
