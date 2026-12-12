# -*- coding: utf-8 -*-
"""تنظیمات مرکزی ابزار سایه"""
import json
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = TOOL_ROOT / "data"
VULNDB_DIR = DATA_DIR / "vulndb"
REPORTS_DIR = TOOL_ROOT / "reports"

MODES = {
    "fast": {"concurrency": 12, "min_delay": 0.0, "max_delay": 0.0},
    "stealth": {"concurrency": 1, "min_delay": 0.7, "max_delay": 2.4},
}

KNOWN_LATEST_WP = "6.9"  # در صورت دسترس بودن شبکه، به‌صورت آنلاین به‌روز می‌شود

DEFAULTS = {
    "timeout": 15.0,
    "max_requests": 6000,
    "author_scan_limit": 12,
    "bruteforce_max_passwords": 400,
    "bruteforce_max_users": 3,
    "bruteforce_time_cap": 600,
    "plugin_dir_fallback": True,
}

# نشانگرهای پاسخ قفل‌شدن/لاک‌اوت (چندزبانه)
LOCKOUT_MARKERS = [
    "locked out", "too many failed", "too many attempts", "too many incorrect",
    "temporarily blocked", "temporarily disabled", "security check",
    "captcha", "recaptcha", "turnstile",
    "بیش از حد", "قفل شده", "مسدود شد", "محدودیت", "کپچا", "تلاش‌های ناموفق",
]

# کلاس‌های آسیب‌پذیری که به پیشخوان منجر می‌شوند (برای موتور مسیر حمله)
ADMIN_RELEVANT_KEYWORDS = [
    "privilege escalation", "authentication bypass", "auth bypass", "authbypass",
    "arbitrary file upload", "unauthorized access", "remote code execution",
    "sql injection", "arbitrary file read", "local file inclusion",
    "password reset", "account takeover", "admin", "rce",
]

SECURITY_PLUGINS = {
    "wordfence", "all-in-one-wp-security-and-firewall", "better-wp-security",
    "sucuri-scanner", "wp-cerber", "loginizer", "limit-login-attempts-reloaded",
    "limit-login-attempts", "wp-simple-firewall", "wp-defender", "bulletproof-security",
    "secupress", "ninjafirewall", "anti-malware-security", "wp-hide",
    "wps-hide-login", "hide-login-page", "all-in-one-wp-migration", "really-simple-ssl",
    "two-factor", "wp-2fa", "defender-security",
}


def load_data(name):
    """بارگذاری فایل‌های داده JSON"""
    p = DATA_DIR / name
    if not p.exists():
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)
