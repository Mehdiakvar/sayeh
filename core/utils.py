# -*- coding: utf-8 -*-
"""ابزارهای عمومی سایه"""
import re
import secrets
import socket
from datetime import datetime
from urllib.parse import urlparse


def normalize_url(raw: str) -> str:
    """تبدیل ورودی کاربر به مبدأ (scheme + host[:port])"""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("آدرس خالی است")
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    p = urlparse(raw)
    if not p.netloc:
        raise ValueError("آدرس نامعتبر است")
    return f"{p.scheme}://{p.netloc}"


def extract_domain(url: str) -> str:
    netloc = urlparse(url).netloc.split("@")[-1]
    if netloc.startswith("["):
        return netloc.strip("[]")
    return netloc.split(":")[0]


def is_ip(domain: str) -> bool:
    try:
        socket.inet_aton(domain)
        return True
    except OSError:
        return False


def rand_suffix(n: int = 6) -> str:
    return secrets.token_hex(n)


def mask_secret(value: str, keep: int = 2) -> str:
    """ماسک کردن داده حساس برای نمایش در گزارش"""
    if not value:
        return ""
    if len(value) <= keep + 2:
        return value[0] + "***"
    return value[:keep] + "***" + f" (طول: {len(value)})"


def wp_version_tuple(v):
    parts = []
    for p in str(v).split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def version_in_range(version, v_from, v_to) -> bool:
    """بررسی اینکه نسخه در بازه آسیب‌پذیر قرار دارد"""
    try:
        ver = wp_version_tuple(version)
    except Exception:
        return False
    lo = wp_version_tuple(v_from) if v_from else (0, 0, 0)
    hi = wp_version_tuple(v_to) if v_to else (999, 999, 999)
    return lo <= ver <= hi


_JALALI_MONTHS = ["فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور",
                  "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"]


def gregorian_to_jalali(gy, gm, gd):
    g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    gy2, gm2, gd2 = gy - 1600, gm - 1, gd - 1
    g_day_no = 365 * gy2 + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400
    g_day_no += g_d_m[gm2]
    if gm2 > 1 and ((gy % 4 == 0 and gy % 100 != 0) or gy % 400 == 0):
        g_day_no += 1
    g_day_no += gd2
    j_day_no = g_day_no - 79
    j_np = j_day_no // 12053
    j_day_no %= 12053
    jy = 979 + 33 * j_np + 4 * (j_day_no // 1461)
    j_day_no %= 1461
    if j_day_no >= 366:
        jy += (j_day_no - 1) // 365
        j_day_no = (j_day_no - 1) % 365
    if j_day_no < 186:
        jm, jd = 1 + j_day_no // 31, 1 + j_day_no % 31
    else:
        jm, jd = 7 + (j_day_no - 186) // 30, 1 + (j_day_no - 186) % 30
    return jy, jm, jd


def jalali_now() -> str:
    now = datetime.now()
    jy, jm, jd = gregorian_to_jalali(now.year, now.month, now.day)
    return f"{jd} {_JALALI_MONTHS[jm - 1]} {jy}"


def jalali_date_slug() -> str:
    now = datetime.now()
    jy, jm, jd = gregorian_to_jalali(now.year, now.month, now.day)
    return f"{jy:04d}{jm:02d}{jd:02d}"


def strip_tags(html: str) -> str:
    text = re.sub(r"<[^>]+>", " ", html or "")
    return re.sub(r"\s+", " ", text).strip()


def excerpt(text: str, size: int = 400) -> str:
    t = (text or "").strip().replace("\r", "")
    return t[:size] + ("…" if len(t) > size else "")
