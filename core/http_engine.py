# -*- coding: utf-8 -*-
"""موتور HTTP ناهمگام سایه — حالت‌های fast و stealth + ترمز اضطراری"""
import asyncio
import random
import time

import httpx

from core.config import MODES


class EngineError(Exception):
    pass


class SiteDistress(EngineError):
    """سایت زیر فشار در می‌آید — ادامه ممیزی غیرمسئولانه است"""


class WafBlocked(EngineError):
    """WAF ترافیک ما را مسدود کرده است"""


class RequestBudgetExceeded(EngineError):
    pass


class EngineAborted(EngineError):
    pass


WAF_MARKERS = [
    "cf-error-details", "attention required! | cloudflare",
    "sucuri website firewall", "access denied - sucuri",
    "mod_security", "blocked by the firewall", "request blocked by",
]


class Response:
    __slots__ = ("status", "headers", "text", "elapsed", "url")

    def __init__(self, status, headers, text, elapsed, url):
        self.status = status
        self.headers = headers or {}
        self.text = text or ""
        self.elapsed = elapsed
        self.url = url

    @property
    def location(self) -> str:
        for k, v in self.headers.items():
            if k.lower() == "location":
                return v
        return ""

    @property
    def set_cookie(self) -> str:
        return "; ".join(v for k, v in self.headers.items() if k.lower() == "set-cookie")

    def header(self, name) -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return ""


class HTTPEngine:
    def __init__(self, base_url, mode="fast", timeout=15.0, max_requests=6000,
                 uas=None, concurrency=None, verify_tls=True):
        self.base = base_url.rstrip("/")
        self.mode = mode
        m = MODES[mode]
        self.min_delay, self.max_delay = m["min_delay"], m["max_delay"]
        self.limit = concurrency or m["concurrency"]
        self.sem = asyncio.Semaphore(self.limit)
        self.max_requests = max_requests
        self.uas = uas or ["Mozilla/5.0 (X11; Linux x86_64) Sayeh/1.0"]
        self._fast_ua = random.choice(self.uas)
        self.stats = {"requests": 0, "net_errors": 0, "throttled": 0, "start": time.time()}
        self.consec_bad = 0
        self.throttle_hits = 0
        self.stopped = False
        self.client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=verify_tls,
            headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "fa-IR,fa;q=0.9,en;q=0.8",
            },
        )

    # ------------------------------------------------------------------
    def _next_ua(self):
        if self.mode == "fast":
            return self._fast_ua
        return random.choice(self.uas)

    async def _throttle(self):
        if self.max_delay > 0:
            await asyncio.sleep(random.uniform(self.min_delay, self.max_delay))

    def _check_response_sanity(self, status, text):
        low = (text or "")[:4000].lower()
        for marker in WAF_MARKERS:
            if marker in low:
                raise WafBlocked(f"پاسخ مسدودساز WAF مشاهده شد ({marker})")
        if status >= 500:
            self.consec_bad += 1
        elif status > 0:
            self.consec_bad = 0
        if self.consec_bad >= 8:
            self.stopped = True
            raise SiteDistress("۸ پاسخ خطای سرور پشت سر هم — سایت اذیت می‌شود")

    # ------------------------------------------------------------------
    async def request(self, method, path, *, data=None, content=None, headers=None,
                      follow=False, timeout=None):
        if self.stopped:
            raise EngineAborted("موتور متوقف شده است")
        if self.stats["requests"] >= self.max_requests:
            self.stopped = True
            raise RequestBudgetExceeded(f"سقف {self.max_requests} درخواست پر شد")

        if path.startswith(("http://", "https://")):
            url = path
        else:
            url = self.base + (path if path.startswith("/") else "/" + path)
        h = {"User-Agent": self._next_ua()}
        if headers:
            h.update(headers)

        async with self.sem:
            await self._throttle()
            try:
                r = await self.client.request(
                    method, url, data=data, content=content, headers=h,
                    follow_redirects=follow, timeout=timeout,
                )
            except httpx.HTTPError:
                self.stats["net_errors"] += 1
                self.consec_bad += 1
                if self.consec_bad >= 8:
                    self.stopped = True
                    raise SiteDistress("خطاهای شبکه پشت سر هم — قطعی یا فیلتر")
                return Response(0, {}, "", 0.0, url)

            self.stats["requests"] += 1
            if r.status_code == 429:
                self.throttle_hits += 1
                self.stats["throttled"] += 1
                if self.throttle_hits > 25:
                    self.stopped = True
                    raise WafBlocked("محدودیت نرخ (429) بیش از حد تکرار شد — IP احتمالا محدود است")
                if self.mode == "fast":
                    await asyncio.sleep(1.5)

            check_body = ""
            if r.status_code in (403, 429, 503) or r.status_code >= 500:
                if len(r.content) < 300000:
                    check_body = r.text
            self._check_response_sanity(r.status_code, check_body)

            elapsed = r.elapsed.total_seconds() if r.elapsed else 0.0
            return Response(r.status_code, dict(r.headers), r.text, elapsed, str(r.url))

    async def get(self, path, **kw):
        return await self.request("GET", path, **kw)

    async def post(self, path, **kw):
        return await self.request("POST", path, **kw)

    async def post_login(self, user, password, path="/wp-login.php"):
        """ارسال فرم ورود وردپرس"""
        form = {
            "log": user, "pwd": password, "wp-submit": "Log In",
            "redirect_to": self.base + "/wp-admin/", "testcookie": "1",
        }
        return await self.request("POST", path, data=form)

    async def post_xml(self, body: str):
        return await self.request(
            "POST", "/xmlrpc.php", content=body.encode("utf-8"),
            headers={"Content-Type": "text/xml"},
        )

    def clear_cookies(self):
        try:
            self.client.cookies.clear()
        except Exception:
            pass

    async def aclose(self):
        try:
            await self.client.aclose()
        except Exception:
            pass
