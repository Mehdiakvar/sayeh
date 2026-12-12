# -*- coding: utf-8 -*-
"""ارکستراتور اسکن سایه — اجرای فازها و تولید گزارش"""
import asyncio
import time

from core import config
from core.config import DEFAULTS
from core.findings import FindingStore
from core.http_engine import HTTPEngine, SiteDistress, WafBlocked, RequestBudgetExceeded, EngineAborted
from core.utils import normalize_url, extract_domain, jalali_now, jalali_date_slug
from modules import recon, enumeration, defenses, sensitive, exploit, attackpaths
from report.html_report import render_report


class Scanner:
    def __init__(self, url, opts=None):
        self.opts = dict(opts or {})
        self.base = normalize_url(url)
        self.domain = extract_domain(self.base)
        self.findings = FindingStore()
        self.ctx = {
            "findings": self.findings,
            "base": self.base,
            "domain": self.domain,
            "scan_meta": {
                "mode": self.opts.get("mode", "fast"),
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "jalali_date": jalali_now(),
            },
        }

    def log(self, msg):
        print(msg, flush=True)

    # ------------------------------------------------------------------
    async def _detect_scheme(self):
        """اگر https در دسترس نبود، به http برگرد"""
        import httpx
        try:
            async with httpx.AsyncClient(follow_redirects=False, timeout=8) as c:
                await c.get(self.base + "/")
            return self.base
        except httpx.HTTPError:
            alt = "http://" + self.base.split("://", 1)[1]
            if not self.base.startswith("http://"):
                self.log(f"[!] https در دسترس نیست؛ ادامه با {alt}")
                return alt
            return self.base

    async def run(self):
        meta = self.ctx["scan_meta"]
        started = time.time()
        self.log("")
        self.log(f"هدف: {self.domain}   |   حالت: {meta['mode']}")

        base = await self._detect_scheme()
        self.ctx["base"] = self.base = base
        uas = config.load_data("user_agents.json") or ["Mozilla/5.0 (X11; Linux x86_64) Sayeh"]

        cfg = dict(DEFAULTS)
        cfg["bruteforce"] = not self.opts.get("skip_bruteforce")
        cfg["login_tests"] = not self.opts.get("no_login_tests")
        cfg["full_plugins"] = self.opts.get("full")
        if meta["mode"] == "stealth":
            # در حالت مخفی، پروب دومِ وجود پوشه حذف می‌شود تا حجم ترافیک نصف شود
            cfg["plugin_dir_fallback"] = False
            self.log("[i] حالت مخفی: جارو فقط با readme.txt انجام می‌شود (نصف شدن ترافیک)")

        engine = HTTPEngine(
            base, mode=meta["mode"], timeout=DEFAULTS["timeout"],
            max_requests=self.opts.get("max_requests", DEFAULTS["max_requests"]),
            uas=uas,
        )

        partial, partial_reason = False, ""
        try:
            await recon.run(engine, self.ctx, cfg, self.log)
            if not self.ctx.get("is_wp"):
                meta["duration"] = round(time.time() - started, 1)
                meta["requests"] = engine.stats["requests"]
                meta["not_wp"] = True
                await engine.aclose()
                return self._finish(engine, started)

            await enumeration.run(engine, self.ctx, cfg, self.log)
            await defenses.run(engine, self.ctx, cfg, self.log)
            await sensitive.run(engine, self.ctx, cfg, self.log)
            await exploit.run(engine, self.ctx, cfg, self.log)
        except (SiteDistress, WafBlocked, RequestBudgetExceeded, EngineAborted) as e:
            partial = True
            partial_reason = str(e)
        except KeyboardInterrupt:
            partial = True
            partial_reason = "کاربر لغو کرد"

        meta["partial"] = partial
        meta["partial_reason"] = partial_reason
        await engine.aclose()
        return self._finish(engine, started)

    # ------------------------------------------------------------------
    def _finish(self, engine, started):
        meta = self.ctx["scan_meta"]
        meta["duration"] = round(time.time() - started, 1)
        meta["requests"] = engine.stats["requests"]
        meta["net_errors"] = engine.stats["net_errors"]

        # مسیرهای حمله و حکم نهایی
        paths, verdict, score = attackpaths.build(self.ctx)
        self.ctx["paths"] = paths
        self.ctx["verdict"] = verdict
        self.ctx["score"] = score

        # گزارش
        out = self.opts.get("output") or None
        if not out:
            from core.config import REPORTS_DIR
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            out = str(REPORTS_DIR / f"sayeh-{self.domain}-{jalali_date_slug()}.html")
        html = render_report(self.ctx, paths, verdict, score)
        with open(out, "w", encoding="utf-8") as f:
            f.write(html)

        return {
            "report": out,
            "is_wp": self.ctx.get("is_wp", False),
            "verdict": verdict,
            "score": score,
            "counts": self.findings.counts(),
            "paths": paths,
            "requests": meta["requests"],
            "duration": meta["duration"],
            "partial": meta.get("partial", False),
        }
