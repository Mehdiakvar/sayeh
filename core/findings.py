# -*- coding: utf-8 -*-
"""مدل‌های یافته و مسیر حمله"""
from dataclasses import dataclass, field

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_FA = {
    "CRITICAL": "بحرانی", "HIGH": "بالا", "MEDIUM": "متوسط",
    "LOW": "کم", "INFO": "اطلاعاتی",
}
SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 6, "LOW": 2, "INFO": 0}

STATUS_FA = {
    "VERIFIED": "اثبات‌شده", "FEASIBLE": "ممکن (زنجیره باز)",
    "BLOCKED": "مسدود", "N-A": "غیرقابل‌اجرا / بی‌ربط",
}


@dataclass
class Finding:
    fid: str
    title: str
    severity: str
    category: str
    description: str = ""
    evidence: str = ""
    fix: str = ""
    cve: list = field(default_factory=list)
    source: str = ""


class FindingStore:
    def __init__(self):
        self.items = []

    def add(self, **kw) -> Finding:
        fid = kw.get("fid")
        for f in self.items:
            if f.fid == fid:
                return f
        if kw.get("severity") not in SEVERITIES:
            kw["severity"] = "INFO"
        f = Finding(**kw)
        self.items.append(f)
        return f

    def get(self, fid):
        for f in self.items:
            if f.fid == fid:
                return f
        return None

    def counts(self) -> dict:
        c = {s: 0 for s in SEVERITIES}
        for f in self.items:
            c[f.severity] += 1
        return c

    def sorted(self):
        return sorted(self.items, key=lambda f: SEVERITIES.index(f.severity))


@dataclass
class AttackPath:
    pid: str
    name: str
    description: str
    status: str  # VERIFIED / FEASIBLE / BLOCKED / N-A
    chain: list = field(default_factory=list)
    recommendation: str = ""
    details: str = ""
