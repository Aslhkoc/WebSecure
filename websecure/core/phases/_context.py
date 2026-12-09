"""
websecure.core.phases._context
-------------------------------
Scan mode constants and scan context dataclass.
These are pure data structures with no internal dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


class ScanMode:
    NORMAL = "normal"
    DETAILED = "detailed"
    AUTHENTICATED = "authenticated"
    DEEP = "deep"


@dataclass
class ScanContext:
    url: str = ""
    scheme: str = ""
    config: Dict[str, Any] | None = None
    driver: Any = None
    session: Any = None
    results: Dict[str, Any] | None = None
    detailed: bool = False
    save_report: bool = False
    debug: bool = False
    logger: Any = None
    # Faz runner'ları hedefi farklı adlarla okur (target / base_url / url). Eskiden
    # bu iki alan YOKTU → main'in gerçek ScanContext yolunda `getattr(ctx, "target")
    # or getattr(ctx, "base_url")` boş dönüyor, ör. open_redirect fazı başlık basıp
    # SESSİZCE hiçbir şey yapmadan çıkıyordu (O7b tur-2). Boşsa url'den doldurulur.
    target: str = ""
    base_url: str = ""

    def __post_init__(self):
        if self.config is None:
            self.config = {}
        if self.results is None:
            self.results = {}
        if not self.target:
            self.target = self.url
        if not self.base_url:
            self.base_url = self.url

    @property
    def endpoints(self):
        return self.results.get("endpoints", [])
