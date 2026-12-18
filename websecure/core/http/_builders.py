"""Yardımcı kurucular: verify_for_phase, note_http_response, RateLimiter, jitter, AntiBlockingHTTP, build_http_client/build_session.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import random
import requests
import time
from requests.adapters import HTTPAdapter
from typing import Any
from typing import Dict
from urllib3.util import Retry as Urllib3Retry
from websecure.core.http._lifecycle import (
    _floor_request_timeout,
)
from websecure.core.http._metrics import (
    note_http_response,
)
from websecure.core.http._smart import (
    SmartSession,
)
from websecure.core.http._sessions import (
    _softtls__preflight,
    hardened_session,
)


# ---------------------------------------------------------------------------
# TLS Verify helper for phases (no try/except)
# ---------------------------------------------------------------------------

def verify_for_phase(cfg_or_session, phase: str = "", url: str | None = None) -> bool:
    """
    Faz veya kullanım bağlamına göre TLS doğrulama bayrağını döndür.
    - Varsayılan: doğrulama açık (True).
    - http.insecure_skip_verify True ise kapat (False).
    - URL https ve yol allowlist'e denk geliyorsa 'soft' mod devreye girer:
      preflight (curl/openssl) sertifika hatası işaret ederse False döner.
    """
    # default True
    base_verify = True
    cfg = {}
    if isinstance(cfg_or_session, dict):
        cfg = cfg_or_session
    else:
        # Session olabilir; verify alanını saygıla
        base_verify = bool(getattr(cfg_or_session, "verify", True))
        cfg = getattr(cfg_or_session, "_soft_cfg", {}) if hasattr(cfg_or_session, "_soft_cfg") else {}

    http_cfg = cfg.get("http", {}) if isinstance(cfg, dict) else {}
    if isinstance(http_cfg, dict) and http_cfg.get("insecure_skip_verify") is True:
        return False

    # If URL provided and HTTPS: perform preflight without try/except
    if isinstance(url, str) and url.startswith("https://"):
        # Allowlist path shortcuts for discovery-ish phases
        allowlist = ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml"]
        try_path = url.split("://", 1)[-1]
        try_path = "/" + try_path.split("/", 1)[1] if "/" in try_path else "/"

        # Attempt preflight via soft TLS helpers
        verdict, why = _softtls__preflight(url, int(http_cfg.get("timeout_seconds", 10) or 10))
        if verdict is False and why == "cert":
            return False
        if verdict is None and any(try_path.startswith(p) for p in allowlist):
            return False  # soften when tools absent & on allowlisted probes

    return base_verify


class RateLimiter:
    """Token-bucket rate limiter.

    DEDUP (Madde 4): bucket algoritması artık TEK kaynakta — `rate_controller.TokenBucket`.
    Bu sınıf onu sarar; kendi (önceden kopyalanmış _add_tokens/acquire) bucket döngüsünü
    TAŞIMAZ. http'ye özgü clamp'ler korundu (rps>=0.1, capacity>=1). TokenBucket ayrıca
    capped-sleep (min(wait,0.5)) ile daha responsive bekleme sunar (aynı efektif rate).
    """
    def __init__(self, rps: float, burst: int = 4):
        from websecure.core.rate_controller import TokenBucket
        self.rps = max(0.1, float(rps))
        self.capacity = max(1, int(burst))
        self._bucket = TokenBucket(rate=self.rps, burst=self.capacity)

    def acquire(self) -> None:
        self._bucket.acquire(block=True)

def jitter_delay(jitter_range_ms: list[int] | tuple[int,int] | int | None) -> float:
    if jitter_range_ms is None:
        return 0.0
    if isinstance(jitter_range_ms, int):
        return random.uniform(0.0, jitter_range_ms/1000.0)
    if isinstance(jitter_range_ms, (list, tuple)) and len(jitter_range_ms) >= 2:
        a, b = float(jitter_range_ms[0])/1000.0, float(jitter_range_ms[1])/1000.0
        if b < a: a, b = b, a
        return random.uniform(a, b)
    return 0.0


class AntiBlockingHTTP:
    def __init__(self, session: requests.Session, policy: Dict[str, Any]):
        self.s = session
        self.policy = policy or {}
        rps = float(self.policy.get("rps", 1.0))
        burst = int(self.policy.get("burst", 4))
        self.rl = RateLimiter(rps, burst)
        self.jitter = self.policy.get("jitter_ms", [0,0])
        self.backoff_factor = float(self.policy.get("backoff_factor", 2.0))
        self.respect_retry_after = bool(self.policy.get("respect_retry_after", True))
        self.idempotent_only = bool(self.policy.get("suppress_non_idempotent_at_start", False))
        self._penalty = 0.0  # seconds

    def _sleep_policy(self, method: str) -> None:
        if self.idempotent_only and method.upper() not in ("GET","HEAD","OPTIONS"):
            # non-idempotent bastırma: istek anında hafif bekleme
            time.sleep(0.150)
        jd = jitter_delay(self.jitter)
        if jd > 0:
            time.sleep(jd)
        if self._penalty > 0:
            time.sleep(self._penalty)

    def _adjust_on_response(self, status: int, headers: Dict[str, Any]) -> None:
        if status == 429:
            lower_headers = {k.lower(): v for k, v in headers.items()}
            if self.respect_retry_after and "retry-after" in lower_headers:
                ra = lower_headers["retry-after"]
                if isinstance(ra, str) and ra.isdigit():
                    self._penalty = max(self._penalty, float(int(ra)))
            else:
                self._penalty = max(self._penalty * self.backoff_factor, 1.0)
        elif status == 403:
            self._penalty = max(self._penalty * self.backoff_factor, 2.0)
        elif 200 <= status < 300:
            # Yavaşça toparla
            self._penalty = max(0.0, self._penalty / max(1.5, self.backoff_factor))

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        self.rl.acquire()
        self._sleep_policy(method)
        # Always finite: default off-Tor when timeout omitted, raise to floor on Tor.
        kwargs["timeout"] = _floor_request_timeout(kwargs.get("timeout"))
        t0 = time.monotonic()
        resp = self.s.request(method=method, url=url, **kwargs)
        rt_ms = int((time.monotonic() - t0)*1000)
        note_http_response(getattr(resp, "status_code", 0), rt_ms)
        self._adjust_on_response(getattr(resp, "status_code", 0), getattr(resp, "headers", {}))
        return resp


def build_http_client(cfg: Dict[str, Any]) -> AntiBlockingHTTP:
    ab_cfg = dict((cfg.get("anti_blocking") or {}).get("http") or {})
    # Ani istek kotası (burst) — hız (rps) ile AYNI öncelik: anti_blocking.http →
    # network.rate_limits (bkz. _policy.configure_request_rate). Eskiden
    # network.rate_limits.burst hiç okunmuyordu.
    if ab_cfg.get("burst") in (None, ""):
        _net_burst = ((cfg.get("network") or {}).get("rate_limits") or {}).get("burst")
        if _net_burst not in (None, ""):
            ab_cfg["burst"] = _net_burst
    # P4 fix: pass full cfg so hardened_session() can read top-level waf/tls/privacy keys.
    sess = hardened_session(cfg)
    return AntiBlockingHTTP(sess, ab_cfg)


def build_session(cfg: dict) -> SmartSession:
    """Build a production-ready SmartSession from config (used by phases and scanners)."""
    s = SmartSession()
    http_cfg = (cfg or {}).get("http", {}) or {}
    connect_timeout = float(http_cfg.get("connect_timeout", 15))
    read_timeout = float(http_cfg.get("read_timeout", 15))
    backoff = float(http_cfg.get("backoff_factor", 0.3))
    max_retries = int(http_cfg.get("max_retries", 1))

    retry = Urllib3Retry(
        total=max_retries,
        connect=max_retries if http_cfg.get("retry_on_connect", True) else 0,
        read=max_retries if http_cfg.get("retry_on_read", True) else 0,
        status=max_retries,
        allowed_methods=frozenset({"GET", "HEAD", "OPTIONS", "POST"}),
        status_forcelist=tuple(http_cfg.get("retry_on_status", [502, 503, 504])),
        backoff_factor=backoff,
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=32, pool_maxsize=64)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    # stash default timeout tuple on session for uniform use
    s.request_timeout = (connect_timeout, read_timeout)  # type: ignore[attr-defined]
    s.verify = bool(http_cfg.get("tls_verify", True))
    return s
