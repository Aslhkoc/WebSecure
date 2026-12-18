"""HTTP metrikleri: HTTP_METRICS, durum konumları, gecikme histogramı, trace id, oran-limit başlıkları, ALPN/taklit başlıkları.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations
import logging

import contextvars
import random
import threading
import time
from typing import Any
from typing import Mapping
from websecure.core.reporting import add_result
from websecure.core.http._exchange import (
    ACTIVE_PHASE,
)


# ---------------------------------------------------------------------------
# Yardımcılar
# ---------------------------------------------------------------------------

IDEMPOTENT_DEFAULT: frozenset[str] = frozenset({"HEAD", "GET", "OPTIONS"})

_TRACE_CTX: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "websec_trace_id", default=None
)

HTTP_METRICS: dict = {
    "phase": None,
    "requests": 0,
    "errors": 0,
    "2xx": 0,
    "403": 0,
    "429": 0,
    "total": 0,
    "ok_2xx": 0,
    "err_4xx": 0,
    "err_5xx": 0,
    "ban_403": 0,
    "throttle_429": 0,
    "avg_rt_ms": 0.0,
    "crawler_endpoints": 0,
}


# ---------- Per-location status sampler ("nereden 200/3xx/403/429 aldık") ----------
# Bounded: en fazla _HTTP_LOC_CAP farklı (path) tutulur; her path için status-sınıfı
# sayaçları toplanır. results.json'u şişirmeden konum-bazlı trafik dağılımı sağlar.
_HTTP_LOC_CAP = 400
HTTP_STATUS_LOCATIONS: dict[str, dict[str, int]] = {}
_loc_lock = threading.Lock()

def _status_class(code: int) -> str:
    c = int(code or 0)
    if 200 <= c < 300:
        return "2xx"
    if 300 <= c < 400:
        return "3xx"
    if c == 401:
        return "401"
    if c == 403:
        return "403"
    if c == 429:
        return "429"
    if 400 <= c < 500:
        return "4xx"
    if c >= 500:
        return "5xx"
    return "other"

def note_status_location(url: str, code: int) -> None:
    """Kaydı path bazında (query'siz) topla; sınırlı sayıda path tutar."""
    try:
        path = (url or "").split("?", 1)[0]
        if not path:
            return
        cls = _status_class(code)
        with _loc_lock:
            slot = HTTP_STATUS_LOCATIONS.get(path)
            if slot is None:
                if len(HTTP_STATUS_LOCATIONS) >= _HTTP_LOC_CAP:
                    return  # cap aşıldı — yeni path ekleme, mevcutları güncellemeye devam
                slot = {}
                HTTP_STATUS_LOCATIONS[path] = slot
            slot[cls] = int(slot.get(cls, 0)) + 1
            slot["last"] = int(code or 0)
    except Exception as _swallowed:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.http._metrics.note_status_location", _swallowed)


# ---------- Structural Metrics (phase + latency histogram + 403/429 trend) ----------
HTTP_LAT_BUCKETS = ((0,50),(50,100),(100,250),(250,500),(500,1000),(1000,None))
HTTP_LATENCY_HIST: dict[str, int] = {f"{lo}-{hi if hi is not None else '+'}": 0 for (lo,hi) in HTTP_LAT_BUCKETS}
_PHASE_STATS: dict[str, dict] = {}


def _bucket_label(ms: int) -> str:
    val = int(ms)
    for lo, hi in HTTP_LAT_BUCKETS:
        if hi is None and val >= lo:
            return f"{lo}-+"
        if hi is not None and lo <= val < hi:
            return f"{lo}-{hi}"
    return "unknown"


def record_timing_ms(ms: int, status: int, *, content_bytes: int = 0) -> None:
    label = _bucket_label(int(ms))
    HTTP_LATENCY_HIST[label] = int(HTTP_LATENCY_HIST.get(label, 0)) + 1
    phase = ACTIVE_PHASE.get()
    st = _PHASE_STATS.get(phase)
    if st is None:
        _PHASE_STATS[phase] = {
            "start_ts": time.time(),
            "req": 0,
            "bytes": 0,
            "403_timestamps": [],
            "429_timestamps": [],
            "lat_hist": {k:0 for k in HTTP_LATENCY_HIST.keys()},
        }
        st = _PHASE_STATS[phase]
    st["req"] = int(st["req"]) + 1
    st["bytes"] = int(st["bytes"]) + int(content_bytes or 0)
    st["lat_hist"][label] = int(st["lat_hist"].get(label, 0)) + 1
    if int(status) == 403:
        st["403_timestamps"].append(time.time())
    if int(status) == 429:
        st["429_timestamps"].append(time.time())

def get_http_metrics() -> dict:
    total = int(HTTP_METRICS.get("total", 0))
    # [Fix] Gerçek 403 sayacı "ban_403"tur; eski kod boş "403" anahtarını okuyordu
    # (her zaman 0) → 403_ratio hep 0.0 çıkıyordu. Her iki anahtarı da yokla.
    forb = int(HTTP_METRICS.get("ban_403", 0) or HTTP_METRICS.get("403", 0) or 0)
    metrics: dict[str, float] = {
        k: (len(v) if isinstance(v, list) else int(v) if v is not None else 0)
        for k, v in HTTP_METRICS.items()
    }
    metrics["403_ratio"] = round(forb / total, 4) if total else 0.0
    with _loc_lock:
        status_locations = {k: dict(v) for k, v in HTTP_STATUS_LOCATIONS.items()}
    return {
        "counters": metrics,
        "latency_histogram": dict(HTTP_LATENCY_HIST),
        "phases": {k: dict(v) for k,v in _PHASE_STATS.items()},
        "status_locations": status_locations,
    }


def get_trace_id() -> str | None:
    return _TRACE_CTX.get()


def _should_sample(p: float) -> bool:
    pr = max(0.0, min(1.0, float(p)))
    return random.random() < pr


def _normalize_endpoint_for_metrics(url: str, include_query: bool = False) -> str:
    if include_query:
        return url or ""
    return (url or "").split("?", 1)[0]


def _redact_headers_for_log(h: dict) -> dict:
    if not h:
        return {}
    sens = {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-xsrf-token",
        "x-csrf-token",
    }
    out = {}
    for k, v in h.items():
        out[k] = "<redacted>" if str(k).lower() in sens else v
    return out


def record_status(code: int) -> None:
    c = int(code)
    if 200 <= c < 300:
        HTTP_METRICS["2xx"] = int(HTTP_METRICS.get("2xx", 0)) + 1
    elif c == 403:
        HTTP_METRICS["403"] = int(HTTP_METRICS.get("403", 0)) + 1
        ph = ACTIVE_PHASE.get()
        st = _PHASE_STATS.get(ph)
        if st is not None:
            st.setdefault("403_timestamps", []).append(time.time())
    elif c == 429:
        HTTP_METRICS["429"] = int(HTTP_METRICS.get("429", 0)) + 1
        ph = ACTIVE_PHASE.get()
        st = _PHASE_STATS.get(ph)
        if st is not None:
            st.setdefault("429_timestamps", []).append(time.time())


def _hook_record_status(resp: Any):
    code = getattr(resp, "status_code", None)
    if isinstance(code, int):
        record_status(code)
    return resp


def _collect_rate_limit(resp: Any, url: str) -> None:
    # UnifiedResponse ya da requests/httpx response olabilir
    headers = dict(getattr(resp, "headers", {}) or {})
    status = int(getattr(resp, "status_code", 0) or 0)
    if not headers:
        return
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    ra = lower.get("retry-after")
    xl = lower.get("x-ratelimit-limit") or lower.get("ratelimit-limit")
    xr = lower.get("x-ratelimit-remaining") or lower.get("ratelimit-remaining")
    xw = lower.get("x-ratelimit-window") or lower.get("ratelimit-window")
    xrst = lower.get("x-ratelimit-reset") or lower.get("ratelimit-reset")
    if not (ra or xl or xr or xw or xrst):
        return
    add_result(
        "rate_limit_obs",
        {
            "url": url,
            "status": status,
            "retry_after": ra,
            "limit": xl,
            "remaining": xr,
            "window": xw,
            "reset": xrst,
            "http_version": getattr(resp, "http_version", "HTTP/1.x"),
        },
    )


def _alpn_prefs(cfg: Mapping[str, Any] | None) -> tuple[bool, bool]:
    c = dict(cfg or {})
    ab = c.get("anti_blocking") or {}
    tls = (ab.get("tls") or {})
    alpn = [str(x).lower() for x in (tls.get("alpn") or [])]
    if not alpn:
        # fallbacks
        t2 = (c.get("tls") or {})
        alpn = [str(x).lower() for x in (t2.get("alpn") or [])]
    if not alpn:
        net = c.get("network") or {}
        alpn = [str(x).lower() for x in (net.get("alpn") or [])]
    use_h2 = ("h2" in alpn) or ("http/2" in alpn)
    use_h1 = ("http/1.1" in alpn) or (not use_h2)
    return use_h2, use_h1


def _impersonation_headers(profile: str) -> dict:
    """Profil adına karşılık gelen, UA ile TUTARLI tam başlık seti.

    TEK KAYNAK: core.identity_profiles. Profil bir kimlik adıyla eşleşirse o
    kimliğin başlıkları; aile adıyla (chrome/firefox/safari) eşleşirse o aileden
    güncel bir kimlik; hiçbiri değilse rastgele güncel bir kimlik kullanılır.
    """
    from websecure.core.identity_profiles import (
        identity_by_name,
        random_identity,
        BROWSER_IDENTITIES,
    )
    import random as _r

    p = str(profile or "").lower()
    ident = identity_by_name(p)
    if ident is None:
        fam = [bi for bi in BROWSER_IDENTITIES if bi.cffi_profile.startswith(p[:6])] if p else []
        ident = _r.choice(fam) if fam else random_identity(mobile=False)
    return ident.as_headers()


def note_http_response(status: int, rt_ms: int) -> None:
    HTTP_METRICS["total"] += 1
    if 200 <= status < 300:
        HTTP_METRICS["ok_2xx"] += 1
    elif status == 403:
        HTTP_METRICS["ban_403"] += 1
        HTTP_METRICS["err_4xx"] += 1
    elif status == 429:
        HTTP_METRICS["throttle_429"] += 1
        HTTP_METRICS["err_4xx"] += 1
    elif 400 <= status < 500:
        HTTP_METRICS["err_4xx"] += 1
    elif status >= 500:
        HTTP_METRICS["err_5xx"] += 1
    # simple rolling avg
    n = HTTP_METRICS["total"]
    HTTP_METRICS["avg_rt_ms"] = ((HTTP_METRICS["avg_rt_ms"] * (n - 1)) + rt_ms) / n
