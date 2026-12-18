"""Temel katman: son istek/yanıt kaydı ve saldırı-denemesi telemetrisi, ACTIVE_PHASE, UnifiedResponse, TRANSIENT_RETRY_STATUSES, _to_float.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import contextvars
import importlib.util as _impspec
import json
import logging
import re as _re_http
import requests
import socket
import threading
from typing import Any
from typing import Dict
from typing import Optional
from websecure.core.reporting import add_result
from websecure.core.utils.helpers import as_float
try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]  # opsiyonel bağımlılık


_logger = logging.getLogger("websecure.core.http")


def _emit_egress_degraded(feature: str, reason: str, details: dict | None = None) -> None:
    rec = {'feature': str(feature), 'reason': str(reason)}
    if isinstance(details, dict):
        rec.update({k: v for k, v in details.items() if isinstance(k, str)})
    add_result('egress_degraded', rec)


def is_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

# END:### WEBSECURE FLOW FIX PACK


ACTIVE_PHASE = contextvars.ContextVar("ACTIVE_PHASE", default="discovery")

# ---- Last HTTP exchange capture (per-finding request/response evidence) -------
# Every request through _smart_request records a compact snapshot here, scoped to
# the current thread / async context. scanners/base.report_finding() then attaches
# it to a finding so the report can show, for each vuln: the exact payload, WHERE
# it was injected, and the response that came back ("şu payload şu kısma uygulandı
# şu cevap geldi"). Snapshot is intentionally small (2 KB body snippet).
_LAST_EXCHANGE: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar("_LAST_EXCHANGE", default=None)


def get_last_exchange():
    """Most recent HTTP exchange snapshot for the current context (or None)."""
    return _LAST_EXCHANGE.get()


def _record_exchange(method, url, kwargs, resp, elapsed_ms) -> None:
    """Store a compact snapshot of the just-completed request/response. Never raises."""
    try:
        _hdrs = {}
        _rh = getattr(resp, "headers", {}) or {}
        for _h in ("Content-Type", "Server", "Content-Length", "Location",
                   "Set-Cookie", "WWW-Authenticate", "X-Powered-By"):
            try:
                _v = _rh.get(_h)
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.http._exchange._record_exchange", _swallowed)
                _v = None
            if _v:
                _hdrs[_h] = str(_v)[:300]
        try:
            _body = resp.text or ""
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.http._exchange._record_exchange", _swallowed)
            _body = ""
        _params = kwargs.get("params")
        _data = kwargs.get("data")
        _LAST_EXCHANGE.set({
            "method": str(method).upper(),
            "url": url,
            "status": int(getattr(resp, "status_code", 0) or 0),
            "elapsed_ms": int(elapsed_ms),
            "req_params": dict(_params) if isinstance(_params, dict) else {},
            "req_data": _data if isinstance(_data, (dict, str)) else None,
            "resp_headers": _hdrs,
            "resp_snippet": _body[:2048],
        })
        # Feed the WAF-bypass ML scorer: if this request carried a creative bypass
        # payload, learn whether it got through (200) or was blocked (403/406/429…)
        # so later requests prioritise the evasions that work on THIS target's WAF.
        try:
            _txt = url
            _p = kwargs.get("params")
            _d = kwargs.get("data")
            if _p:
                _txt += " " + str(_p)
            if _d:
                _txt += " " + str(_d)
            from websecure.core.waf_bypass import (
                classify_bypass_strategy as _cbs,
                get_global_scorer as _ggs,
                WAF_BLOCK_STATUS as _WBS,
            )
            _strat = _cbs(_txt)
            if _strat:
                _st = int(getattr(resp, "status_code", 0) or 0)
                _ggs().record_attempt(
                    _strat, blocked=(_st in _WBS),
                    status_code=_st, response_time_ms=float(elapsed_ms),
                )
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.http._exchange._record_exchange", _swallowed)

        # Attack-attempt telemetry — record WHICH payload was tried at WHICH input
        # and WHAT came back, so the report can show a per-location log of attempts
        # (the misses collapsed; the hits also become findings). Only values that
        # actually carry an injection marker are recorded → no crawl/baseline noise.
        try:
            _status_at = int(getattr(resp, "status_code", 0) or 0)
            from urllib.parse import urlparse as _up_at, parse_qsl as _pql_at
            _ep_at = _up_at(url)
            _endpoint_at = (f"{_ep_at.scheme}://{_ep_at.netloc}{_ep_at.path}"
                            if _ep_at.netloc else url.split("?", 1)[0])
            _snip_at = (_body or "")[:600]
            _did_at = False
            # query/body params sent via params=/data=
            for _src_at in (_params, _data):
                if isinstance(_src_at, dict):
                    for _k_at, _v_at in _src_at.items():
                        if isinstance(_v_at, (str, int, float)) and _looks_like_attack_value(_v_at):
                            record_attack_attempt(method, _endpoint_at, _k_at, _v_at, _status_at, _snip_at)
                            _did_at = True
            # payload embedded directly in the URL query string
            if _ep_at.query and _looks_like_attack_value(_ep_at.query):
                for _k_at, _v_at in _pql_at(_ep_at.query):
                    if _looks_like_attack_value(_v_at):
                        record_attack_attempt(method, _endpoint_at, _k_at, _v_at, _status_at, _snip_at)
                        _did_at = True
            # path-based payloads (403-bypass variants, traversal) — no param
            if not _did_at and _looks_like_attack_value(_ep_at.path):
                record_attack_attempt(method, _endpoint_at, "(path)", _ep_at.path, _status_at, _snip_at)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.http._exchange._record_exchange", _swallowed)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._exchange._record_exchange", _swallowed)
_ATTEMPTS_LOCK = threading.Lock()
_ATTEMPTS: Dict[tuple, dict] = {}
_ATTEMPTS_MAX_KEYS = 600
_ATTEMPTS_MAX_PAYLOADS_PER_KEY = 30
_ATTEMPTS_MAX_SAMPLES_PER_KEY = 4
_ATTEMPTS_TOTAL_CAP = 5000          # per-key bookkeeping hard stop

# Markers that flag a value as an injection payload (raw + URL-encoded forms).
_ATTACK_MARK_RE = _re_http.compile(
    r"""['"<>;|`$(){}]|--|/\*|\bUNION\b|\bSELECT\b|\bSLEEP\b|\bWAITFOR\b|"""
    r"""\.\./|\.\.\\|%27|%22|%3c|%3e|%3b|%7c|%00|\$\{|\{\{|javascript:|onerror=|<svg""",
    _re_http.IGNORECASE,
)
_ATTEMPT_BLOCK_STATUS = frozenset({401, 403, 406, 419, 429, 503})


def _looks_like_attack_value(v) -> bool:
    try:
        s = str(v)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._exchange._looks_like_attack_value", _swallowed)
        return False
    return len(s) >= 2 and bool(_ATTACK_MARK_RE.search(s))


def _attempt_outcome(status: int) -> str:
    if status in _ATTEMPT_BLOCK_STATUS:
        return "blocked"
    if status == 0:
        return "error"
    if 500 <= status < 600:
        return "server_error"     # payload may have broken the backend — interesting
    if 200 <= status < 400:
        return "passed"
    return "other"


def record_attack_attempt(method, endpoint, param, payload, status, snippet="") -> None:
    """Record one injection attempt under (method, endpoint, input). Bounded; never raises."""
    try:
        payload = str(payload or "")
        if not payload:
            return
        method = str(method or "GET").upper()
        endpoint = str(endpoint or "")[:300]
        param = str(param or "(url)")[:120]
        key = (method, endpoint, param)
        outcome = _attempt_outcome(int(status or 0))
        pl_short = payload[:200]
        with _ATTEMPTS_LOCK:
            rec = _ATTEMPTS.get(key)
            if rec is None:
                if len(_ATTEMPTS) >= _ATTEMPTS_MAX_KEYS:
                    return
                rec = {"method": method, "endpoint": endpoint, "param": param,
                       "total": 0, "outcomes": {}, "payloads": [], "samples": []}
                _ATTEMPTS[key] = rec
            if rec["total"] >= _ATTEMPTS_TOTAL_CAP:
                return
            rec["total"] += 1
            rec["outcomes"][outcome] = rec["outcomes"].get(outcome, 0) + 1
            if pl_short not in rec["payloads"] and len(rec["payloads"]) < _ATTEMPTS_MAX_PAYLOADS_PER_KEY:
                rec["payloads"].append(pl_short)
            # Keep a few full samples; prefer interesting outcomes over plain blocks.
            if len(rec["samples"]) < _ATTEMPTS_MAX_SAMPLES_PER_KEY or outcome in ("server_error", "passed"):
                sample = {"payload": pl_short, "status": int(status or 0),
                          "outcome": outcome, "response": str(snippet or "")[:600]}
                rec["samples"].append(sample)
                if len(rec["samples"]) > _ATTEMPTS_MAX_SAMPLES_PER_KEY + 3:
                    # bound: drop the oldest plain-blocked sample
                    for _i, _s in enumerate(rec["samples"]):
                        if _s.get("outcome") == "blocked":
                            rec["samples"].pop(_i)
                            break
                    else:
                        rec["samples"].pop(0)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._exchange.record_attack_attempt", _swallowed)


def snapshot_attack_attempts() -> list:
    """Render-ready list of attack-attempt aggregates, sorted by volume."""
    try:
        with _ATTEMPTS_LOCK:
            out = [{
                "method": r["method"], "endpoint": r["endpoint"], "param": r["param"],
                "total": r["total"], "outcomes": dict(r["outcomes"]),
                "payloads": list(r["payloads"]), "samples": list(r["samples"]),
            } for r in _ATTEMPTS.values()]
        out.sort(key=lambda r: r["total"], reverse=True)
        return out
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._exchange.snapshot_attack_attempts", _swallowed)
        return []


def clear_attack_attempts() -> None:
    with _ATTEMPTS_LOCK:
        _ATTEMPTS.clear()
_HTTPX_AVAILABLE = _impspec.find_spec("httpx") is not None
def _to_float(s: Any, default: Optional[float] = None) -> Optional[float]:
    """Negatif olmayan sayı (rps / Retry-After) — tek kaynak as_float üzerine."""
    v = as_float(s, None)
    return v if v is not None and v >= 0 else default


def _to_http_version_from_requests(resp: requests.Response) -> str:
    ver = getattr(getattr(resp, "raw", None), "version", None)
    if ver == 10:
        return "HTTP/1.0"
    if ver == 11:
        return "HTTP/1.1"
    if ver == 20:
        return "HTTP/2"
    return "HTTP/1.x"


def _to_http_version_from_httpx(resp: "httpx.Response") -> str:  # type: ignore
    v = getattr(resp, "http_version", None)
    if isinstance(v, str) and v.upper().startswith("HTTP/"):
        return v.upper()
    return "HTTP/2" if getattr(resp, "is_http2", False) else "HTTP/1.1"


# ---------------------------------------------------------------------------
# Birleştirilmiş yanıt
# ---------------------------------------------------------------------------

class UnifiedResponse:
    def __init__(self, raw: Any, driver: str):
        self._raw = raw
        self.driver = driver  # "requests" | "httpx"

        if driver == "requests":
            r = raw
            self.status_code = int(getattr(r, "status_code", 0) or 0)
            self.headers = dict(getattr(r, "headers", {}) or {})
            self.text = getattr(r, "text", "") or ""
            self.content = getattr(r, "content", b"") or b""
            self.url = getattr(r, "url", "") or ""
            self.elapsed = getattr(r, "elapsed", None)
            self.ok = bool(getattr(r, "ok", self.status_code < 400))
            self.reason = getattr(r, "reason", "")
            self.http_version = _to_http_version_from_requests(r)
            self.raw = r
        else:
            hr = raw
            self.status_code = int(getattr(hr, "status_code", 0) or 0)
            self.headers = dict(getattr(hr, "headers", {}) or {})
            self.text = str(getattr(hr, "text", "") or "")
            self.content = bytes(getattr(hr, "content", b"") or b"")
            self.url = str(getattr(hr, "url", "") or "")
            self.elapsed = getattr(hr, "elapsed", None)
            self.ok = bool(getattr(hr, "is_success", self.status_code < 400))
            self.reason = getattr(hr, "reason_phrase", "")
            self.http_version = _to_http_version_from_httpx(hr)
            self.raw = None

    def json(self) -> Any:
        raw_json = getattr(self._raw, "json", None)
        if callable(raw_json):
            return raw_json()
        return json.loads(self.text or "{}")


# ---------------------------------------------------------------------------
# Retry Politikası
# ---------------------------------------------------------------------------

# Yalnız geçici altyapı yanıtları yeniden denenir. 500 BİLİNÇLİ OLARAK yok:
# tarayıcıda 500 bir saldırı sinyalidir (SQL/şablon hatası) — yeniden denemek
# istek sayısını katlar, urllib3 raise_on_status ile de yanıtı RetryError'a
# çevirip tarayıcıdan gizler.
TRANSIENT_RETRY_STATUSES: tuple[int, ...] = (429, 502, 503, 504)
