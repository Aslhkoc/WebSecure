"""Oturum fabrikası: SoftTLS ön kontrolü + SoftTLSSession, hardened_session, instrument_requests_session.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import json
import logging
import os as _os
import requests
import shutil as _shutil
import subprocess as _subprocess
import time
import urllib.parse as _uparse
import uuid
from requests.adapters import HTTPAdapter
from typing import Any
from typing import Mapping
from typing import Optional
from urllib.parse import urlparse as _urlparse
from urllib3.util import Retry as Urllib3Retry
from websecure.core.reporting import _now_iso
from websecure.core.reporting import add_result
from websecure.core.reporting import counters_add_bytes
from websecure.core.reporting import counters_inc
from websecure.core.utils import get_logging_prefs
from websecure.core.waf_bypass import WAFBypassAdapter
from websecure.core.http._exchange import (
    TRANSIENT_RETRY_STATUSES,
)
from websecure.core.http._lifecycle import (
    _floor_request_timeout,
)
from websecure.core.http._metrics import (
    _hook_record_status,
    _normalize_endpoint_for_metrics,
    _redact_headers_for_log,
    _should_sample,
    get_trace_id,
)
from websecure.core.http._smart import (
    SmartSession,
)


def _softtls__have(cmd: str) -> bool:
    return _shutil.which(cmd) is not None

def _softtls__curl_tls_ok(url: str, timeout_s: int) -> tuple[bool|None, str]:
    # Returns (True,"") if TLS verified, (False,"cert") on certificate error,
    # (False,"other") on other failures, (None,"") if curl not available.
    if not _softtls__have("curl"):
        return (None, "")
    # -I: HEAD, -sS: silent, --max-time: timeout, -o /dev/null: drop body
    cp = _subprocess.run(
        ["curl", "-I", "-sS", "--max-time", str(int(timeout_s)), url, "-o", _os.devnull],
        stdout=_subprocess.PIPE, stderr=_subprocess.PIPE, text=True, check=False
    )
    if cp.returncode == 0:
        return (True, "")
    err = (cp.stderr or "").lower()
    cert_markers = (
        "ssl certificate problem", "self signed certificate",
        "unable to get local issuer certificate", "certificate verify failed",
        "certification path", "host name does not match"
    )
    if any(m in err for m in cert_markers):
        return (False, "cert")
    return (False, "other")

def _softtls__openssl_tls_ok(url: str, timeout_s: int) -> tuple[bool|None, str]:
    if not _softtls__have("openssl"):
        return (None, "")
    p = _uparse.urlparse(url)
    host = p.hostname or ""
    port = p.port or (443 if p.scheme == "https" else 80)
    if not host or port != 443 or p.scheme != "https":
        return (True, "")  # Not an HTTPS TLS check scenario
    # Use s_client to verify chain; -verify_return_error will nonzero on failures
    cp = _subprocess.run(
        ["openssl", "s_client", "-verify_return_error", "-servername", host, "-connect", f"{host}:443"],
        input="", text=True, stdout=_subprocess.PIPE, stderr=_subprocess.PIPE, check=False
    )
    if cp.returncode == 0:
        return (True, "")
    err = (cp.stderr or cp.stdout or "").lower()
    cert_markers = ("self signed certificate", "unable to get local issuer certificate",
                    "certificate verify failed", "verify error", "host name mismatch")
    if any(m in err for m in cert_markers):
        return (False, "cert")
    return (False, "other")

def _softtls__preflight(url: str, timeout_s: int = 6) -> tuple[bool|None, str]:
    # Prefer curl, then openssl; return (True/False/None, reason)
    r, why = _softtls__curl_tls_ok(url, timeout_s)
    if r is not None:
        return r, why
    r2, why2 = _softtls__openssl_tls_ok(url, timeout_s)
    return r2, why2

class SoftTLSSession(requests.Session):
    """
    requests.Session türevi: TLS doğrulama varsayılan açık (self.verify=True).
    Eğer ön-kontrol (preflight) sertifika hatası işaret ederse sadece o istek için
    verify=False'a yumuşatır. try/except yoktur; preflight süreçleri alt süreçlerle yapılır.
    """
    def __init__(self, cfg: Mapping[str, Any] | None = None):
        super().__init__()
        self._soft_cfg = dict(cfg or {})
        # keep .verify as configured by hardened_session
        self._soft_enabled = bool(((self._soft_cfg.get("tls") or {}).get("soft_fail", True)))
        self._soft_timeout = int(((self._soft_cfg.get("http") or {}).get("timeout_seconds", 10)))

        # Allowlisted path prefixes for soft TLS on certificate problems/unavailability
        tls_node = (self._soft_cfg.get("tls") or {}) if isinstance(self._soft_cfg, dict) else {}
        allow = tls_node.get("soft_allowlist") if isinstance(tls_node, dict) else None
        if isinstance(allow, (list, tuple)):
            self._soft_allow = [str(x) for x in allow if isinstance(x, (str, bytes)) and str(x).strip()]
        else:
            # Sensible defaults if not configured
            self._soft_allow = ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml"]


    def get_redirect_target(self, resp):
        # SmartSession ile aynı kural: otomatik yönlendirme site dışına çıkmaz.
        from websecure.core.http._smart import onsite_redirect_target
        return onsite_redirect_target(resp, super().get_redirect_target(resp))

    def request(self, method, url, **kwargs):  # type: ignore[override]
        # respect explicit kw verify default, but allow soft-fail override
        verify_kw = kwargs.pop("verify", getattr(self, "verify", True))
        if self._soft_enabled:
            sch = (url or "").split(":",1)[0].lower() if isinstance(url, str) else ""
            if sch == "https" and bool(verify_kw):
                verdict, why = _softtls__preflight(url, self._soft_timeout)
                if verdict is False and why == "cert":
                    verify_kw = False  # soften only on certificate problems
                elif verdict is None:
                    # Preflight unavailable; allowlisted paths get soft-verify
                    try_path = ""
                    if isinstance(url, str):
                        try_path = _urlparse(url).path or "/"
                    for pref in self._soft_allow:
                        if try_path.startswith(pref):
                            verify_kw = False
                            break
        kwargs["verify"] = verify_kw
        # Guarantee a finite per-request timeout (default off-Tor when omitted,
        # floor on Tor) so a stalled connection can't hang the phase forever.
        kwargs["timeout"] = _floor_request_timeout(kwargs.get("timeout"))
        return super().request(method, url, **kwargs)
# ================= /SoftTLS Preflight =================


def hardened_session(cfg: Optional[Mapping[str, Any]] = None) -> requests.Session:
    """
    Returns a production-ready, hardened requests.Session.
    Integrates WAF Bypass if configured, otherwise standard hardening.
    When tls.soft_fail is True, uses SoftTLSSession to gracefully handle
    certificate errors without completely disabling TLS verification.
    """
    c = dict(cfg or {})

    # 1. Determine base session class: SoftTLS or Smart
    tls_cfg = c.get("tls") if isinstance(c, dict) else {}
    use_soft_tls = bool((tls_cfg or {}).get("soft_fail", False)) if isinstance(tls_cfg, dict) else False

    # 1. WAF Evasion Check
    if c.get("waf", {}).get("enabled"):
        # Mount WAFBypassAdapter on a SmartSession (preserves circuit-breaker + identity rotation)
        s: requests.Session = SmartSession()
        # Retry + havuz, WAF'sız dal ile aynı: varsayılan HTTPAdapter havuzu 10'luk
        # ve retry'sız → eşzamanlı fazlarda "Connection pool is full" + geçici
        # 502/503/504'te kayıp istek (keşif sayfası düşüyordu).
        adapter: HTTPAdapter = WAFBypassAdapter(
            max_retries=Urllib3Retry(
                total=3,
                backoff_factor=0.5,
                status_forcelist=TRANSIENT_RETRY_STATUSES,
                allowed_methods=["GET", "POST", "HEAD", "OPTIONS"],
                raise_on_status=False,
            ),
            pool_connections=100,
            pool_maxsize=100,
        )
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        # Add basic headers
        s.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
            "Accept": "*/*"
        })
    elif use_soft_tls:
        # SoftTLSSession: runs preflight to detect cert errors, auto-softens verify per request
        s = SoftTLSSession(c)
    else:
        # SmartSession wires _smart_request (circuit breaker, identity rotation, live monitor)
        s = SmartSession()

    # 2. Add Timeouts & Retries (via adapter if not WAF)
    # (Note: WAF adapter wraps requests so it might handle retries differently,
    # but we should ensure base resilience)
    if not c.get("waf", {}).get("enabled"):
        retry = Urllib3Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=TRANSIENT_RETRY_STATUSES,
            allowed_methods=["GET", "POST", "HEAD", "OPTIONS"],
            raise_on_status=False,  # tükenince son yanıtı döndür, RetryError fırlatma
        )
        # Use larger pool sizes to prevent "Connection pool full" warnings under Tor/concurrent scans
        adapter = HTTPAdapter(max_retries=retry, pool_connections=100, pool_maxsize=100)
        s.mount("https://", adapter)
        s.mount("http://", adapter)

    return s


def instrument_requests_session(session: requests.Session, cfg: Mapping[str, Any] | None = None) -> None:
    if getattr(session, "_websec_instrumented", False):
        return
    lg = get_logging_prefs(cfg or {})
    if not lg.get("structured") or not lg.get("http_json"):
        session._websec_instrumented = True  # type: ignore[attr-defined]
        return

    req_id_header = lg.get("req_id_header") or "X-Request-Id"
    trace_id_header = lg.get("trace_id_header") or "X-Trace-Id"
    sample_rate = float(lg.get("sample_rate") or 1.0)
    include_headers = bool(lg.get("include_headers"))
    include_query = bool(lg.get("include_query", True))

    orig = session.request

    def _emit(event: dict) -> None:
        logging.getLogger("websec.http").info(json.dumps(event, ensure_ascii=False))

    def wrapped(method, url, **kw):
        if not _should_sample(sample_rate):
            return orig(method, url, **kw)
        start = time.time()
        rid = kw.pop("req_id", None) or uuid.uuid4().hex
        tr = kw.pop("trace_id", None) or get_trace_id()
        headers = dict(kw.get("headers") or {})
        headers.setdefault(req_id_header, rid)
        if tr:
            headers.setdefault(trace_id_header, tr)
        kw["headers"] = headers
        ev = {
            "ts": _now_iso(),
            "event": "http.request",
            "req_id": rid,
            "trace_id": tr,
            "method": str(method).upper(),
            "url": url if include_query else url.split("?", 1)[0],
            "driver": "requests",
        }
        if include_headers:
            ev["headers"] = _redact_headers_for_log(headers)
        _emit(ev)

        resp = orig(method, url, **kw)
        dur = int(((time.time() - start) * 1000))
        ev2 = {
            "ts": _now_iso(),
            "event": "http.response",
            "req_id": rid,
            "trace_id": tr,
            "status": int(getattr(resp, "status_code", 0) or 0),
            "elapsed_ms": dur,
            "bytes": int(len(getattr(resp, "content", b"") or b"")),
            "http": getattr(getattr(resp, "raw", None), "version", 11),
        }
        _emit(ev2)

        counters_inc("http_requests", 1)
        counters_add_bytes(len(getattr(resp, "content", b"") or b""))
        add_result(
            "http_timing",
            {
                "url": url,
                "endpoint": _normalize_endpoint_for_metrics(url, include_query),
                "method": str(method).upper(),
                "status": int(getattr(resp, "status_code", 0) or 0),
                "rt_ms": dur,
            },
        )
        return _hook_record_status(resp)

    session.request = wrapped  # type: ignore[assignment]
    session._websec_instrumented = True  # type: ignore[attr-defined]
