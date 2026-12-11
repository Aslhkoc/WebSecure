"""Merkez istek yolu: _smart_request ve SmartSession; CAPTCHA ara katmanı, erişim-blok sınıflandırma, HProfile köprüsü.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import requests
import time
from websecure.core.circuit_breaker import cb_wait_check as _cb_wait_check
from websecure.core.circuit_breaker import cb_record as _cb_record
from websecure.core.circuit_breaker import cb_record_error as _cb_record_error
from websecure.core.circuit_breaker import cb_reset as _cb_reset
from websecure.core.exceptions import wrap_requests_error as _wrap_requests_error
from websecure.core.http._exchange import (
    ACTIVE_PHASE,
    TRANSIENT_RETRY_STATUSES,
    _logger,
    _record_exchange,
)
from websecure.core.http._lifecycle import (
    PhaseAbandoned,
    _SCAN_OVER,
    _TOR_DROP_STATE,
    _floor_request_timeout,
    _looks_like_proxy_error,
    _note_tor_egress_down,
    _note_tor_egress_up,
    is_phase_abandoned,
    note_target_response,
    note_target_unreachable,
    tor_active,
)
from websecure.core.http._metrics import (
    note_http_response,
    note_status_location,
    record_timing_ms,
)
from websecure.core.http._policy import (
    _choose_identity_for_phase,
    _get_adaptive_gate,
    _maybe_recover_from_backoff,
    _observe_rate_headers,
    _respect_idempotent_first,
    _respect_retry_after,
    _sleep_for_rps,
    _try_rotate_identity,
)


def _smart_request(self, method, url, **kwargs):
    phase = ACTIVE_PHASE.get()

    # Hard stop: the scan has finished and we are only waiting for the user to
    # press Enter. Any request reaching here belongs to an orphaned daemon
    # (e.g. a detached crawler) — abort it so it drains in seconds instead of
    # crawling for hours past completion.
    if _SCAN_OVER.is_set():
        raise PhaseAbandoned("scan finished — orphaned request aborted")

    # Cooperative cancellation: if this phase was abandoned by the watchdog
    # (exceeded its timeout), abort immediately — before sleeping or touching
    # the network — so the orphaned daemon thread stops consuming scan time.
    if is_phase_abandoned(phase):
        raise PhaseAbandoned(f"phase '{phase}' was skipped by the watchdog")

    # Identity setup
    hdrs = dict(kwargs.get("headers", {}) or {})
    for k, v in _choose_identity_for_phase(phase).items():
        if k not in hdrs:
            hdrs[k] = v

    # Idempotent-first policy
    method_u      = str(method).upper()
    post_ratio_ok = kwargs.pop("_post_ratio_ok", False)
    if not _respect_idempotent_first(phase, method_u, post_ratio_ok):
        raise RuntimeError(
            f"Non-idempotent method blocked by policy in phase '{phase}': {method_u}"
        )

    kwargs["headers"] = hdrs

    # --- Circuit breaker pre-check ---
    # Waits out a short OPEN window (bounded), then raises CircuitBreakerTripped
    # only if the breaker is still open — a phase starting inside the 10 s
    # recovery window no longer dies instantly.
    _cb_wait_check(should_abort=lambda: is_phase_abandoned(phase))

    # Global adaptive concurrency gate (Madde 4 — Adım A). Resolved once per
    # logical request; the slot is acquired/released around each network send.
    _gate = _get_adaptive_gate()

    # --- IMMORTAL LOOP: Auto-Heal & Retry ---
    max_retries = 3
    attempt     = 0
    resp        = None

    while attempt <= max_retries:
        attempt += 1
        _sleep_for_rps()

        try:
            # Live monitor: log each outgoing request
            try:
                from websecure.core.reporting import get_live_monitor
                import urllib.parse as _up
                _kw_params  = kwargs.get("params") or {}
                _kw_data    = kwargs.get("data") or {}
                _kw_json    = kwargs.get("json") or {}
                _payload_hint = ""
                _param_hint   = ""
                if _kw_params:
                    _param_hint   = list(_kw_params.keys())[0] if isinstance(_kw_params, dict) else ""
                # Canlı ekrana yazmadan önce maskele: giriş isteğinde parola/token
                # düz metin basılıyordu (konsol + kayıtlı günlükler).
                from websecure.core.redaction import redact_sensitive as _redact
                if _kw_data:
                    _payload_hint = str(_redact(_kw_data))[:60]
                elif _kw_json:
                    _payload_hint = str(_redact(_kw_json))[:60]
                # Also extract from URL query string
                if not _param_hint:
                    _qs = _up.parse_qs(_up.urlparse(url).query)
                    if _qs:
                        _param_hint = list(_qs.keys())[0]
                get_live_monitor().log_request(
                    str(method).upper(), url,
                    phase=phase,
                    payload=_payload_hint,
                    param=_param_hint,
                )
            except (ImportError, AttributeError) as exc:
                _logger.debug(f"[HTTP] Live monitor log_request failed: {exc!r}")

            _req_t0 = time.monotonic()
            # Resolve the per-request timeout UNCONDITIONALLY → always finite:
            #  • off Tor: a missing timeout (None) gets a generous default so a
            #    stalled direct connection can't hang this request/phase forever;
            #  • on Tor: too-tight values are raised to the floor (a 4-5s read over
            #    an onion circuit is a guaranteed ReadTimeoutError → CB trip → abort).
            kwargs["timeout"] = _floor_request_timeout(kwargs.get("timeout"))
            # Hold a concurrency slot ONLY around the actual send (true in-flight
            # window). acquire() is cancel-aware + bounded; finally guarantees the
            # slot is freed even on error so the gate can never leak/deadlock.
            if _gate is not None:
                _gate.acquire(phase)
            try:
                resp = super(type(self), self).request(method, url, **kwargs)
            finally:
                if _gate is not None:
                    _gate.release()
            # Any response means egress is working → clear a prior Tor-drop notice.
            if _TOR_DROP_STATE["down"]:
                _note_tor_egress_up()
            status = resp.status_code
            # Capture this exchange so a finding reported right after can show the
            # exact response that came back (per-finding exploit evidence).
            _record_exchange(method, url, kwargs, resp, (time.monotonic() - _req_t0) * 1000)

            # Metrics wiring FIX: scanner'ların (Tor dahil) kullandığı bu hardened
            # session wrapper, isteği canlı monitöre (log_request) yazıyordu ama
            # HTTP_METRICS'e HİÇ işlemiyordu. Sonuç: 1897 gerçek istekte bile rapordaki
            # "Saldırı Trafiği & Verimlilik" panosu Toplam İstek/2xx/403/429 = 0
            # gösteriyordu (metrics.json counters tamamen sıfır). Yanıtı burada
            # metriklere işle — canlı sayaçla aynı granülerlik (deneme başına). Kullanılan
            # anahtarlar (total/ok_2xx/ban_403/throttle_429/err_4xx/err_5xx) response-hook
            # record_status'un anahtarlarından (2xx/403/429) AYRI; çift sayım olmaz.
            try:
                _rt_ms = int((time.monotonic() - _req_t0) * 1000)
                _st = int(status or 0)
                note_http_response(_st, _rt_ms)
                note_status_location(url, _st)
                record_timing_ms(_rt_ms, _st)
                # Feed the outcome to the AIMD controller (drives the global cap).
                if _gate is not None:
                    # Yük sinyali yalnız geçici altyapı yanıtlarıdır (429/502/503/504).
                    # 500 = uygulamanın PAYLOAD'a yanıtı (SQL/şablon hatası): enjeksiyon
                    # fazları rutin üretir; eskiden >%30 hata oranı küresel kapıyı
                    # min_c=1'e çökertip TÜM fazları (keşif dahil) seri hale getiriyordu.
                    _gate.record(_rt_ms, _st in TRANSIENT_RETRY_STATUSES, _st)
            except Exception as _mx:
                _logger.debug(f"[HTTP] metrics record failed: {_mx!r}")

            # Feed status into circuit breaker
            _cb_record(status, url)
            # Host answered (any status, even 4xx/5xx) → reset mid-scan
            # "target unreachable" streak so a transient blip never alarms.
            note_target_response()

            # Yalnız GERÇEK blok (429/Retry-After, WAF challenge, CAPTCHA) yeniden
            # denenir. Düz 401/403 (auth_required) bir İÇERİK sonucudur (/.env,
            # /admin) — eskiden her 403 3×(rotasyon|5s uyku)+4 istek harcıyordu;
            # keşif fazı 403 veren yollarda boşta bekleyip bütçesini tüketiyordu.
            # 403 yoğunluğu (gerçek ban) circuit breaker'ın 403-oranı eşiğindedir.
            if status in (403, 429) and classify_access_block(
                status, resp.headers, resp.text if status == 403 else ""
            ) != "auth_required":
                _logger.debug(f"[Autopilot] Block detected ({status}) on attempt {attempt}/{max_retries + 1}…")
                # Live monitor: ban detected
                try:
                    from websecure.core.reporting import get_live_monitor
                    get_live_monitor().log_ban_detected(status, url)
                except (ImportError, AttributeError) as exc:
                    _logger.debug(f"[HTTP] Live monitor log_ban_detected failed: {exc!r}")

                if attempt <= max_retries:
                    rotated = _try_rotate_identity(self)
                    if rotated:
                        _logger.debug("[Autopilot] Identity rotated. Retrying…")
                        _cb_reset()  # new identity -> clean slate for circuit breaker
                        kwargs["headers"].update(_choose_identity_for_phase(phase))
                        continue
                    else:
                        # Honor Retry-After; circuit breaker tracks the 429 streak
                        _respect_retry_after(dict(resp.headers))
                        continue

                return resp

            # --- CAPTCHA detection on 200/OK responses ---
            _captcha_mw = _get_captcha_middleware()
            if _captcha_mw is not None:
                solved = _captcha_mw.handle(self, resp, url, kwargs, method)
                if solved is not None:
                    return solved

            # Canary recovery (RPS ramp-up on success)
            if _observe_rate_headers(dict(resp.headers)) is not None:
                _maybe_recover_from_backoff()

            return resp

        except (requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.RequestException) as e:
            _cb_record_error()
            # Network error → strong back-off signal for the AIMD controller.
            if _gate is not None:
                _gate.record(5000.0, True, 0)
            err_msg    = str(e).lower()
            is_timeout = "timeout" in err_msg or "timed out" in err_msg
            # Tor egress (session.proxies = socks5h) çöktüğünde requests ProxyError/
            # SOCKS hatası verir → kullanıcıya net "Tor koptu" uyarısı (throttled).
            if tor_active() and _looks_like_proxy_error(e):
                _note_tor_egress_down(f"{type(e).__name__}: {e}")
            _logger.debug(f"[Autopilot] Connection error ({e.__class__.__name__}). Retry {attempt}/{max_retries}…")

            if is_timeout and attempt < max_retries:
                _try_rotate_identity(self)

            if attempt <= max_retries:
                time.sleep(1.0)
                continue

            _logger.debug(f"[Autopilot] Failed to connect to {url} after {max_retries} retries.")
            # FINAL failure (retries exhausted) → feed the mid-scan unreachable
            # monitor. If many requests fail in a row with NO success between,
            # it asks the user to stop instead of grinding for ~45 min.
            note_target_unreachable(e)
            raise _wrap_requests_error(e, url=url) from e

    return resp  # safe fallback (loop should always return or raise above)


class SmartSession(requests.Session):
    """
    requests.Session subclass that routes every request through _smart_request.
    This wires the circuit breaker, identity rotation, live monitor, and rate
    limiting into every HTTP call made by the framework.
    """

    def request(self, method, url, **kwargs):  # type: ignore[override]
        return _smart_request(self, method, url, **kwargs)

    def get_redirect_target(self, resp):
        # Hedef UTF-8 olmayan payload'u Location'a yansıtınca requests'in utf8
        # çözümü UnicodeDecodeError fırlatır ve probe kaybolur → ham latin-1
        # değeri kullan (requote_uri sonradan yüzde-kodlar).
        try:
            loc = super().get_redirect_target(resp)
        except UnicodeDecodeError:
            loc = resp.headers.get("location")
        return onsite_redirect_target(resp, loc)


def onsite_redirect_target(resp, loc):
    """requests otomatik yönlendirmesini SİTE İÇİNDE tutar: kapsam dışı hedefte None
    döner → requests durur, 3xx yanıtı olduğu gibi döner.

    O7b tur-2: tarayıcılar /redirect?to=https://www.stickeryou.com/... gibi uçlara
    payload atınca oturum dış siteye gidiyor (kapsam dışı trafik), oradaki Cloudflare
    403'leri hedefin "ban"ı sanılıp devre kesiciyi açıyordu → sonraki fazların
    (open_redirect) istekleri hiç gitmedi. Yönlendirmeyi kanıt olarak kullanan
    tarayıcılar zaten allow_redirects=False ile Location'a bakar."""
    if not loc:
        return loc
    try:
        from urllib.parse import urljoin
        from websecure.core.utils.net import same_site
        cur = getattr(resp, "url", "") or ""
        if cur and not same_site(urljoin(cur, loc), cur):
            _logger.debug("[HTTP] Kapsam dışı yönlendirme izlenmedi: %s → %s", cur[:120], loc[:120])
            return None
    except Exception as exc:
        _logger.debug(f"[HTTP] onsite_redirect_target: {exc!r}")
    return loc


# ---------------------------------------------------------------------------
# CAPTCHA middleware (lazy — only active when config sets a solver provider)
# ---------------------------------------------------------------------------
_CAPTCHA_MIDDLEWARE = None  # set by install_captcha_config()

def install_captcha_config(cfg_dict: dict) -> None:
    """
    Push CAPTCHA config from the main config blob into the HTTP layer.
    Call once at scan startup alongside install_http_phase_policies().
    """
    global _CAPTCHA_MIDDLEWARE
    try:
        from websecure.core.analysis import CaptchaBypassMiddleware, read_captcha_config
        cap_cfg = read_captcha_config(cfg_dict)
        if cap_cfg.provider != "none":
            _CAPTCHA_MIDDLEWARE = CaptchaBypassMiddleware(cap_cfg)
    except (ImportError, AttributeError) as exc:
        _logger.debug(f"[HTTP] install_captcha_config failed: {exc!r}")

def _get_captcha_middleware():
    return _CAPTCHA_MIDDLEWARE


# ---------------------------------------------------------------------------
# Access block classifier — replaces the dead websecure.core.detect import
# ---------------------------------------------------------------------------

def classify_access_block(status: int, headers, body: str) -> str:
    """
    Classify a blocked HTTP response into a machine-readable category.

    Returns one of:
      rate_limit     — 429 or Retry-After present
      waf_challenge  — WAF JS/CAPTCHA challenge page (Cloudflare, Akamai …)
      captcha_block  — CAPTCHA challenge (reCAPTCHA / hCaptcha in body)
      auth_required  — plain 401/403 without WAF/CAPTCHA signals
      unknown        — everything else
    """
    get_hdr = headers.get if callable(getattr(headers, "get", None)) else (lambda k, d=None: d)
    server   = (get_hdr("server", "") or "").lower()
    via      = (get_hdr("via", "") or "").lower()
    retry_a  = get_hdr("retry-after", None)
    text     = (body or "").lower()

    if status == 429 or retry_a is not None:
        return "rate_limit"

    if any(s in server + via for s in ("cloudflare", "akamai", "imperva", "incapsula")):
        return "waf_challenge"
    if any(s in text for s in ("attention required", "checking your browser", "cf-browser-verification")):
        return "waf_challenge"

    if status in (401, 403):
        if any(s in text for s in ("captcha", "recaptcha", "hcaptcha", "turnstile")):
            return "captcha_block"
        return "auth_required"

    return "unknown"


# ---------------------------------------------------------------------------
# HPM (HTTP Pace Manager) — lazy-import from phases to avoid circular deps
# ---------------------------------------------------------------------------
def hpm_current_policy() -> dict:
    try:
        from websecure.core.phases._hprofile import hpm_current_policy as _hpm_pol
        return _hpm_pol()
    except (ImportError, AttributeError) as exc:
        _logger.debug(f"[HTTP] hpm_current_policy import failed: {exc!r}")
        return {"rps": 0.0}

def hpm_record_status(status_code: int) -> None:
    try:
        from websecure.core.phases._hprofile import hpm_record_status as _hpm_rec
        _hpm_rec(int(status_code))
    except (ImportError, AttributeError) as exc:
        _logger.debug(f"[HTTP] hpm_record_status import failed: {exc!r}")
