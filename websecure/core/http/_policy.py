"""İstek politikası: kimlik havuzları, faz politikaları, RPS ve AIMD kabul kapısı, UA/client-hints, Retry-After ve geri çekilme.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import contextlib
import contextvars
import random
import threading
import time
from typing import Any
from typing import Dict
from typing import Mapping
from typing import Optional
from websecure.core.http._exchange import (
    ACTIVE_PHASE,
    _logger,
    _to_float,
)
from websecure.core.http._lifecycle import (
    PhaseAbandoned,
    clear_phase_abandoned,
    is_phase_abandoned,
    set_power_flags,
)


_IDENTITY_POOLS: Dict[str, list[str]] = {
    "user_agents": [],
    "accept_language": [],
    "accept": []
}

_HTTP_POLICY: Dict[str, Any] = {
    "phase_profiles": {},
    "rate_limit": {
        "recover_step": 1,
        "canary_interval_seconds": 15,
        "respect_retry_after": True
    },
    "idempotent_first": {
        "enabled": True,
        "early_phases": ["discovery", "mapping"],
        "allow_post_threshold": 0.2,
        # True yapılırsa eski katı davranışa döner: saldırı fazlarında da POST
        # yalnızca _post_ratio_ok=True ise geçer (varsayılan: kapalı — POST izinli).
        "strict_non_idempotent": False
    }
}
# ---- /Circuit Breaker ----

# Thread başına istek hızı (SmartSession._smart_request her gönderimden önce
# 1/rps uyur). Taban hız MODÜL düzeyindedir: ContextVar varsayılanı faz/işçi
# thread'lerine miras KALMAZ — eski sabit `default=2` bu yüzden profilden
# bağımsız her thread'i 2 istek/sn'ye (istek başına ~0.5 sn) kilitliyordu
# (anti_blocking.http.rps config-ghost'tu). ContextVar yalnız faz-profili
# (http.phase_profiles.<faz>.initial_rps/max_rps) override'ını taşır.
_DEFAULT_BASE_RPS: float = 10.0
_BASE_RPS: float = _DEFAULT_BASE_RPS
_CURRENT_RPS: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar("CURRENT_RPS", default=None)


def configure_request_rate(cfg: Mapping[str, Any] | None) -> float:
    """Profil uygulanmış SON config'ten thread başına taban hızı çöz.

    Öncelik: ``anti_blocking.http.rps`` (scan_profile her profilde yazar:
    stealth 1, aggressive 15) → ``network.rate_limits.default_rps`` → 10.
    """
    global _BASE_RPS
    c = cfg if isinstance(cfg, Mapping) else {}
    candidates = (
        ((c.get("anti_blocking") or {}).get("http") or {}).get("rps"),
        ((c.get("network") or {}).get("rate_limits") or {}).get("default_rps"),
    )
    rps = _DEFAULT_BASE_RPS
    for cand in candidates:
        val = _to_float(cand, None)
        if val is not None and val > 0:
            rps = val
            break
    _BASE_RPS = max(0.1, float(rps))
    return _BASE_RPS


def _current_rps() -> float:
    override = _CURRENT_RPS.get()
    return float(override) if override else _BASE_RPS

_LAST_IDENTITY: contextvars.ContextVar[Optional[Dict[str, str]]] = contextvars.ContextVar("LAST_IDENTITY", default=None)
_LAST_CANARY_TS = 0.0
_LAST_CANARY_TS_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# GLOBAL ADAPTIVE CONCURRENCY (Madde 4 — Adım A)
# ---------------------------------------------------------------------------
# A single AIMD controller + dynamic admission gate caps the TOTAL number of
# in-flight network sends across ALL phases/threads. It GROWS the cap when the
# target answers fast & healthy and HALVES it on 429/503/high-latency/errors →
# "sağlıklı + güçlü" without a fixed thread storm. Defaults are CAUTIOUS/STEALTH
# (low ceiling, fast back-off) per the chosen policy.
#
# Safety: the gate is fully cancel-aware and BOUNDED — acquire() re-checks every
# 0.5s and never waits past an absolute cap (it over-admits rather than hang),
# consistent with the no_timeout "self-bound every wait" rule. The slot is held
# ONLY around the actual network send (retry back-off sleeps stay outside it), so
# a backing-off request never occupies a concurrency slot.
_ADAPTIVE_CFG: Dict[str, Any] = {
    "enabled":    True,
    "initial":    4,
    "min":        1,
    "max":        12,
    "low_ms":     300,
    "high_ms":    1500,
    "error_rate": 0.20,
    "max_wait_s": 120.0,
}
_ADAPTIVE_GATE = None
_ADAPTIVE_GATE_LOCK = threading.Lock()


class _AdaptiveAdmissionGate:
    """Dynamic admission gate sized by ``AdaptiveConcurrencyCtrl.current``.

    ``acquire()`` blocks while in-flight ≥ current, re-checking every 0.5s so it
    tracks AIMD growth, honours phase abandonment, and obeys an absolute safety
    cap. It can NEVER block forever: on cap expiry it admits anyway (degrade, not
    deadlock). ``record()`` feeds each outcome to the controller and wakes waiters
    when the cap grows.
    """

    def __init__(self, ctrl, max_wait_s: float = 120.0):
        self.ctrl = ctrl
        self._cond = threading.Condition()
        self._in_flight = 0
        self._max_wait_s = max(5.0, float(max_wait_s))

    def acquire(self, phase=None) -> None:
        deadline = time.monotonic() + self._max_wait_s
        with self._cond:
            while self._in_flight >= max(1, int(self.ctrl.current)):
                if phase is not None and is_phase_abandoned(phase):
                    raise PhaseAbandoned(f"admission aborted (phase abandoned): {phase}")
                if time.monotonic() >= deadline:
                    break  # safety: never hang — over-admit rather than deadlock
                self._cond.wait(timeout=0.5)
            self._in_flight += 1

    def release(self) -> None:
        with self._cond:
            self._in_flight = max(0, self._in_flight - 1)
            self._cond.notify()

    def record(self, response_ms: float, is_error: bool, status: int) -> None:
        try:
            self.ctrl.record(float(response_ms), bool(is_error), int(status or 0))
        except Exception:
            pass
        # AIMD may have grown current → wake any waiters so they re-check.
        with self._cond:
            self._cond.notify_all()

    def snapshot(self) -> Dict[str, Any]:
        try:
            snap = dict(self.ctrl.snapshot())
        except Exception:
            snap = {}
        snap["in_flight"] = self._in_flight
        return snap


def _configure_adaptive(cfg: dict) -> None:
    """Read ``concurrency.adaptive.*`` from config and reset the global gate."""
    global _ADAPTIVE_GATE
    try:
        ac = ((cfg or {}).get("concurrency") or {}).get("adaptive") or {}
    except Exception:
        ac = {}
    if isinstance(ac, dict):
        for key in ("enabled", "initial", "min", "max", "low_ms", "high_ms",
                    "error_rate", "max_wait_s"):
            if key in ac:
                _ADAPTIVE_CFG[key] = ac[key]
    with _ADAPTIVE_GATE_LOCK:
        _ADAPTIVE_GATE = None  # rebuilt lazily with the new knobs


def _get_adaptive_gate():
    """Lazily build the singleton admission gate; None when disabled/unavailable."""
    global _ADAPTIVE_GATE
    if not _ADAPTIVE_CFG.get("enabled", True):
        return None
    if _ADAPTIVE_GATE is not None:
        return _ADAPTIVE_GATE
    with _ADAPTIVE_GATE_LOCK:
        if _ADAPTIVE_GATE is None:
            try:
                from websecure.core.concurrency import AdaptiveConcurrencyCtrl
                ctrl = AdaptiveConcurrencyCtrl(
                    initial=int(_ADAPTIVE_CFG["initial"]),
                    min_c=int(_ADAPTIVE_CFG["min"]),
                    max_c=int(_ADAPTIVE_CFG["max"]),
                    low_ms=int(_ADAPTIVE_CFG["low_ms"]),
                    high_ms=int(_ADAPTIVE_CFG["high_ms"]),
                )
                try:
                    ctrl.ERROR_RATE = float(_ADAPTIVE_CFG["error_rate"])
                except Exception:
                    pass
                _ADAPTIVE_GATE = _AdaptiveAdmissionGate(
                    ctrl, _ADAPTIVE_CFG.get("max_wait_s", 120.0)
                )
            except Exception as _exc:
                _logger.debug(f"[HTTP] adaptive gate unavailable: {_exc!r}")
                _ADAPTIVE_GATE = None
    return _ADAPTIVE_GATE

def set_active_phase(name: str) -> None:
    # A fresh start for this phase id clears any stale "abandoned" flag from a
    # previous run so it is not pre-emptively cancelled.
    clear_phase_abandoned(name)
    ACTIVE_PHASE.set(name)
    prof = _HTTP_POLICY["phase_profiles"].get(name, {})
    initial = _to_float(prof.get("initial_rps"), None)
    _CURRENT_RPS.set(max(0.1, initial) if initial else None)

AUTH_PHASE = "authentication"


@contextlib.contextmanager
def auth_phase():
    """Kimlik doğrulama isteklerini kendi faz bağlamında çalıştır.

    Faz dışı (ACTIVE_PHASE varsayılanı "discovery") ya da keşif fazındaki bir
    thread'den yapılan giriş POST'u idempotent-first politikasıyla ENGELLENİYORDU
    → yapılandırılmış form girişi sessizce başarısız, oturum düşünce yeniden giriş
    imkânsız. Giriş kullanıcının açıkça verdiği bir adımdır; keşif isteği değildir.
    Önceki faz çıkışta geri yüklenir (ContextVar token)."""
    token = ACTIVE_PHASE.set(AUTH_PHASE)
    try:
        yield
    finally:
        ACTIVE_PHASE.reset(token)


def install_http_phase_policies(cfg: dict) -> None:
    http_cfg = cfg.get("http", {}) if isinstance(cfg, dict) else {}
    pools = http_cfg.get("identity_pools", {})
    _IDENTITY_POOLS["user_agents"] = list(pools.get("user_agents", []))
    _IDENTITY_POOLS["accept_language"] = list(pools.get("accept_language", []))
    _IDENTITY_POOLS["accept"] = list(pools.get("accept", []))
    _HTTP_POLICY["phase_profiles"] = dict(http_cfg.get("phase_profiles", {}))
    rl = http_cfg.get("rate_limit", {})
    for k in _HTTP_POLICY["rate_limit"].keys():
        if k in rl:
            _HTTP_POLICY["rate_limit"][k] = rl[k]
    idem = http_cfg.get("idempotent_first", {})
    for k in _HTTP_POLICY["idempotent_first"].keys():
        if k in idem:
            _HTTP_POLICY["idempotent_first"][k] = idem[k]

    # Max-power / timeout-free mode (settings.no_timeout, default ON): disables the
    # per-phase watchdog skip, the global scan deadline and every external-tool
    # subprocess timeout so no work is skipped for running long. Tor activeness is
    # normally wired by the interactive setup_tor() (which runs AFTER this call),
    # but if Tor is already pinned in config we honor it here too.
    _settings = cfg.get("settings", {}) if isinstance(cfg, dict) else {}
    _floor = _settings.get("tor_timeout_floor")
    _tor_pinned = bool(cfg.get("_tor_proxy")) or bool(
        ((cfg.get("privacy") or {}).get("tor") or {}).get("enabled")
    )
    # Default per-request (connect, read) for callers that omit timeout= on a
    # direct connection. Derived from http config but floored generously so it is
    # always finite AND never cuts a slow-but-progressing response (read is an
    # inactivity timeout). connect ≤ 15s; read ≥ 45s (≥ 2× configured).
    _ts = http_cfg.get("timeout_seconds")
    _connect = http_cfg.get("connect_timeout")
    _read = http_cfg.get("read_timeout")
    try:
        _ts_f = float(_ts) if _ts else 20.0
    except (TypeError, ValueError):
        _ts_f = 20.0
    try:
        _c = float(_connect) if _connect else min(_ts_f, 15.0)
    except (TypeError, ValueError):
        _c = min(_ts_f, 15.0)
    try:
        _r = float(_read) if _read else max(_ts_f * 2.0, 45.0)
    except (TypeError, ValueError):
        _r = max(_ts_f * 2.0, 45.0)
    set_power_flags(
        no_timeout=bool(_settings.get("no_timeout", True)),
        tor_active=True if _tor_pinned else None,
        tor_floor=tuple(_floor) if isinstance(_floor, (list, tuple)) and len(_floor) == 2 else None,
        request_timeout=(_c, _r),
    )

    # Global adaptive concurrency knobs (Madde 4 — Adım A). Cautious/stealth
    # defaults; overridable via config.concurrency.adaptive.*.
    _configure_adaptive(cfg)

# Gerçekçi tarayıcı kimliği fallback'i — config http.identity_pools BOŞ olduğunda
# kullanılır. Eskiden çıplak "Mozilla/5.0" + Accept "*/*" gönderiliyordu; bu
# kombinasyon hiçbir gerçek tarayıcıda görülmez ve TEK BAŞINA bir bot imzasıdır
# (Cloudflare/Akamai gibi WAF'lar anında işaretler). Ayrıca WAFBypassAdapter UA'yı
# yalnızca yoksa/"python-requests" ise döndürdüğünden, "Mozilla/5.0" sessizce
# kalıp gerçek rotasyonu da etkisiz bırakıyordu. Artık fallback'te de gerçek,
# rotasyonlu tarayıcı kimlikleri kullanılır.
_FALLBACK_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
]
# Gerçek tarayıcıların gönderdiği tam Accept başlığı (Chrome/Firefox tarzı).
_FALLBACK_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"
_FALLBACK_ACCEPT_LANG = "en-US,en;q=0.9"

def _client_hints_for_ua(ua: str) -> Dict[str, str]:
    """UA string'ine TUTARLI sec-ch-ua client-hint başlıkları üretir.

    Modern Chromium tarayıcıları (Chrome/Edge) bu başlıkları gönderir; Firefox/
    Safari göndermez (boş döner). UA "Chrome/124" derken client-hints'in farklı
    bir sürüm/platform söylemesi WAF'lar için bot sinyalidir — bu yüzden ikisini
    aynı UA'dan türetip tutarlı tutuyoruz.
    """
    import re as _re
    hints: Dict[str, str] = {}
    if "Windows" in ua:
        platform = '"Windows"'
    elif "Macintosh" in ua or "Mac OS X" in ua:
        platform = '"macOS"'
    elif "Android" in ua:
        platform = '"Android"'
    elif "iPhone" in ua or "iPad" in ua:
        platform = '"iOS"'
    elif "Linux" in ua:
        platform = '"Linux"'
    else:
        platform = '"Unknown"'
    mobile = "?1" if any(s in ua for s in ("Mobile", "Android", "iPhone")) else "?0"

    if "Edg/" in ua:
        me = _re.search(r"Edg/(\d+)", ua)
        v = me.group(1) if me else "124"
        hints["sec-ch-ua"] = f'"Chromium";v="{v}", "Microsoft Edge";v="{v}", "Not.A/Brand";v="99"'
        hints["sec-ch-ua-mobile"] = mobile
        hints["sec-ch-ua-platform"] = platform
    else:
        mc = _re.search(r"Chrome/(\d+)", ua)
        if mc and "Firefox" not in ua and "OPR/" not in ua:
            v = mc.group(1)
            hints["sec-ch-ua"] = f'"Chromium";v="{v}", "Google Chrome";v="{v}", "Not.A/Brand";v="99"'
            hints["sec-ch-ua-mobile"] = mobile
            hints["sec-ch-ua-platform"] = platform
    return hints

def _choose_identity_for_phase(phase: str) -> Dict[str, str]:
    ua_pool = _IDENTITY_POOLS["user_agents"] or _FALLBACK_UA_POOL
    al_pool = _IDENTITY_POOLS["accept_language"] or [_FALLBACK_ACCEPT_LANG]
    ac_pool = _IDENTITY_POOLS["accept"] or [_FALLBACK_ACCEPT]
    ua = random.choice(ua_pool)
    al = random.choice(al_pool)
    ac = random.choice(ac_pool)
    ident = {"User-Agent": ua, "Accept-Language": al, "Accept": ac}
    # UA ile tutarlı client-hints (Chromium ise) — tutarlı tarayıcı parmak izi
    ident.update(_client_hints_for_ua(ua))
    prev = _LAST_IDENTITY.get()
    if prev != ident:
        _logger.debug(f"[HTTP] identity switch -> UA='{ua[:42]}...' AL='{al}'")
        _LAST_IDENTITY.set(ident)
    return ident

def _respect_idempotent_first(phase: str, method: str, post_ratio_ok: bool) -> bool:
    pol = _HTTP_POLICY["idempotent_first"]
    if not pol["enabled"]:
        return True
    if phase in pol["early_phases"]:
        return method.upper() in ("GET", "HEAD", "OPTIONS")
    # Erken keşif (discovery/mapping) dışındaki fazlar saldırı/test fazlarıdır
    # (xxe, ssrf, sqli, cmdi, ssti, nosqli, graphql, auth, mass_assignment ...).
    # Bu fazlarda POST/PUT/DELETE/PATCH saldırının ÖZÜDÜR.
    # Eski mantık `bool(post_ratio_ok)` döndürüyordu; ancak hiçbir çağıran
    # `_post_ratio_ok=True` geçmediği için bu DAİMA False'tu → tüm non-idempotent
    # istekler "Non-idempotent method blocked by policy" ile sessizce bloklanıyor,
    # XXE çöküyor ve diğer scanner'ların POST kapsamı kayboluyordu.
    # (Kimliksiz/stealth idempotent-only kısıtı zaten ayrı mekanizmada —
    #  HttpClient._kimliksiz_idempotent / suppress_non_idempotent_at_start — uygulanır.)
    # Çağıran açıkça izin vermek isterse _post_ratio_ok=True ek bir kapı olarak kalır.
    if method.upper() in ("POST", "PUT", "DELETE", "PATCH"):
        return True if not pol.get("strict_non_idempotent", False) else bool(post_ratio_ok)
    return True


def _sleep_for_rps():
    base = 1.0 / _current_rps()
    # ±30% jitter: trafik deseni insan gibi görünsün
    jitter = base * random.uniform(-0.30, 0.30)
    time.sleep(max(0.0, base + jitter))

def _parse_retry_after(headers: Dict[str, str]) -> Optional[float]:
    ra = headers.get("Retry-After")
    if ra is None:
        return None
    ra = ra.strip()
    if ra.isdigit():
        return float(int(ra))
    return 5.0

def _observe_rate_headers(headers: Dict[str, str]) -> Optional[int]:
    xrem = headers.get("X-RateLimit-Remaining")
    if xrem is None:
        return None
    try:
        return int(xrem)
    except ValueError:
        return None

# Hard cap on any block/Retry-After/panic cooldown sleep. A hostile or
# misconfigured server can send Retry-After: 3600 (or larger); honoring it
# literally froze a request — and the whole phase thread — for an hour. Beyond
# this cap the circuit breaker + identity rotation handle persistent blocking, so
# there is no value in sleeping longer.
_MAX_BLOCK_SLEEP: float = 60.0


def _bounded_sleep(seconds: float, *, cap: float = _MAX_BLOCK_SLEEP) -> None:
    """Sleep up to ``cap`` seconds in ≤1s steps, bailing early if the active phase
    was abandoned by the watchdog. Keeps a blocked worker responsive instead of
    parking it on a flat multi-minute sleep that fights the phase watchdog/Ctrl+C."""
    total = max(0.0, min(float(seconds or 0.0), float(cap)))
    slept = 0.0
    while slept < total:
        try:
            if is_phase_abandoned(ACTIVE_PHASE.get()):
                return
        except Exception:
            pass
        step = min(1.0, total - slept)
        time.sleep(step)
        slept += step


def _respect_retry_after(headers: Dict[str, str]) -> None:
    """Honor Retry-After header on 429 responses. Circuit breaker handles threshold logic."""
    ra = _parse_retry_after(headers) if _HTTP_POLICY["rate_limit"]["respect_retry_after"] else None
    wait_time = ra if (ra is not None and ra > 0) else 5.0
    _logger.debug(f"[HTTP] Retry-After -> sleeping {min(wait_time, _MAX_BLOCK_SLEEP):.1f}s (cap {_MAX_BLOCK_SLEEP:.0f}s)")
    _bounded_sleep(wait_time)

def _try_rotate_identity(session_obj) -> bool:
    """
    Attempts to rotate Tor identity and updates the session proxies.
    Returns True if rotation signal sent successfully.
    """
    try:
        from websecure.core.waf_bypass import rotate_tor_identity, get_tor_proxy
        if rotate_tor_identity():
            # Refresh proxy usage in session just in case
            proxy = get_tor_proxy()
            if proxy:
                session_obj.proxies.update(proxy)
            return True
    except ImportError:
        # Fallback if module missing
        pass
    except Exception as exc:
        _logger.debug(f"[Autopilot] Rotation failed: {exc!r}")
    return False

def _maybe_recover_from_backoff() -> None:
    global _LAST_CANARY_TS
    now = time.time()
    canary_gap = float(_HTTP_POLICY["rate_limit"]["canary_interval_seconds"])
    with _LAST_CANARY_TS_LOCK:
        if now - _LAST_CANARY_TS < canary_gap:
            return
        _LAST_CANARY_TS = now
    rps = _current_rps()
    prof = _HTTP_POLICY["phase_profiles"].get(ACTIVE_PHASE.get(), {})
    max_rps = _to_float(prof.get("max_rps"), None) or rps
    step = int(_HTTP_POLICY["rate_limit"]["recover_step"])
    if rps < max_rps:
        _CURRENT_RPS.set(min(max_rps, rps + max(1, step)))
        _logger.debug(f"[HTTP] canary -> RPS {rps}->{_CURRENT_RPS.get()} (phase={ACTIVE_PHASE.get()})")
