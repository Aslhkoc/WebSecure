"""Tarama yaşam döngüsü: terk edilen faz (PhaseAbandoned), küresel kill-switch, TAM GÜÇ/Tor güç bayrakları ve istek-timeout tabanı, Tor/hedef-erişilemez izleme.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import os
import threading
import time
from typing import Any
from typing import Dict
from typing import Optional
from websecure.core.http._exchange import (
    ACTIVE_PHASE,
    _logger,
)


# ---- Abandoned-phase cooperative cancellation ----------------------------
# A phase that exceeds its watchdog timeout is logged as "skipped", but Python
# cannot force-kill its daemon thread — so the thread KEEPS issuing throttled
# HTTP requests in the background, stealing the rest of the scan's wall-clock
# budget and interleaving its output into later phases (observed on the neuneon
# run: 'discovery' kept crawling after being skipped). When the watchdog gives
# up on a phase it calls mark_phase_abandoned(); every subsequent request made
# from that phase's thread then short-circuits *before* sleeping or hitting the
# network, so the orphaned thread drains fast instead of running for hours.
_ABANDONED_PHASES: set = set()
_ABANDONED_LOCK = threading.Lock()


class PhaseAbandoned(Exception):
    """Raised to abort requests issued by a phase that the watchdog has skipped."""


def mark_phase_abandoned(name: str) -> None:
    with _ABANDONED_LOCK:
        _ABANDONED_PHASES.add(name)


def clear_phase_abandoned(name: str) -> None:
    with _ABANDONED_LOCK:
        _ABANDONED_PHASES.discard(name)


def is_phase_abandoned(name: Optional[str] = None) -> bool:
    nm = name if name is not None else ACTIVE_PHASE.get()
    with _ABANDONED_LOCK:
        return nm in _ABANDONED_PHASES


# ---- Global "scan finished" kill-switch -----------------------------------
# Phase abandonment is per-phase, but some long-running daemons (e.g. the
# legacy WebCrawler launched via _safe_call) run with the DEFAULT active-phase
# "discovery" and are orphaned when _safe_call times out — they then keep
# crawling for hours AFTER the main pipeline has already reported "Tamamlandı"
# and printed the "press Enter to exit" prompt (observed on the salesforce.com
# Tor run: a 1000-page crawl ran ~4h past scan completion). This event is set
# once, right before the program waits on stdin at the very end of the scan;
# every subsequent request short-circuits so any surviving daemon drains in
# seconds instead of running for hours. It is NOT set during the scan, so it
# never affects legitimate in-progress work.
_SCAN_OVER = threading.Event()


def signal_scan_over() -> None:
    """Mark the scan as finished — orphaned daemon requests abort immediately."""
    _SCAN_OVER.set()


def clear_scan_over() -> None:
    """Reset the kill-switch (e.g. before a fresh scan in a long-lived process)."""
    _SCAN_OVER.clear()


def scan_is_over() -> bool:
    return _SCAN_OVER.is_set()


# ---------------------------------------------------------------------------
# Global "max power" / timeout-free runtime flags
# ---------------------------------------------------------------------------
# Set once at scan startup from config (settings.no_timeout) and from the
# interactive Tor setup. Two orthogonal switches:
#
#   • no_timeout  — disable the per-phase watchdog skip, the global scan
#                   deadline, and every external-tool subprocess timeout, so
#                   NOTHING is skipped just because it ran long. Ctrl+C remains
#                   the single cooperative stop signal.
#   • tor_active  — SOCKS/Tor egress is in use. The onion circuit adds seconds
#                   of latency, so a 4-5s read timeout (passed by individual
#                   probes) guarantees a flood of ReadTimeoutError → the circuit
#                   breaker trips → whole phases abort early. When Tor is active
#                   we raise every per-request timeout to a sane floor.
#
# Modules that live in separate import graphs (integrations/*, circuit_breaker)
# read the mirror env vars instead of importing this module (avoids cycles).
_NO_TIMEOUT: bool = False
_TOR_ACTIVE: bool = False
# (connect, read) seconds enforced as a MINIMUM when Tor is active.
_TOR_TIMEOUT_FLOOR: tuple[float, float] = (20.0, 45.0)
# (connect, read) seconds imposed as a DEFAULT when a caller omits ``timeout``
# entirely (timeout=None) on a DIRECT (non-Tor) connection. requests' ``read``
# timeout is an *inactivity* timeout (max seconds between bytes from the server),
# so a generous value like 60s NEVER cuts a slow-but-progressing response while
# still guaranteeing a stalled/half-open socket can't hang the request — and thus
# the phase — forever. This is the single most important "always hangs somewhere"
# guard: any scanner that does session.get(url) WITHOUT timeout= used to block
# indefinitely off Tor (the previous _floor_request_timeout no-op'd off Tor and
# build_session's stashed .request_timeout was never read). no_timeout disables
# orchestration deadlines (phase watchdog / global deadline / tool subprocess
# waits) — NOT per-request finiteness; a single HTTP request always stays bounded.
_DEFAULT_REQUEST_TIMEOUT: tuple[float, float] = (15.0, 60.0)


def set_power_flags(no_timeout: Optional[bool] = None,
                    tor_active: Optional[bool] = None,
                    tor_floor: Optional[tuple] = None,
                    request_timeout: Optional[tuple] = None,
                    scan_profile: Optional[str] = None) -> None:
    """Update the process-global power flags. Mirrors to env for cross-module use.

    ``scan_profile`` → ``WEBSECURE_SCAN_PROFILE`` (integrations.base.active_scan_profile
    okur): araç sarmalayıcıları profil-farkında bütçe kararını tek yerden alır.
    """
    global _NO_TIMEOUT, _TOR_ACTIVE, _TOR_TIMEOUT_FLOOR, _DEFAULT_REQUEST_TIMEOUT
    if scan_profile is not None:
        os.environ["WEBSECURE_SCAN_PROFILE"] = str(scan_profile).strip().lower()
    if no_timeout is not None:
        _NO_TIMEOUT = bool(no_timeout)
        os.environ["WEBSECURE_NO_TIMEOUT"] = "1" if _NO_TIMEOUT else "0"
    if tor_active is not None:
        _TOR_ACTIVE = bool(tor_active)
        os.environ["WEBSECURE_TOR_ACTIVE"] = "1" if _TOR_ACTIVE else "0"
    if tor_floor is not None and isinstance(tor_floor, (tuple, list)) and len(tor_floor) == 2:
        try:
            _TOR_TIMEOUT_FLOOR = (float(tor_floor[0]), float(tor_floor[1]))
        except (TypeError, ValueError):
            pass
    if request_timeout is not None and isinstance(request_timeout, (tuple, list)) and len(request_timeout) == 2:
        try:
            _DEFAULT_REQUEST_TIMEOUT = (float(request_timeout[0]), float(request_timeout[1]))
        except (TypeError, ValueError):
            pass


def no_timeout_enabled() -> bool:
    """True when the scan is running in timeout-free 'max power' mode."""
    return _NO_TIMEOUT or os.environ.get("WEBSECURE_NO_TIMEOUT") == "1"


def tor_active() -> bool:
    """True when SOCKS/Tor egress is active for this scan."""
    return _TOR_ACTIVE or os.environ.get("WEBSECURE_TOR_ACTIVE") == "1"


def _floor_request_timeout(timeout):
    """
    Resolve a per-request timeout, GUARANTEEING a finite value. Two jobs:

      1. Tor active  — raise any too-small (connect, read) up to the Tor floor so
         the high-latency onion circuit doesn't flood ReadTimeoutError → trip the
         circuit breaker → abort whole phases. (No-op for already-generous values.)
      2. Tor inactive — if the caller omitted ``timeout`` (None), impose a sane,
         generous default so a stalled/half-open DIRECT connection can never hang
         the request — and therefore the phase — forever. Explicit caller timeouts
         are respected unchanged (tight, fast probes keep their value).

    Accepts the same shapes ``requests``/``httpx`` accept: ``None``, a scalar, or
    a ``(connect, read)`` pair — and returns the same shape, so it is a drop-in for
    the ``timeout`` kwarg and SAFE to call unconditionally on every request.
    """
    if not _TOR_ACTIVE:
        # Direct connection: the only unbounded danger is timeout=None (block
        # forever). Any explicit value is the caller's intentional choice — keep it.
        if timeout is None:
            return _DEFAULT_REQUEST_TIMEOUT
        return timeout
    cmin, rmin = _TOR_TIMEOUT_FLOOR
    if timeout is None:
        # No explicit timeout: impose the floor so a stuck onion circuit cannot
        # hang forever, but stay generous.
        return (cmin, rmin)
    if isinstance(timeout, (tuple, list)) and len(timeout) == 2:
        c, r = timeout
        try:
            c = max(float(c), cmin) if c else cmin
            r = max(float(r), rmin) if r else rmin
            return (c, r)
        except (TypeError, ValueError):
            return (cmin, rmin)
    try:
        return max(float(timeout), rmin)
    except (TypeError, ValueError):
        return (cmin, rmin)


# ---------------------------------------------------------------------------
# Tor egress drop/recovery — user-visible warning (throttled, thread-safe)
# ---------------------------------------------------------------------------
# When Tor is the required egress and it drops mid-scan, requests fail closed
# (no real-IP leak) and the scan keeps going via the circuit breaker. But the
# user needs to KNOW it happened — otherwise the scan silently slows/loses
# coverage. These helpers print ONE clear warning on the down-transition (and a
# recovery notice when Tor returns), de-duplicated across the many request
# threads via a lock + cooldown so a flood of blocked probes can't spam the UI.
_TOR_DROP_STATE: Dict[str, Any] = {"down": False, "last_warn": 0.0}
_TOR_DROP_LOCK = threading.Lock()


def _note_tor_egress_down(reason: str = "") -> None:
    """Announce (once / throttled) that the Tor egress is unreachable."""
    now = time.monotonic()
    with _TOR_DROP_LOCK:
        first = not _TOR_DROP_STATE["down"]
        _TOR_DROP_STATE["down"] = True
        if not first and (now - _TOR_DROP_STATE["last_warn"]) < 30.0:
            return  # already warned recently — don't spam
        _TOR_DROP_STATE["last_warn"] = now
    msg = ("[!] UYARI: Tor baglantisi koptu/erisilemiyor — istekler engellendi "
           "(gercek IP sizmasi onlendi). Tor'un donmesi bekleniyor; tarama devam ediyor.")
    if reason:
        _logger.warning("[egress] Tor drop: %s", reason)
    _logger.warning(msg)
    try:
        print("\033[33m" + msg + "\033[0m", flush=True)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._lifecycle._note_tor_egress_down", _swallowed)


def _note_tor_egress_up() -> None:
    """Announce recovery once, only if a drop was previously reported."""
    with _TOR_DROP_LOCK:
        if not _TOR_DROP_STATE["down"]:
            return
        _TOR_DROP_STATE["down"] = False
    msg = "[+] Tor baglantisi geri geldi — tarama normal suruyor."
    _logger.info(msg)
    try:
        print("\033[32m" + msg + "\033[0m", flush=True)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._lifecycle._note_tor_egress_up", _swallowed)


def _looks_like_proxy_error(exc: BaseException) -> bool:
    """True if an exception indicates a SOCKS/Tor proxy failure (not a target error)."""
    try:
        import requests as _rq
        if isinstance(exc, _rq.exceptions.ProxyError):
            return True
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._lifecycle._looks_like_proxy_error", _swallowed)
    txt = f"{type(exc).__name__} {exc}".lower()
    return any(k in txt for k in ("proxy", "socks", "sock_connect", "tor"))


# ---------------------------------------------------------------------------
# Target unreachable MID-SCAN — detect & ask the user instead of grinding
# ---------------------------------------------------------------------------
# Distinct from the circuit breaker (throttle/recover) and the Tor-egress notice
# (proxy failure). Here the TARGET host stops answering: many requests in a row
# fail at the connection level (timeout/refused/DNS) while it is NOT a proxy/Tor
# problem. The breaker's no_timeout/Tor-tolerant config needs 30 consecutive
# errors and then only THROTTLES — so a dead target grinds for ~45 min with an
# endless "connection error" flood. This monitor counts consecutive FINAL
# request failures (reset on ANY response — even 4xx/5xx means the host is up)
# and, at a threshold, asks the user ONCE whether to stop (or stops the scan
# non-interactively). Stopping flips the existing _SCAN_OVER kill-switch, which
# every scanner batch already treats as a quiet abort → winds down to reporting.
_TARGET_DOWN_LOCK = threading.Lock()
_TARGET_DOWN_STATE: Dict[str, Any] = {
    "consec": 0,         # consecutive FINAL connection failures (target-type)
    "decided": False,    # user/agent already chose stop (terminal)
    "prompting": False,  # a thread is currently asking the user
    "threshold": 0,      # armed threshold (lazily set from _target_down_threshold)
}


def _target_down_threshold() -> int:
    """Consecutive FINAL failures before alarming — Tor is far more tolerant."""
    if tor_active() or os.environ.get("WEBSECURE_TOR_ACTIVE") == "1":
        return 16  # Tor: timeouts/exit-blocks are routine, not "host down"
    return 6


def reset_target_down_state() -> None:
    """Clear the mid-scan unreachable monitor (call at the start of a fresh scan)."""
    with _TARGET_DOWN_LOCK:
        _TARGET_DOWN_STATE.update(consec=0, decided=False, prompting=False, threshold=0)


def note_target_response() -> None:
    """Any HTTP response (even 4xx/5xx) proves the host is alive → reset streak."""
    if _TARGET_DOWN_STATE["consec"]:
        with _TARGET_DOWN_LOCK:
            if not _TARGET_DOWN_STATE["decided"]:
                _TARGET_DOWN_STATE["consec"] = 0


def note_target_unreachable(exc: "BaseException | None" = None) -> None:
    """
    Record one FINAL (retries exhausted) target connection failure. When the
    consecutive count crosses the threshold, prompt the user (interactive) or
    stop the scan (non-interactive). Thread-safe; prompts at most once per arm.
    """
    # Proxy/Tor failures are a DIFFERENT problem (_note_tor_egress_down handles
    # them); they must not be counted as the TARGET being down.
    if exc is not None and _looks_like_proxy_error(exc):
        return

    should_prompt = False
    consec = 0
    with _TARGET_DOWN_LOCK:
        if _TARGET_DOWN_STATE["decided"] or _TARGET_DOWN_STATE["prompting"]:
            return
        _TARGET_DOWN_STATE["consec"] += 1
        consec = _TARGET_DOWN_STATE["consec"]
        thr = _TARGET_DOWN_STATE["threshold"] or _target_down_threshold()
        _TARGET_DOWN_STATE["threshold"] = thr
        if consec >= thr:
            _TARGET_DOWN_STATE["prompting"] = True
            should_prompt = True

    if should_prompt:
        _decide_target_unreachable(consec)


def _decide_target_unreachable(consec: int) -> None:
    """Warn the user about the unreachable target and stop or keep trying."""
    import sys as _sys
    msg = (f"[!] HEDEFE ULASILAMIYOR: {consec} ardisik baglanti hatasi "
           f"(timeout/refused/DNS), arada TEK basarili yanit yok. "
           f"Hedef kapanmis ya da sizi engelliyor olabilir.")
    _logger.warning(msg)
    try:
        print("\033[33m\n" + msg + "\033[0m", flush=True)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._lifecycle._decide_target_unreachable", _swallowed)

    try:
        interactive = bool(_sys.stdin) and _sys.stdin.isatty()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.http._lifecycle._decide_target_unreachable", _swallowed)
        interactive = False

    stop = True
    if interactive:
        try:
            ans = input(
                "  Taramayi DURDURMAK ister misiniz? (D=Dur / Enter=devam dene): "
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "d"
        stop = ans in ("d", "dur", "s", "stop", "e", "evet", "y", "yes")
    else:
        try:
            print("  [i] Etkilesimsiz: hedef erisilemez - tarama durduruluyor "
                  "(bos ogutme onlendi).", flush=True)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.http._lifecycle._decide_target_unreachable", _swallowed)

    if stop:
        with _TARGET_DOWN_LOCK:
            _TARGET_DOWN_STATE["decided"] = True
            _TARGET_DOWN_STATE["prompting"] = False
        signal_scan_over()
        try:
            print("  [i] Tarama durduruldu (hedef erisilemez). "
                  "O ana kadarki bulgular raporlanacak.\n", flush=True)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.http._lifecycle._decide_target_unreachable", _swallowed)
    else:
        # Devam: sayaci sifirla, esigi ikiye katla (tekrar tekrar sormamak icin).
        with _TARGET_DOWN_LOCK:
            _TARGET_DOWN_STATE["consec"] = 0
            _TARGET_DOWN_STATE["threshold"] = max(
                _TARGET_DOWN_STATE["threshold"] * 2, _target_down_threshold() * 2
            )
            _TARGET_DOWN_STATE["prompting"] = False
        try:
            print("  [i] Devam ediliyor. Hedef yine yanit vermezse tekrar sorulacak.\n",
                  flush=True)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.http._lifecycle._decide_target_unreachable", _swallowed)
