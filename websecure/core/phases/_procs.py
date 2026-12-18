"""Alt-süreç (nmap/ffuf/sqlmap…) kaydı, faz-farkında sonlandırma ve SIGINT/iptal.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import os
import signal
import threading
from typing import Optional
from websecure.core.phases._common import (
    _logger,
)


# Global cancel event — set by SIGINT handler or external callers to stop the scan
_SCAN_CANCEL = threading.Event()

# Kayıtlı alt süreçler — (proc, phase_id) çiftleri olarak tutulur.
#   • Ctrl+C → _kill_all_children: HEPSİ öldürülür.
#   • Faz watchdog'la terk edildiğinde → kill_phase_children(phase): YALNIZ o
#     fazın hâlâ canlı süreçleri öldürülür. Böylece dalfox/ffuf/katana gibi
#     araçlar fazları bittikten sonra arka planda sızıp koşmaya devam etmez
#     ("araç görevini bitirip ölmeli; fazı aşan artık temizlenir"). Tam güç
#     KORUNUR: öldürme yalnız faz GERÇEKTEN bütçesini aştığında/iptalde olur.
_CHILD_PROCS: list = []          # list[tuple[proc, str]]
_CHILD_PROCS_LOCK = threading.Lock()


def _current_phase_tag() -> str:
    """Kayıt anındaki aktif faz id'si (alt süreci açan faz). Wrapper'lar faz
    thread'i içinde çalıştığından ACTIVE_PHASE doğru fazı verir."""
    try:
        from websecure.core.http import ACTIVE_PHASE
        return ACTIVE_PHASE.get() or ""
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._procs._current_phase_tag", _swallowed)
        return ""


def register_child_proc(proc, phase: Optional[str] = None) -> None:
    """Subprocess'i registry'e kaydet. phase verilmezse aktif fazdan alınır →
    faz terk edilince yalnız o fazın çocukları hedeflenebilsin."""
    tag = phase if phase is not None else _current_phase_tag()
    with _CHILD_PROCS_LOCK:
        _CHILD_PROCS.append((proc, tag))


def unregister_child_proc(proc) -> None:
    with _CHILD_PROCS_LOCK:
        _CHILD_PROCS[:] = [(p, t) for (p, t) in _CHILD_PROCS if p is not proc]


def _terminate_procs(procs) -> int:
    """Süreçleri nazikçe (terminate) sonra zorla (kill) sonlandır. Canlı olanı sayar."""
    procs = [p for p in procs if p is not None]
    killed = 0
    for p in procs:
        try:
            if p.poll() is None:
                p.terminate()
                killed += 1
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._procs._terminate_procs", _swallowed)
    if procs:
        import time as _time
        _time.sleep(0.5)
        for p in procs:
            try:
                if p.poll() is None:
                    p.kill()
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.phases._procs._terminate_procs", _swallowed)
    return killed


def kill_phase_children(phase: str) -> int:
    """YALNIZ belirtilen fazın kayıtlı, hâlâ canlı alt süreçlerini öldür.
    Faz watchdog tarafından terk edildiğinde (veya iptalde) çağrılır →
    dalfox/ffuf/katana/httpx arka planda sızmaya devam etmez."""
    with _CHILD_PROCS_LOCK:
        procs = [p for (p, t) in _CHILD_PROCS if t == phase]
        _CHILD_PROCS[:] = [(p, t) for (p, t) in _CHILD_PROCS if t != phase]
    n = _terminate_procs(procs)
    if n:
        _logger.info("[phases] '%s' fazı terk edildi — %d artık alt süreç öldürüldü", phase, n)
    return n


def _kill_all_children() -> None:
    """Tüm kayıtlı alt süreçleri sonlandır (Ctrl+C)."""
    with _CHILD_PROCS_LOCK:
        procs = [p for (p, _t) in _CHILD_PROCS]
        _CHILD_PROCS.clear()
    _terminate_procs(procs)


def _install_sigint_handler():
    """Install SIGINT handler: 1. Ctrl+C → graceful stop + 5s force exit.
    2. Ctrl+C × 2 → anında çıkış."""
    if threading.current_thread() is not threading.main_thread():
        return
    try:
        def _handler(_signum, _frame):
            if _SCAN_CANCEL.is_set():
                # İkinci Ctrl+C → anında çık
                print("\n[!] Zorla çıkılıyor (os._exit)...")
                _kill_all_children()
                os._exit(1)

            print("\n[!] Ctrl+C — tarama durduruluyor... (tekrar basarsan anında çıkar)")
            _SCAN_CANCEL.set()
            _kill_all_children()

            # 8 saniye içinde program kendisi çıkmazsa zorla çık
            def _force_exit():
                import time as _t
                _t.sleep(8)
                if not _SCAN_CANCEL.is_set():
                    return
                print("\n[!] Zaman aşımı — program zorla kapatılıyor.")
                os._exit(0)

            _fe = threading.Thread(target=_force_exit, daemon=True)
            _fe.start()

        signal.signal(signal.SIGINT, _handler)
    except (OSError, ValueError) as _fix_e:
        _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")
