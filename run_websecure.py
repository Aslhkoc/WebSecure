# -*- coding: utf-8 -*-
"""
WebSecure — PyInstaller giriş noktası (frozen entry point).

Dondurulmuş ``.exe`` / standalone binary bu dosyayı çalıştırır.
Kaynak koddan çalıştırmak için hâlâ ``python -m websecure`` kullanılabilir;
bu script yalnızca PyInstaller build'i içindir.
"""
from __future__ import annotations

import multiprocessing


def _run() -> None:
    # Frozen + multiprocessing güvenliği: alt süreçlerin ana programı yeniden
    # çalıştırmasını engeller (Windows 'spawn' modunda zorunlu).
    multiprocessing.freeze_support()

    # Windows konsolu (cp1252) Unicode çıktıda (↓ … ✓ ✗ ş) UnicodeEncodeError
    # fırlatıp araç indirmeyi/çıktıyı çökertebilir. UTF-8 + errors=replace ile
    # yeniden yapılandır — çökme yerine en kötü ihtimalle '?' gösterir.
    import sys
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    # Masaüstü izleme penceresi alt süreci (live_monitor --monitor bunu başlatır):
    # frozen exe'de "-m" olmadığından aynı exe bu bayrakla pencere olarak açılır.
    from websecure.core.monitor_window import FROZEN_FLAG
    if len(sys.argv) > 1 and sys.argv[1] == FROZEN_FLAG:
        from websecure.core.monitor_window import main as _monitor_main
        sys.exit(_monitor_main(sys.argv[1:]))

    # Alt komutlar (serve/diff/queue/schedule/api/db/plugin/…) exe'den de erişilebilsin;
    # eskiden yalnız pip ile gelen `websecure` betiği cli.commands'a gidiyordu.
    from websecure.cli.commands import dispatch_subcommand
    _rc = dispatch_subcommand(sys.argv[1:])
    if _rc is not None:
        sys.exit(_rc)

    from websecure.main import main
    main()


if __name__ == "__main__":
    _run()
