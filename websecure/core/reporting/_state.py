"""Süreç-geneli durum: kovalar (_buckets/_lock), global sonuçlar, sayaçlar, logger ve yardımcılar.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import logging
import threading
from collections import defaultdict
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from urllib.parse import urlparse
from websecure.core.redaction import RedactFilter


# --- Globals for async/callback reporting ---
_GLOBAL_LOCK = threading.Lock()
_GLOBAL_RESULTS: Dict[str, List[Any]] = defaultdict(list)

        
def get_global_results() -> Dict[str, List[Any]]:
    with _GLOBAL_LOCK:
        # Return a shallow copy to avoid concurrent mod issues during read
        return {k: v[:] for k, v in _GLOBAL_RESULTS.items()}


# --- ZEMSEC banner asset paths ---
# reporting.py → reporting/ paketi: aynı dizini (websecure/core) korumak için bir üst.
ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"
BANNER_FILE = "zemsec_dark.png" if (ASSETS_DIR / "zemsec_dark.png").exists() else (
    "zemsec_gri.jpg" if (ASSETS_DIR / "zemsec_gri.jpg").exists() else "")


# -------------------- Global durum (thread-safe) --------------------
_lock = threading.RLock()
_buckets: Dict[str, List[Dict[str, Any]]] = {}
# Tek, kararlı logger nesnesi: configure_logging onu YERİNDE yapılandırır (yeniden
# bağlamaz). Eskiden None başlıyor, yalnız configure_logging çağrılırsa atanıyordu →
# phases.run yolunda (API/kuyruk/e2e) perform_reporting hata dallarındaki
# _logger.debug/error AttributeError atıp asıl hatayı gizliyordu.
_logger: logging.Logger = logging.getLogger("websec")

# -------------------- Maskeleme / Redaction (FAZ 4.1 — ayrı modül) --------------------
_ENFORCE_REDACT = True


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _safe_host_for_filename(url: str) -> str:
    host = urlparse(url).hostname or "report"
    safe = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in host)
    return safe[:100] or "report"


# -------------------- Logging --------------------
def configure_logging(level: str | int = "INFO", fmt: str = "[%(levelname)s] %(message)s") -> logging.Logger:
    lvl = getattr(logging, str(level).upper(), logging.INFO) if isinstance(level, str) else int(level)
    _logger.setLevel(lvl)
    _logger.handlers = []
    h = logging.StreamHandler()
    h.setLevel(lvl)
    h.setFormatter(logging.Formatter(fmt))
    h.addFilter(RedactFilter())
    _logger.addHandler(h)
    return _logger


def log_info(msg, *a):  _logger.info(msg, *a)


def log_warn(msg, *a):  _logger.warning(msg, *a)


def log_err(msg, *a):   _logger.error(msg, *a)


# -------------------- Lightweight Counters (thread-safe) --------------------
_counters_lock = threading.RLock()
_counters: Dict[str, int] = {}


def counters_inc(name: str, delta: int = 1) -> None:
    if not name:
        return
    with _counters_lock:
        _counters[name] = int(_counters.get(name, 0)) + int(delta or 0)


def counters_add_bytes(n: int) -> None:
    s = str(n).strip()
    b = int(s) if (s and s.lstrip("+-").isdigit()) else 0
    counters_inc("http_bytes", b)


def counters_snapshot() -> Dict[str, int]:
    with _counters_lock:
        return dict(_counters)


def get_counters() -> Dict[str, int]:
    return counters_snapshot()
