"""
websecure.core.utils.helpers
-----------------------------
Config değer dönüştürücüler, rastgele dizge, yansıma temizleme ve kanıt yardımcıları.
"""
import html
import json
import logging
import os
import random
import re
import string
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict
from urllib.parse import quote, quote_plus

_logger = logging.getLogger(__name__)

# ====================== Config değer dönüştürücüler ======================
# config/CLI/YAML değerleri str/int/float/bool karışık gelir; her modül kendi
# _to_bool/_to_int/_to_float kopyasını tutuyordu (9 kopya) → tek kaynak.

_TRUE_TOKENS = frozenset({"1", "true", "yes", "on", "enable", "enabled"})
_FALSE_TOKENS = frozenset({"0", "false", "no", "off", "disable", "disabled"})
_FLOAT_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
_INT_RE = re.compile(r"[+-]?\d+")


def as_bool(x: Any, default: Any = False) -> Any:
    """bool / sayı (≠0) / "true|yes|on|enable[d]" / "false|no|off|disable[d]" → bool; aksi default."""
    if isinstance(x, bool):
        return x
    if isinstance(x, (int, float)):
        return x != 0
    if isinstance(x, str):
        s = x.strip().lower()
        if s in _TRUE_TOKENS:
            return True
        if s in _FALSE_TOKENS:
            return False
    return default


def as_int(x: Any, default: Any = 0) -> Any:
    """int / tam-değerli float / "[+-]123" → int; aksi default."""
    if isinstance(x, int):
        return x
    if isinstance(x, float) and x.is_integer():
        return int(x)
    if isinstance(x, str) and _INT_RE.fullmatch(x.strip()):
        return int(x.strip())
    return default


def as_float(x: Any, default: Any = 0.0) -> Any:
    """int/float / sayısal dizge (bilimsel gösterim dahil) → float; aksi default."""
    if isinstance(x, (int, float)):
        return float(x)
    if isinstance(x, str) and _FLOAT_RE.fullmatch(x.strip()):
        return float(x.strip())
    return default


# ========================== Kalıcı JSON ==========================

_PATH_LOCKS: Dict[str, threading.Lock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _path_lock(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        return _PATH_LOCKS.setdefault(key, threading.Lock())


def write_json_atomic(path: "Path | str", data: Any) -> None:
    """JSON'u atomik yaz: benzersiz geçici dosya + os.replace. Eşzamanlı iki kayıt
    aynı .tmp'ye yazıp birbirini bozamaz; yarım yazılmış dosya asla görünmez.
    Hata çağırana yükselir (çağıran kendi etiketiyle loglar)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.stem}_{uuid.uuid4().hex[:8]}.tmp")
    # Windows: aynı hedefe eşzamanlı os.replace PermissionError verir → yol başına
    # sırala; antivirüs/indeksleyici yeni dosyayı anlık tutabilir → kısa yeniden deneme.
    with _path_lock(path):
        try:
            tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            for attempt in range(5):
                try:
                    os.replace(tmp, path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        finally:
            if tmp.exists():
                tmp.unlink()


def read_json(path: "Path | str", default: Any = None) -> Any:
    """Dosya yoksa default; varsa ayrıştırılmış JSON (bozuksa hata yükselir)."""
    path = Path(path)
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


# ========================== Strings ==========================

def random_string(length: int = 8, chars: str = string.ascii_letters + string.digits) -> str:
    return "".join(random.choice(chars) for _ in range(length))

# ========================== Identity / Headers ==========================

# ========================== Callable Helpers ==========================



# ========================== URL Helpers ==========================



# ========================== Response Evidence Helpers ==========================

def strip_reflections(text: str, payload: str) -> str:
    """Yanıttan payload'ın YANSIMASINI (ham / HTML-escape'li / URL-kodlu) çıkar.

    Girdiyi geri yansıtan her uçta payload kendi imzasıyla eşleşir (cmdi'de
    ``echo CMDI_$(id)``, open redirect'te ``window.location='…canary'``) → sahte
    bulgu. Kanıt yalnız payload metninin DIŞINDA kalan yanıtta aranmalı.
    """
    if not text or not payload:
        return text or ""
    for form in {payload, html.escape(payload), html.escape(payload, quote=False),
                 quote(payload), quote_plus(payload)}:
        if form:
            text = text.replace(form, " ")
    return text
