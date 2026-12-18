"""
websecure.integrations.base
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Tüm harici araç entegrasyonları için temel soyut sınıflar ve veri modelleri.

SOLID Tasarım
-------------
- SRP  : Her sınıfın tek sorumluluğu var.
- OCP  : Yeni araç eklemek için ToolIntegration alt sınıfı yeter — base değişmez.
- LSP  : Her alt sınıf ToolIntegration yerine kullanılabilir.
- ISP  : Saveable / Correlatable ayrı protocol — araçlar sadece ihtiyaçlarını impl eder.
- DIP  : ToolManager soyut ToolIntegration'a bağımlı, somut sınıflara değil.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Max-power / timeout-free mode helper (shared by every external-tool wrapper)
# ---------------------------------------------------------------------------
# core.http.set_power_flags() mirrors the no_timeout flag into this env var so
# the integration subpackage can honor it WITHOUT importing core.http (which
# would create an import cycle). When on, every tool's subprocess wait becomes
# unbounded (None) so nmap/ffuf/nuclei/katana/sqlmap/amass/dalfox/... are never
# cut off mid-scan and reported as "timeout/skipped".

def no_timeout_mode() -> bool:
    """True when the scan runs in timeout-free 'max power' mode."""
    return os.environ.get("WEBSECURE_NO_TIMEOUT") == "1"


# Max-power FAILSAFE multiplier. Previously no_timeout mode returned ``None`` here
# (wait forever) — but a tool that genuinely HANGS (e.g. ffuf stalling on a dead
# Tor circuit, sqlmap on an unresponsive endpoint) then blocks its whole phase
# forever, freezing the entire scan until the user hits Ctrl+C. Instead we grant a
# generous-but-FINITE budget: normal × this factor. Normal operation finishes far
# earlier, so this only trips on a real hang. The result is ALWAYS >= the default
# budget, so no_timeout never cuts a tool shorter than default mode would.
# Override with WEBSECURE_NOTIMEOUT_FACTOR for power users on slow links/wordlists.
_NO_TIMEOUT_SUBPROC_FACTOR_DEFAULT = 4


def _no_timeout_factor() -> int:
    try:
        f = int(os.environ.get("WEBSECURE_NOTIMEOUT_FACTOR", "") or
                _NO_TIMEOUT_SUBPROC_FACTOR_DEFAULT)
        return f if f >= 1 else _NO_TIMEOUT_SUBPROC_FACTOR_DEFAULT
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "integrations.base._no_timeout_factor", _swallowed)
        return _NO_TIMEOUT_SUBPROC_FACTOR_DEFAULT


def effective_timeout(default):
    """
    Resolve a subprocess/communicate timeout. In max-power (no_timeout) mode the
    tool gets a generous-but-FINITE budget (default × WEBSECURE_NOTIMEOUT_FACTOR,
    default 4) instead of waiting forever — so a hung tool can never freeze the
    whole scan, while a tool making real progress is never cut short (the budget
    is always >= the default-mode value). Otherwise returns the supplied default.
    Drop-in for every ``proc.communicate(timeout=...)`` / subprocess timeout in
    the integration wrappers.
    """
    if not no_timeout_mode():
        return default
    if default is None:
        return None  # caller explicitly wants no subprocess timeout
    try:
        return max(default, default * _no_timeout_factor())
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "integrations.base.effective_timeout", _swallowed)
        return default


def tor_active_mode() -> bool:
    """True when SOCKS/Tor egress is active (env mirror set by core.http.set_power_flags)."""
    return os.environ.get("WEBSECURE_TOR_ACTIVE") == "1"


# Content-discovery fuzzers (ffuf/feroxbuster) over Tor: the no_timeout ×N
# inflation is counterproductive. Tor carries only ~2-3 req/s, so a 34-min ffuf
# (effective_timeout(600)=2400 → -maxtime ≈ 2040s) covers only a tiny wordlist
# fraction AND stalls the sequential phase pipeline for half an hour with little
# to show. Over Tor we cap these fuzzers to a realistic ceiling; off Tor they keep
# full power (effective_timeout, ×factor in no_timeout). nmap/sqlmap/nuclei do NOT
# route through this — only the directory/file/param fuzzers. User-tunable via
# WEBSECURE_TOR_DISCOVERY_CAP (seconds).
_CONTENT_DISCOVERY_TOR_CAP_DEFAULT = 420  # 7 min


def _content_discovery_tor_cap() -> int:
    try:
        c = int(os.environ.get("WEBSECURE_TOR_DISCOVERY_CAP", "") or
                _CONTENT_DISCOVERY_TOR_CAP_DEFAULT)
        return c if c >= 60 else _CONTENT_DISCOVERY_TOR_CAP_DEFAULT
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "integrations.base._content_discovery_tor_cap", _swallowed)
        return _CONTENT_DISCOVERY_TOR_CAP_DEFAULT


def active_scan_profile() -> str:
    """Etkin tarama profili (core.http.set_power_flags env'e yansıtır); yoksa ''."""
    return (os.environ.get("WEBSECURE_SCAN_PROFILE") or "").strip().lower()


def stealth_full_coverage() -> bool:
    """Stealth profili: agresifle AYNI kapsam, fark yalnız gizlilik.

    True iken içerik-keşfi Tor tavanı uygulanmaz; wordlist kapsamı agresifle
    eşittir, süre Tor hızına göre uzar (kullanıcı kararı 2026-12-10).
    """
    return active_scan_profile() == "stealth"


def content_discovery_timeout(default):
    """Subprocess budget for content-discovery fuzzers (ffuf/feroxbuster).

    Off Tor → identical to effective_timeout() (full power, ×factor in no_timeout).
    On Tor → capped to a realistic ceiling so the fuzzer can't burn ~34 min covering
    almost nothing and stalling the sequential pipeline — EXCEPT in the stealth
    profile, which must keep the same coverage as aggressive (only privacy differs):
    there the cap is not applied. Returned value is always >= 60s. Only ffuf/
    feroxbuster use this; nmap (full power) / sqlmap (firm budget) / nuclei keep
    their own budgets untouched.
    """
    eff = effective_timeout(default)
    if not tor_active_mode() or stealth_full_coverage():
        return eff
    try:
        return max(60, min(int(eff), _content_discovery_tor_cap()))
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "integrations.base.content_discovery_timeout", _swallowed)
        return eff


# ---------------------------------------------------------------------------
# Enumlar
# ---------------------------------------------------------------------------

class ToolSeverity(str, Enum):
    CRITICAL = "Critical"
    HIGH     = "High"
    MEDIUM   = "Medium"
    LOW      = "Low"
    INFO     = "Info"

    @classmethod
    def from_str(cls, s: str) -> "ToolSeverity":
        _map = {
            "critical": cls.CRITICAL,
            "high":     cls.HIGH,
            "medium":   cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "low":      cls.LOW,
            "info":     cls.INFO,
            "informational": cls.INFO,
            "unknown":  cls.INFO,
        }
        return _map.get((s or "info").lower(), cls.INFO)


class ToolStatus(str, Enum):
    SUCCESS   = "success"
    TIMEOUT   = "timeout"
    ERROR     = "error"
    SKIPPED   = "skipped"
    NOT_FOUND = "not_found"


# ---------------------------------------------------------------------------
# Veri modelleri
# ---------------------------------------------------------------------------

@dataclass
class ToolFinding:
    """
    Harici araç bulgusu — standartlaştırılmış WebSecure format.

    Bu sınıf tüm araçlardan gelen ham bulgular için ortak bir arayüz sağlar.
    SARIF, WebSecure native format, ve raporlama sistemiyle uyumludur.
    """
    title: str
    severity: ToolSeverity
    url: str
    tool: str                               # "nuclei", "dalfox", "amass" vb.

    description: str = ""
    evidence: str = ""
    remediation: str = ""
    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    confidence: str = "medium"             # high / medium / low
    verified: bool = False
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    found_at: float = field(default_factory=time.time)

    # ------------------------------------------------------------------ #
    # Parmak izi ve tekilleştirme
    # ------------------------------------------------------------------ #

    def fingerprint(self) -> str:
        """SHA256 tabanlı benzersiz parmak izi (deduplication için)."""
        key = f"{self.tool}:{self.title}:{self.url}:{self.severity.value}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        """WebSecure native raporlama formatına dönüştür."""
        # CWE boşsa finding tipinden otomatik doldur
        cwe = list(self.cwe_ids)
        if not cwe:
            try:
                from websecure.core.cvss import lookup_cwe
                cwe = lookup_cwe(self.title)
            except Exception as _fix_e:
                logger.debug(f"[integrations.base] {type(_fix_e).__name__}: {_fix_e!r}")

        return {
            "type":        self.title,
            "severity":    self.severity.value,
            "url":         self.url,
            "detail":      self.description,
            "evidence":    {
                "text":     self.evidence,
                "cve":      self.cve_ids,
                "cwe":      cwe,
                "cvss":     self.cvss_score,
                "refs":     self.references,
                "raw":      self.raw,
            },
            "confidence":  self.confidence,
            "verified":    self.verified,
            "source":      self.tool,
            "tags":        self.tags,
        }


@dataclass
class ToolResult:
    """
    Bir araç çalıştırmasının sonucu.

    Hem ham çıktıyı hem de ayrıştırılmış bulguları içerir.
    """
    tool: str
    target: str
    status: ToolStatus
    findings: List[ToolFinding] = field(default_factory=list)
    raw_output: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def success(self) -> bool:
        return self.status == ToolStatus.SUCCESS

    @property
    def finding_count(self) -> int:
        return len(self.findings)


# ---------------------------------------------------------------------------
# Soyut temel sınıf
# ---------------------------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?\b")


def run_tracked_proc(cmd: List[str], **popen_kw) -> Tuple[subprocess.Popen, Callable]:
    """Popen + tarama-iptali kaydı (Ctrl+C / terk edilen faz alt süreci öldürür).

    Döner: (proc, unregister). unregister HER ZAMAN çağrılabilir (kayıt modülü
    yoksa no-op) — çağıran `finally: unregister(proc)` yazar.
    """
    proc = subprocess.Popen(cmd, **popen_kw)
    try:
        from websecure.core.phases import register_child_proc, unregister_child_proc
        register_child_proc(proc)
        return proc, unregister_child_proc
    except Exception as exc:  # faz modülü yüklenemezse süreç yine çalışır
        logger.debug(f"[integrations] child-proc kaydı yapılamadı: {exc!r}")
        return proc, (lambda _p: None)


class ToolIntegration(ABC):
    """
    Tüm harici araç entegrasyonları için soyut temel sınıf.

    Alt sınıflar şu metotları implement etmelidir:
    - `tool_name` property
    - `is_available()` -> araç sistemde kurulu mu?
    - `run(target, **kwargs)` -> ToolResult

    Opsiyonel override:
    - `to_sarif(result)` -> SARIF formatında dict
    - `correlate(result, existing_findings)` -> deduplicated ToolResult
    """

    def __init__(self, binary_name: str = "") -> None:
        self._binary_name = binary_name
        self._binary_path: Optional[str] = None
        if binary_name:
            self._resolve_binary(binary_name)

    # ------------------------------------------------------------------ #
    # Soyut metotlar (alt sınıflar ZORUNLU implement eder)
    # ------------------------------------------------------------------ #

    @property
    @abstractmethod
    def tool_name(self) -> str:
        """Araç adı (küçük harf, örn. 'nuclei', 'amass')."""
        ...

    @abstractmethod
    def run(self, target: str, **kwargs) -> ToolResult:
        """Aracı çalıştır ve ToolResult döndür."""
        ...

    # ------------------------------------------------------------------ #
    # Ortak yardımcılar (alt sınıflar override edebilir)
    # ------------------------------------------------------------------ #

    def is_available(self) -> bool:
        """Araç binary'si tools/'da veya PATH'te çözümlendi mi?

        Ortak VARSAYILAN: amass/subfinder/interactsh/dalfox/katana/nuclei/feroxbuster
        hepsi bu birebir aynı kontrolü kendi içinde tekrar ediyordu → tek kaynağa
        indirildi. Özel durumu olan alt sınıflar override eder: sqlmap (.py script),
        ffuf (.py launcher), httpx (Go-vs-Python httpx ayrımı).
        """
        return (
            shutil.which(self.binary) is not None
            or (self._binary_path is not None and Path(self._binary_path).exists())
        )


    # Template method: alt sınıf yalnız versiyon argümanını verir ("-version",
    # "version", "-h"…); çalıştırma + ilk satırı alma tek yerde.
    _VERSION_ARGS: Tuple[str, ...] = ()

    def version(self) -> Optional[str]:
        """Araç sürümü: çıktıdaki ilk `vX.Y[.Z]` deseni (ANSI/banner atlanır);
        desen yoksa ilk boş olmayan satır; araç yoksa None."""
        out = _ANSI_RE.sub("", self._version_output())
        m = _VERSION_RE.search(out)
        if m:
            return m.group(0)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return lines[0] if lines else None

    def _version_output(self) -> str:
        """`binary _VERSION_ARGS` çıktısı (stdout, yoksa stderr); araç yoksa ''."""
        if not self._VERSION_ARGS or not self.is_available():
            return ""
        try:
            proc = subprocess.run(
                [self.binary, *self._VERSION_ARGS],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=10, check=False,
            )
            return (proc.stdout or proc.stderr or b"").decode("utf-8", "ignore")
        except (OSError, subprocess.SubprocessError):
            return ""

    # ------------------------------------------------------------------ #
    # Binary keşif
    # ------------------------------------------------------------------ #

    def _resolve_binary(self, name: str) -> None:
        """Binary'yi önce tools/ dizininde, sonra PATH'ta ara (cross-platform)."""
        # 0. Tam yol verilmişse — direkt kullan
        p = Path(name)
        if p.is_absolute() and p.exists():
            self._binary_path = str(p)
            return

        # 1. Proje tools/ dizini — platform_compat ile platform-native sıralama
        from websecure.core.paths import writable_root as _ws_root
        from websecure.core.platform_compat import find_tool_binary
        c = find_tool_binary(_ws_root(), name)
        if c is not None:
            self._binary_path = str(c)
            return

        # 2. PATH (son çare — shutil.which cross-platform)
        found = shutil.which(name)
        if found:
            self._binary_path = found
            return

        logger.debug(f"[{name}] Binary bulunamadı (tools/ ve PATH tarandı)")

    @property
    def binary(self) -> str:
        """Çözümlenmiş binary yolu (yoksa orijinal adı döner)."""
        return self._binary_path or self._binary_name

    def __repr__(self) -> str:
        avail = "[OK]" if self.is_available() else "[FAIL]"
        return f"<{self.__class__.__name__} [{avail}] binary={self.binary!r}>"



# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ToolSeverity",
    "ToolStatus",
    "ToolFinding",
    "ToolResult",
    "ToolIntegration",
]
