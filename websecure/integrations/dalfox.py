"""
websecure.integrations.dalfox
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
dalfox — hızlı XSS analiz ve doğrulama aracı entegrasyonu.

Özellikler
----------
* WebSecure XSS bulgularını dalfox ile doğrulama
* Tekil URL / parametre bazlı XSS taraması
* DOM XSS desteği
* Blind XSS (OOB callback ile)
* WAF bypass payload entegrasyonu
* Pipe mode: URL listesi stdin'den işleme
* ToolIntegration arayüzü (SOLID OCP/DIP)
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from websecure.integrations.base import (
    ToolFinding,
    ToolIntegration,
    ToolResult,
    ToolSeverity,
    ToolStatus,
    effective_timeout,
    run_tracked_proc,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# DalfoxFinding — dalfox ham bulgusu
# ---------------------------------------------------------------------------

@dataclass
class DalfoxFinding:
    """dalfox çıktısından ayrıştırılmış tek XSS bulgusu."""
    url: str
    param: str = ""
    payload: str = ""
    poc: str = ""
    cwe: str = "CWE-79"
    severity: str = "Medium"
    xss_type: str = ""          # "R" (Reflected), "S" (Stored), "D" (DOM)
    evidence: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def xss_type_full(self) -> str:
        _map = {"R": "Reflected XSS", "S": "Stored XSS", "D": "DOM XSS", "B": "Blind XSS"}
        return _map.get(self.xss_type, f"XSS ({self.xss_type})")


# ---------------------------------------------------------------------------
# DalfoxWrapper
# ---------------------------------------------------------------------------

class DalfoxWrapper(ToolIntegration):
    """
    dalfox XSS tarayıcı entegrasyonu.

    Hem tekil URL taraması hem de WebSecure bulgularını
    doğrulama (verify modu) destekler.
    """

    def __init__(
        self,
        binary_path: Optional[str] = None,
        worker_count: int = 100,
        timeout_s: int = 10,
        blind_callback: str = "",
        waf_evasion: bool = True,
        output_all: bool = False,
        proxy: str = "",
        delay_ms: int = 0,
    ) -> None:
        super().__init__(binary_path or "dalfox")
        self.worker_count = worker_count
        self.timeout_s = timeout_s
        self.blind_callback = blind_callback
        self.waf_evasion = waf_evasion
        self.output_all = output_all
        self.proxy = proxy
        self.delay_ms = max(0, int(delay_ms or 0))

    # ------------------------------------------------------------------ #
    # ToolIntegration arayüzü
    # ------------------------------------------------------------------ #

    @property
    def tool_name(self) -> str:
        return "dalfox"

    # is_available → ToolIntegration ortak varsayılanı (binary tools/'da veya PATH'te).

    # v3 (Rust) `--version` destekler, `version` alt komutu YOK (hedef sanıp tarar);
    # v2 (Go) tersi: `version` alt komutu var, `--version` bilinmeyen bayrak.
    _VERSION_ARGS = ("--version",)
    _major: Optional[int] = None

    def _version_output(self) -> str:
        out = super()._version_output()
        if not re.search(r"\d+\.\d+", out or ""):
            self._VERSION_ARGS = ("version",)      # v2 geri dönüşü
            try:
                out = super()._version_output()
            finally:
                self._VERSION_ARGS = ("--version",)
        return out

    def major_version(self) -> int:
        """dalfox ana sürümü (bilinemezse 3 — tools/ içindeki paket v3)."""
        if self._major is None:
            m = re.search(r"(\d+)\.\d+", self.version() or "")
            self._major = int(m.group(1)) if m else 3
        return self._major

    def run(self, target: str, **kwargs) -> ToolResult:
        """
        Tek URL'yi dalfox ile tara.

        Anahtar argümanlar
        ------------------
        params         : List[str] — test edilecek parametre isimleri
        data           : str — POST body
        cookie         : str — Cookie başlığı
        headers        : Dict[str, str] — Ek başlıklar
        method         : str — "GET" veya "POST"
        blind_callback : str — Blind XSS callback URL
        """
        return self.scan_url(
            url=target,
            params=kwargs.get("params", []),
            data=kwargs.get("data", ""),
            cookie=kwargs.get("cookie", ""),
            headers=kwargs.get("headers", {}),
            method=kwargs.get("method", "GET"),
            blind_callback=kwargs.get("blind_callback", self.blind_callback),
        )

    # ------------------------------------------------------------------ #
    # Tarama metotları
    # ------------------------------------------------------------------ #

    def scan_url(
        self,
        url: str,
        params: Optional[List[str]] = None,
        data: str = "",
        cookie: str = "",
        headers: Optional[Dict[str, str]] = None,
        method: str = "GET",
        blind_callback: str = "",
    ) -> ToolResult:
        """Tekil URL'yi dalfox ile tara."""
        if not self.is_available():
            logger.warning("[dalfox] Binary bulunamadı, atlanıyor.")
            return ToolResult(tool=self.tool_name, target=url, status=ToolStatus.NOT_FOUND)

        start = time.monotonic()
        fd, out_file = tempfile.mkstemp(suffix=".json", prefix="ws_dalfox_")
        os.close(fd)

        try:
            cmd = self._build_url_command(
                url=url,
                out_file=out_file,
                params=params or [],
                data=data,
                cookie=cookie,
                headers=headers or {},
                method=method,
                blind_callback=blind_callback or self.blind_callback,
            )

            logger.info(f"[dalfox] URL taranıyor -> {url}")
            _timeout_df = max(60, self.timeout_s * 30)
            proc, _unreg = run_tracked_proc(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                _, stderr_b = proc.communicate(timeout=effective_timeout(_timeout_df))
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                logger.warning(f"[dalfox] Timeout ({_timeout_df}s)")
                stderr_b = b""
            finally:
                _unreg(proc)

            # 3221225786 (0xC000013A STATUS_CONTROL_C_EXIT) / -1073741510 = süreç
            # Ctrl+C ile öldürüldü → KULLANICI İPTALİ, hata değil. Eskiden bu kod
            # WARNING olarak basılıyordu ("[dalfox] Çıkış kodu 3221225786") ve
            # kullanıcıyı "dalfox çöktü / sqlmap değil miydi?" diye yanıltıyordu.
            # Artık iptal olarak debug'a düşürülür; yalnız GERÇEK hata kodları uyarır.
            if proc.returncode in (3221225786, -1073741510):
                logger.debug("[dalfox] Ctrl+C ile durduruldu (çıkış kodu %s) — iptal", proc.returncode)
            elif proc.returncode not in (0, 1):
                stderr_out = (stderr_b or b"").decode("utf-8", "ignore")[:300]
                logger.warning(f"[dalfox] Çıkış kodu {proc.returncode}: {stderr_out}")

            dalfox_findings = self._parse_output(out_file)
            findings = self._to_tool_findings(dalfox_findings)
            duration = time.monotonic() - start

            logger.info(f"[dalfox] {url}: {len(findings)} XSS bulgusu  {duration:.1f}s")

            return ToolResult(
                tool=self.tool_name,
                target=url,
                status=ToolStatus.SUCCESS,
                findings=findings,
                duration_s=duration,
                extra={"dalfox_findings": [vars(df) for df in dalfox_findings]},
            )

        except Exception as exc:
            logger.error(f"[dalfox] Hata: {exc!r}", exc_info=True)
            return ToolResult(
                tool=self.tool_name, target=url, status=ToolStatus.ERROR, stderr=str(exc)
            )
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass

    def verify_xss_findings(
        self,
        xss_findings: List[Dict[str, Any]],
        cookie: str = "",
    ) -> ToolResult:
        """
        WebSecure XSS bulgularını dalfox ile doğrula.

        XSS bulgularındaki URL + parametre bilgisini kullanarak
        dalfox ile otomatik doğrulama yapar.

        Parametreler
        ------------
        xss_findings : WebSecure native XSS bulgu listesi
        cookie       : Oturum cookie'si

        Döndürür
        --------
        ToolResult — Doğrulanan bulgular
        """
        if not self.is_available():
            return ToolResult(tool=self.tool_name, target="", status=ToolStatus.NOT_FOUND)

        all_findings: List[ToolFinding] = []
        start = time.monotonic()

        for finding in xss_findings:
            # Faz watchdog tarafından terk edildiyse (veya Ctrl+C) YENİ dalfox
            # süreci açma — aksi halde bu döngü arka planda zincirleme dalfox.exe
            # sızdırır (kullanıcının yaşadığı sorunun çekirdeği). _safe terk anında
            # mark_phase_abandoned çağırır; burada görüp kalan doğrulamaları atlarız.
            try:
                from websecure.core.http import is_phase_abandoned
                if is_phase_abandoned():
                    logger.debug("[dalfox] Faz terk edildi — kalan %d doğrulama atlanıyor",
                                 len(xss_findings))
                    break
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "integrations.dalfox.verify_xss_findings", _swallowed)

            url = finding.get("url", "")
            if not url:
                continue

            # Parametreleri çıkart
            params = []
            ev = finding.get("evidence") or {}
            if isinstance(ev, dict) and ev.get("param"):
                params = [ev["param"]]

            result = self.scan_url(url=url, params=params, cookie=cookie)
            all_findings.extend(result.findings)

        return ToolResult(
            tool=self.tool_name,
            target="batch-verify",
            status=ToolStatus.SUCCESS,
            findings=all_findings,
            duration_s=time.monotonic() - start,
        )


    # ------------------------------------------------------------------ #
    # Komut oluşturma
    # ------------------------------------------------------------------ #

    def _build_url_command(
        self,
        url: str,
        out_file: str,
        params: List[str],
        data: str,
        cookie: str,
        headers: Dict[str, str],
        method: str,
        blind_callback: str,
    ) -> List[str]:
        v3 = self.major_version() >= 3
        # v3: --worker→--workers, -C→--cookies, --only-discovery-param→-p (tekrarlı),
        # --output-all→--include-all; satır-satır parse için jsonl.
        cmd = [
            self.binary, "url", url,
            "--output", out_file, "--format", "jsonl" if v3 else "json",
            "--workers" if v3 else "--worker", str(self.worker_count),
            "--timeout", str(self.timeout_s),
            "--silence",
        ]

        if params:
            if v3:
                for prm in params:
                    cmd.extend(["-p", prm])
            else:
                cmd.extend(["--only-discovery-param", ",".join(params)])

        if data:
            cmd.extend(["--data", data])

        if cookie:
            cmd.extend(["--cookies" if v3 else "-C", cookie])

        if method.upper() == "POST":
            cmd.append("--method=POST")

        if blind_callback:
            cmd.extend(["--blind", blind_callback])

        if self.waf_evasion:
            cmd.append("--waf-evasion")

        if self.output_all:
            cmd.append("--include-all" if v3 else "--output-all")

        if self.proxy:
            cmd.extend(["--proxy", self.proxy])

        if self.delay_ms:
            cmd.extend(["--delay", str(self.delay_ms)])

        for h_name, h_val in headers.items():
            cmd.extend(["-H", f"{h_name}: {h_val}"])

        return cmd

    # ------------------------------------------------------------------ #
    # Çıktı ayrıştırma
    # ------------------------------------------------------------------ #

    def _parse_output(self, out_file: str) -> List[DalfoxFinding]:
        findings: List[DalfoxFinding] = []
        if not os.path.exists(out_file):
            return findings

        try:
            with open(out_file, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        if not isinstance(data, dict) or ("meta" in data and "payload" not in data):
                            continue   # v3 jsonl ilk satırı: tarama özeti
                        df = self._parse_finding(data)
                        if df:
                            findings.append(df)
                    except json.JSONDecodeError:
                        # dalfox text çıktı satırı — PoC içeriyorsa kaydet
                        if "POC" in line or "VULN" in line:
                            findings.append(DalfoxFinding(
                                url="", payload=line.strip(),
                                xss_type="R", evidence=line,
                            ))
        except Exception as exc:
            logger.debug(f"[dalfox] Çıktı parse hatası: {exc!r}")

        return findings

    def _parse_finding(self, data: Dict[str, Any]) -> Optional[DalfoxFinding]:
        try:
            return DalfoxFinding(
                # v3: PoC URL'si "data" alanında (url anahtarı yok)
                url=(data.get("query_url") or data.get("url")
                     or (data.get("data") if str(data.get("data") or "").startswith("http") else "")
                     or ""),
                param=data.get("param") or data.get("parameter") or "",
                payload=data.get("payload") or "",
                poc=data.get("poc") or data.get("PoC") or data.get("message_str") or "",
                cwe=data.get("cwe") or "CWE-79",
                severity=data.get("severity") or "Medium",
                xss_type=data.get("type") or data.get("xss_type") or "R",
                evidence=data.get("evidence") or data.get("poc") or "",
                raw=data,
            )
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "integrations.dalfox._parse_finding", _swallowed)
            return None

    # ------------------------------------------------------------------ #
    # ToolFinding dönüşümü
    # ------------------------------------------------------------------ #

    def _to_tool_findings(
        self, dalfox_findings: List[DalfoxFinding]
    ) -> List[ToolFinding]:
        findings: List[ToolFinding] = []
        for df in dalfox_findings:
            sev_str = df.severity.lower()
            sev = ToolSeverity.from_str(sev_str)

            findings.append(ToolFinding(
                title=df.xss_type_full,
                severity=sev,
                url=df.url,
                tool=self.tool_name,
                description=(
                    f"{df.xss_type_full} doğrulandı. Parametre: {df.param!r}"
                ),
                evidence=df.poc or df.payload or df.evidence,
                cwe_ids=[df.cwe] if df.cwe else ["CWE-79"],
                confidence="high",
                verified=True,
                tags=[t for t in ["xss", df.xss_type.lower(), "dalfox-verified"] if t],
                raw=df.raw,
            ))

        return findings


# ---------------------------------------------------------------------------
# Kısayol fonksiyonlar
# ---------------------------------------------------------------------------


__all__ = [
    "DalfoxFinding",
    "DalfoxWrapper",
]
