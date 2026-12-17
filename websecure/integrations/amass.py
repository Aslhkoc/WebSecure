"""
websecure.integrations.amass
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Amass subdomain + ASN keşif entegrasyonu.

Özellikler
----------
* Pasif subdomain enumeration (API kaynakları: Shodan, Censys, VirusTotal vb.)
* Aktif DNS brute-force (opsiyonel)
* ASN / CIDR keşfi
* Amass DB'den geçmiş tarama verisi okuma
* ToolIntegration arayüzü (base.py) — SOLID OCP/DIP uyumlu
"""
from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from websecure.core.egress import tor_socks_url
from websecure.core.utils.net import is_public_dns_name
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

# Windows: alt sürecin YENİ konsol penceresi açmasını engelle (POSIX'te 0 = etkisiz).
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


class AmassEngine:
    """amass v5 `enum`/`intel` için arka plan motorunun (`amass engine`) yaşam döngüsü.

    amass v5, motor çalışmıyorsa onu KENDİSİ başlatır: Windows'ta bu süreç ayrı bir
    konsol penceresi açar, tarama bitince öksüz kalır ve 0.0.0.0:4000'de dinlemeye
    devam eder (2026-12-10 Juice taraması: "taramada cmd açılıyor"). Çözüm: motoru
    biz pencere açmadan başlatırız, amass hazır motoru kullanır (yenisini açmaz), iş
    bitince durdururuz. Zaten çalışan bir motor varsa (kullanıcınınki) dokunulmaz.
    """

    PORT = 4000
    _READY_TIMEOUT_S = 20.0

    def __init__(self, binary: str) -> None:
        self._binary = binary
        self._proc: Optional[subprocess.Popen] = None
        self._unregister = None

    @classmethod
    def _listening(cls) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", cls.PORT), timeout=0.5):
                return True
        except OSError:
            return False

    def __enter__(self) -> "AmassEngine":
        if self._listening():
            return self                        # mevcut motor: başkasının, sahiplenme
        try:
            self._proc, self._unregister = run_tracked_proc(
                [self._binary, "engine"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, creationflags=_NO_WINDOW,
            )
        except OSError as exc:
            logger.debug(f"[Amass] engine başlatılamadı: {exc!r}")
            return self
        deadline = time.monotonic() + self._READY_TIMEOUT_S
        while time.monotonic() < deadline and self._proc.poll() is None:
            if self._listening():
                break
            time.sleep(0.3)
        return self

    def __exit__(self, *_exc_info: Any) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        except OSError as exc:
            logger.debug(f"[Amass] engine durdurulamadı: {exc!r}")
        finally:
            if self._unregister is not None:
                self._unregister(proc)


# ---------------------------------------------------------------------------
# AmassWrapper
# ---------------------------------------------------------------------------

class AmassWrapper(ToolIntegration):
    """
    Amass subdomain + ASN enumeration aracı entegrasyonu.

    Parametreler
    ------------
    binary_path  : Amass binary yolu (None -> otomatik keşif)
    passive_only : True -> sadece pasif kaynaklar (aktif DNS yok)
    timeout_s    : Maksimum tarama süresi (saniye)
    """

    def __init__(
        self,
        binary_path: Optional[str] = None,
        passive_only: bool = True,
        timeout_s: int = 300,
        resolvers: Optional[List[str]] = None,
        wordlist: Optional[str] = None,
        max_dns_queries: int = 20000,
    ) -> None:
        super().__init__(binary_path or "amass")
        self.passive_only = passive_only
        self.timeout_s = timeout_s
        self.resolvers = resolvers or []
        self.wordlist = wordlist
        self.max_dns_queries = max_dns_queries

    # ------------------------------------------------------------------ #
    # ToolIntegration arayüzü
    # ------------------------------------------------------------------ #

    @property
    def tool_name(self) -> str:
        return "amass"

    # is_available → ToolIntegration ortak varsayılanı (binary tools/'da veya PATH'te).

    # Amass v5'te "version" subcommand yok; sürüm -h başlığından okunur.
    _VERSION_ARGS = ("-h",)

    def run(self, target: str, **kwargs) -> ToolResult:
        """
        Amass enum çalıştır.

        Parametreler
        ------------
        target : Hedef URL veya domain (örn. "https://example.com" veya "example.com")

        Anahtar argümanlar
        ------------------
        passive_only  : bool (override)
        timeout_s     : int (override)
        include_asn   : bool (ASN keşfi de yap)
        config_path   : str (Amass config dosyası)
        """
        domain = _extract_domain(target)
        if not domain:
            return ToolResult(
                tool=self.tool_name, target=target,
                status=ToolStatus.ERROR,
                stderr=f"Geçersiz hedef domain: {target!r}",
            )

        if not is_public_dns_name(domain):
            logger.info(f"[Amass] {domain} bir IP/yerel ad — alt alan adı keşfi atlanıyor")
            return ToolResult(tool=self.tool_name, target=target, status=ToolStatus.SKIPPED,
                              stderr="hedef IP/yerel ad: subdomain keşfi uygulanmaz")

        # GİZLİLİK: amass'ın proxy desteği yok; doğrudan DNS sorguları (yerel çözücü)
        # + kaynak bağlantıları GERÇEK IP ile gider. Tor açıkken çalıştırılmaz —
        # anahtarsız pasif kaynaklar (crt.sh/CertSpotter/urlscan/RapidDNS) ve
        # subfinder (-proxy) Tor'dan aynı işi görür.
        if tor_socks_url():
            logger.warning("[Amass] Tor açık — amass proxy desteklemediği için atlandı "
                           "(gerçek IP/DNS sızdırırdı)")
            return ToolResult(tool=self.tool_name, target=target, status=ToolStatus.SKIPPED,
                              stderr="Tor açık: amass proxy desteklemez (IP/DNS sızıntısı)")

        if not self.is_available():
            logger.warning("[Amass] Binary bulunamadı, atlanıyor.")
            return ToolResult(tool=self.tool_name, target=target, status=ToolStatus.NOT_FOUND)

        passive = kwargs.get("passive_only", self.passive_only)
        timeout_s = kwargs.get("timeout_s", self.timeout_s)
        include_asn = kwargs.get("include_asn", False)
        config_path = kwargs.get("config_path")

        start = time.monotonic()

        # Amass v5 -oA flag'i ile prefix-based dosya üretir: prefix.json, prefix.txt
        out_prefix = os.path.join(tempfile.gettempdir(), f"ws_amass_{uuid.uuid4().hex[:12]}")

        try:
            with AmassEngine(self.binary):
                subdomains = self._run_enum(
                    domain=domain,
                    out_prefix=out_prefix,
                    passive=passive,
                    timeout_s=timeout_s,
                    config_path=config_path,
                )

                asn_data: List[Dict[str, Any]] = []
                if include_asn:
                    asn_data = self._run_intel(domain, timeout_s=min(timeout_s, 60))

            findings = self._build_findings(domain, subdomains, asn_data)
            duration = time.monotonic() - start

            logger.info(
                f"[Amass] {domain}: {len(subdomains)} subdomain  "
                f"{len(asn_data)} ASN  {duration:.1f}s"
            )

            return ToolResult(
                tool=self.tool_name,
                target=target,
                status=ToolStatus.SUCCESS,
                findings=findings,
                duration_s=duration,
                extra={
                    "domain": domain,
                    "subdomains": list(subdomains),
                    "asn_data": asn_data,
                },
            )

        except subprocess.TimeoutExpired:
            logger.warning(f"[Amass] Zaman aşımı ({timeout_s}s)")
            return ToolResult(
                tool=self.tool_name, target=target,
                status=ToolStatus.TIMEOUT,
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            logger.error(f"[Amass] Hata: {exc!r}", exc_info=True)
            return ToolResult(
                tool=self.tool_name, target=target,
                status=ToolStatus.ERROR,
                stderr=str(exc),
            )
        finally:
            # Amass -oA prefix.json, prefix.txt ve diğer dosyaları temizle
            for _ext in (".json", ".txt"):
                _p = out_prefix + _ext
                try:
                    os.unlink(_p)
                except OSError:
                    pass

    # ------------------------------------------------------------------ #
    # Amass komutları
    # ------------------------------------------------------------------ #

    def _run_enum(
        self,
        domain: str,
        out_prefix: str,
        passive: bool,
        timeout_s: int,
        config_path: Optional[str],
    ) -> Set[str]:
        """Amass enum çalıştır, subdomain setini döndür."""
        # Amass v5: -oA ile prefix.json + prefix.txt üretir; -json flag'i yok
        cmd = [self.binary, "enum", "-d", domain, "-oA", out_prefix, "-silent"]

        if not passive:
            cmd.extend(["-active", "-brute"])
            if self.wordlist and Path(self.wordlist).exists():
                cmd.extend(["-w", self.wordlist])   # -wl → -w (v5 flag adı)

        rf_file: Optional[str] = None
        if self.resolvers:
            # -rf dosya yolu bekliyor; IP listesini geçici dosyaya yaz
            fd_r, rf_file = tempfile.mkstemp(suffix=".txt", prefix="ws_amass_rf_")
            try:
                with os.fdopen(fd_r, "w") as _f:
                    _f.write("\n".join(self.resolvers))
                cmd.extend(["-rf", rf_file])
            except Exception as exc:
                logger.debug(f"[Amass] Resolver dosyası oluşturulamadı: {exc!r}")
                try:
                    os.close(fd_r)
                except OSError:
                    pass

        # -max-dns-queries v5'te yok — kaldırıldı

        if config_path and Path(config_path).exists():
            cmd.extend(["-config", config_path])

        logger.info(f"[Amass] enum başlatılıyor -> domain={domain}  passive={passive}")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=_NO_WINDOW,
        )
        try:
            _, stderr_b = proc.communicate(timeout=effective_timeout(timeout_s))
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            logger.warning(f"[Amass] enum zaman aşımı ({timeout_s}s) — kısmi sonuçlar ayrıştırılıyor")
        else:
            if proc.returncode not in (0, 1):
                stderr_out = (stderr_b or b"").decode("utf-8", "ignore")[:300]
                logger.warning(f"[Amass] enum çıkış kodu {proc.returncode}: {stderr_out}")
        finally:
            if rf_file:
                try:
                    os.unlink(rf_file)
                except OSError:
                    pass

        return self._parse_json_output(out_prefix + ".json")

    def _run_intel(self, domain: str, timeout_s: int = 60) -> List[Dict[str, Any]]:
        """Amass intel ile ASN/CIDR bilgisi al."""
        cmd = [self.binary, "intel", "-whois", "-d", domain]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout_s,
                check=False,
                creationflags=_NO_WINDOW,
            )
            out = (proc.stdout or b"").decode("utf-8", "ignore")
            return self._parse_intel_output(out)
        except subprocess.TimeoutExpired:
            logger.debug(f"[Amass] intel zaman aşımı ({timeout_s}s)")
            return []
        except Exception as exc:
            logger.debug(f"[Amass] intel hatası: {exc!r}")
            return []

    # ------------------------------------------------------------------ #
    # Çıktı ayrıştırma
    # ------------------------------------------------------------------ #

    def _parse_json_output(self, file_path: str) -> Set[str]:
        """Amass JSON satır çıktısından subdomain'leri çıkart."""
        subdomains: Set[str] = set()
        if not os.path.exists(file_path):
            return subdomains
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        # Amass JSON formatı: {"name": "sub.example.com", ...}
                        name = data.get("name") or data.get("hostname") or ""
                        if name:
                            subdomains.add(name.lower().rstrip("."))
                    except json.JSONDecodeError:
                        # Plain text satır da olabilir
                        if "." in line and " " not in line:
                            subdomains.add(line.lower())
        except Exception as exc:
            logger.debug(f"[Amass] JSON çıktı parse hatası: {exc!r}")
        return subdomains

    def _parse_intel_output(self, output: str) -> List[Dict[str, Any]]:
        """Amass intel metin çıktısından ASN/CIDR verisini çıkart."""
        results = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            # Örn: "AS12345 - EXAMPLE-NET, Example Corp\n  192.0.2.0/24"
            if line.startswith("AS"):
                parts = line.split(" - ", 1)
                asn = parts[0].strip()
                org = parts[1].strip() if len(parts) > 1 else ""
                results.append({"asn": asn, "org": org, "cidrs": []})
            elif "/" in line and results:
                results[-1]["cidrs"].append(line)
        return results

    # ------------------------------------------------------------------ #
    # Finding üretimi
    # ------------------------------------------------------------------ #

    def _build_findings(
        self,
        domain: str,
        subdomains: Set[str],
        asn_data: List[Dict[str, Any]],
    ) -> List[ToolFinding]:
        findings: List[ToolFinding] = []

        # Keşfedilen subdomain'ler -> tek bir bilgi bulgusu
        if subdomains:
            findings.append(ToolFinding(
                title=f"Subdomain Keşfi — {len(subdomains)} subdomain",
                severity=ToolSeverity.INFO,
                url=f"https://{domain}",
                tool=self.tool_name,
                description=(
                    f"{len(subdomains)} subdomain keşfedildi: "
                    + ", ".join(sorted(subdomains)[:10])
                    + ("..." if len(subdomains) > 10 else "")
                ),
                evidence="\n".join(sorted(subdomains)),
                tags=["recon", "subdomain"],
                confidence="high",
                verified=True,
            ))

        # ASN verisi
        for asn in asn_data:
            if asn.get("asn"):
                findings.append(ToolFinding(
                    title=f"ASN Keşfi — {asn['asn']}",
                    severity=ToolSeverity.INFO,
                    url=f"https://{domain}",
                    tool=self.tool_name,
                    description=f"ASN: {asn['asn']}  Org: {asn.get('org', 'N/A')}  CIDRs: {asn.get('cidrs', [])}",
                    evidence=json.dumps(asn, ensure_ascii=False),
                    tags=["recon", "asn", "network"],
                    confidence="high",
                    verified=True,
                    raw=asn,
                ))

        return findings


# ---------------------------------------------------------------------------
# Yardımcı fonksiyonlar
# ---------------------------------------------------------------------------

def _extract_domain(target: str) -> str:
    """URL veya domain string'inden ana domain çıkart."""
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        return parsed.hostname or ""
    return target.strip().lstrip("*.")



# ---------------------------------------------------------------------------
# SubfinderIntegration — Pasif subdomain OSINT
# ---------------------------------------------------------------------------

class SubfinderIntegration(ToolIntegration):
    """
    subfinder pasif subdomain enumeration entegrasyonu.

    ProjectDiscovery'nin subfinder aracını kullanarak çok sayıda
    pasif DNS kaynağından (Shodan, Censys, VirusTotal vb.) subdomain toplar.
    """

    def __init__(
        self,
        binary_path: Optional[str] = None,
        timeout_s: int = 120,
        all_sources: bool = True,
    ) -> None:
        super().__init__(binary_path or "subfinder")
        self.timeout_s = timeout_s
        self.all_sources = all_sources

    @property
    def tool_name(self) -> str:
        return "subfinder"

    # is_available → ToolIntegration ortak varsayılanı (binary tools/'da veya PATH'te).

    _VERSION_ARGS = ("-version",)

    def run(self, target: str, **kwargs) -> ToolResult:
        """
        Subfinder ile pasif subdomain enumeration.

        Anahtar argümanlar
        ------------------
        timeout_s     : int — maksimum süre (saniye)
        all_sources   : bool — tüm pasif kaynakları kullan
        """
        domain = _extract_domain(target)
        if not domain:
            return ToolResult(tool=self.tool_name, target=target,
                              status=ToolStatus.ERROR, stderr="Invalid domain")

        if not is_public_dns_name(domain):
            logger.info(f"[subfinder] {domain} bir IP/yerel ad — alt alan adı keşfi atlanıyor")
            return ToolResult(tool=self.tool_name, target=target, status=ToolStatus.SKIPPED,
                              stderr="hedef IP/yerel ad: subdomain keşfi uygulanmaz")

        if not self.is_available():
            logger.warning("[subfinder] Binary bulunamadı, atlanıyor.")
            return ToolResult(tool=self.tool_name, target=target, status=ToolStatus.NOT_FOUND)

        timeout_s = kwargs.get("timeout_s", self.timeout_s)
        start = time.monotonic()

        fd, out_file = tempfile.mkstemp(suffix=".txt", prefix="ws_subfinder_")
        os.close(fd)

        try:
            cmd = [self.binary, "-d", domain, "-o", out_file, "-silent"]
            if kwargs.get("all_sources", self.all_sources):
                cmd.append("-all")
            # GİZLİLİK: Tor açıkken tüm kaynak istekleri Tor'dan (-proxy socks5;
            # kapalı proxy ile 0 sonuç vererek doğrulandı) + güncelleme kontrolü kapalı.
            _tor = tor_socks_url()
            if _tor:
                cmd += ["-proxy", _tor, "-duc"]

            logger.info(f"[subfinder] Pasif enum başlıyor: {domain}")
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                creationflags=_NO_WINDOW,
            )
            try:
                _, stderr_b = proc.communicate(timeout=effective_timeout(timeout_s))
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                logger.warning(f"[subfinder] Zaman aşımı ({timeout_s}s) — kısmi sonuçlar ayrıştırılıyor")
            else:
                if proc.returncode not in (0, 1):
                    stderr_out = (stderr_b or b"").decode("utf-8", "ignore")[:300]
                    logger.warning(f"[subfinder] Çıkış kodu {proc.returncode}: {stderr_out}")

            subdomains = self._parse_output(out_file)
            findings = self._build_findings(domain, subdomains)
            duration = time.monotonic() - start

            logger.info(f"[subfinder] {domain}: {len(subdomains)} subdomain  {duration:.1f}s")

            return ToolResult(
                tool=self.tool_name,
                target=target,
                status=ToolStatus.SUCCESS,
                findings=findings,
                duration_s=duration,
                extra={"domain": domain, "subdomains": list(subdomains)},
            )

        except Exception as exc:
            logger.error(f"[subfinder] Hata: {exc!r}", exc_info=True)
            return ToolResult(tool=self.tool_name, target=target,
                              status=ToolStatus.ERROR, stderr=str(exc))
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass

    def _parse_output(self, out_file: str) -> Set[str]:
        subdomains: Set[str] = set()
        if not os.path.exists(out_file):
            return subdomains
        try:
            with open(out_file, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    sub = line.strip().lower()
                    if sub:
                        subdomains.add(sub)
        except Exception as exc:
            logger.debug(f"[subfinder] Çıktı parse hatası: {exc!r}")
        return subdomains

    def _build_findings(self, domain: str, subdomains: Set[str]) -> List[ToolFinding]:
        if not subdomains:
            return []
        return [ToolFinding(
            title=f"Subfinder — {len(subdomains)} Subdomain Keşfedildi",
            severity=ToolSeverity.INFO,
            url=f"https://{domain}",
            tool=self.tool_name,
            description=(
                f"Pasif OSINT ile {len(subdomains)} subdomain keşfedildi: "
                + ", ".join(sorted(subdomains)[:10])
                + ("..." if len(subdomains) > 10 else "")
            ),
            evidence="\n".join(sorted(subdomains)),
            tags=["recon", "subdomain", "passive"],
            confidence="high",
            verified=True,
        )]


__all__ = [
    "AmassWrapper",
    "SubfinderIntegration",
]
