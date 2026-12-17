# -*- coding: utf-8 -*-
"""
websecure.core.profiles
-----------------------
Tarama Profili Sistemi v2.0

Mimari (SOLID / OOP):
  ScanProfile (ABC)       : Tum profillerin soyut taban sinifi (Template Method)
  ProfileRegistry         : Singleton kayit + lookup (Registry Deseni)
  ProfileLoader           : YAML dosyalarindan ozel profil yukleme
  ProfileValidator        : YAML sema dogrulama

Built-in Profiller:
  AggressiveProfile    : Tam kapsam, maksimum hiz
  StealthProfile       : Tam kapsam, yavas + WAF bypass
  CICDProfile          : CI/CD icin optimize (< 5 dk, kritik once)
  BugBountyProfile     : Minimum false positive, sadece Critical/High
  ComplianceProfile    : OWASP Top 10 odakli (PCI-DSS, HIPAA, ISO 27001)
  APIOnlyProfile       : Sadece REST/GraphQL/gRPC yuzey
  AuthenticatedProfile : Login -> token -> tam tarama sablonu
  CustomProfile        : Kullanicinin YAML'dan yuklenen ozel profili (~/.websecure/profiles)
"""
from __future__ import annotations

import logging
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_logger = logging.getLogger(__name__)

# PyYAML eksik uyarısı süreç başına yalnızca bir kez gösterilsin (spam önleme).
_YAML_MISSING_WARNED = False

# ---------------------------------------------------------------------------
# Sabitler
# ---------------------------------------------------------------------------

# Profil modül adı → GERÇEK faz bayrak yolu(ları), ``offensive.<yol>.enabled``
# (phases._plan._flag ve runner içi kapılar bunu okur). Eskiden profiller faz
# kimliğiyle eşleşmeyen adlar yazıyordu (jwt_attacks, headers, tls, file_upload,
# websocket_fuzz, js_analyzer, oast …) → bu modülleri açıp kapamak HİÇ etki etmiyordu.
_MODULE_FLAGS: Dict[str, Tuple[str, ...]] = {
    "xss": ("xss",),
    "sqli": ("sqli",),
    "ssrf": ("ssrf", "scanners.ssrf_xxe"),
    "xxe": ("xxe",),
    "cmdi": ("cmdi",),
    "ssti": ("ssti",),
    "csrf": ("csrf",),
    "crlf_injection": ("crlf_injection",),
    "server_injection": ("server_injection",),
    "web_cache": ("web_cache",),
    "plugins": ("plugins",),
    "open_redirect": ("open_redirect",),
    "idor": ("idor",),
    "race_condition": ("race_condition", "races"),
    "file_upload": ("scanners.file_upload",),
    "dom_xss": ("dom_xss",),
    "lfi": ("lfi",),
    "request_smuggling": ("scanners.request_smuggling",),
    "mass_assignment": ("mass_assignment",),
    "jwt_attacks": ("jwt",),
    "nosqli": ("nosqli",),
    "auth_scanners": ("auth_matrix",),
    "cors": ("cors",),
    "headers": ("headers_scanner",),
    "tls": ("scanners.tls",),
    "graphql": ("scanners.graphql", "graphql_attacks"),
    "websocket_fuzz": ("scanners.ws_fuzz",),
    "prototype_pollution": ("prototype_pollution",),
    "js_analyzer": ("scanners.js_analysis",),
    "session_scanner": ("session_scanner",),
    "subdomain_takeover": ("subdomain_takeover",),
    "waf_fingerprint": ("waf_fingerprint",),
    "oast": ("oast_active", "oast_verification"),
    "subdomain": ("subdomain",),
    "passive_recon": ("passive_recon",),
    "owasp": ("owasp_nuclei",),
    "clickjacking": ("clickjacking",),
    "bypass_403": ("bypass_403",),
    "param_pollution": ("param_pollution",),
    "business_logic": ("business_logic",),
    "exploit_orchestrator": ("exploit_orchestrator",),
    "sqlmap": ("sqlmap",),
    "content_discovery": ("ffuf", "feroxbuster"),
}

# offensive altında OLMAYAN aç/kapa: port taraması üst-seviye ``nmap.enabled``
# (phases._recon.run_portscan) okur.
_TOP_LEVEL_TOGGLES: Dict[str, str] = {"nmap": "nmap"}

# Saldırı modülü sayılmayan araç/keşif fazları: YAML disabled_modules ile tek tek
# kapatılabilir, ama "_enable_only" (cicd) bunları KAPATMAZ (keşif sürmeli).
_TOOL_PHASE_FLAGS: Tuple[str, ...] = (
    "nuclei", "ffuf", "feroxbuster", "katana", "browser_crawler",
    "http_crawler_orchestrator", "httpx_probe", "dalfox_verify",
    "fuzz_param_discovery", "polyglot_probe", "waf_bypass_validate",
    "chain_reactor",
)

_ALL_MODULES: List[str] = [*_MODULE_FLAGS, *_TOP_LEVEL_TOGGLES]

_OWASP_TOP10_MODULES = [
    "sqli",          # A03 - Injection
    "auth_scanners", # A07 - Identification & Authentication Failures
    "xss",           # A03 - Injection (XSS)
    "idor",          # A01 - Broken Access Control
    "ssrf",          # A10 - SSRF
    "xxe",           # A05 - Security Misconfiguration / XXE
    "file_upload",   # A08 - Software & Data Integrity
    "cors",          # A05 - Security Misconfiguration
    "headers",       # A05 - Security Misconfiguration
    "tls",           # A02 - Cryptographic Failures
    "jwt_attacks",   # A07 - Authentication Failures
    "csrf",          # A01 - Broken Access Control
    "server_injection",  # A03 XSLT/LDAP/EL + A08 Deserialization + A07 type juggling
    "web_cache",     # A05 - Host header / cache poisoning / cache deception
]


_FAST_MODULES = [
    "sqli", "xss", "ssrf", "cmdi", "idor", "auth_scanners",
    "headers", "cors", "jwt_attacks",
]


# ---------------------------------------------------------------------------
# Veri Sinifi: Profil Metaveri
# ---------------------------------------------------------------------------

@dataclass
class ProfileMetadata:
    name:        str
    profile_id:  str
    description: str
    version:     str = "1.0"
    author:      str = "WebSecure"
    tags:        List[str] = field(default_factory=list)
    min_severity: str = "info"   # info / low / medium / high / critical
    estimated_duration_min: int = 0
    yaml_path:   Optional[str] = None


# ---------------------------------------------------------------------------
# ScanProfile — Soyut Taban Sinifi
# ---------------------------------------------------------------------------

class ScanProfile(ABC):
    """
    Tum tarama profillerinin soyut taban sinifi.

    Alt siniflar apply() metodunu implement eder:
      - cfg dict'ini alir, degistirir, geri doner
      - PRIORITY_MODULES: profilin odaklandigi (acik tuttugu) moduller
      - EXCLUDED_MODULES: hicbir kosulda calistirilmayacak moduller

    Yalniz tarayicinin GERCEKTEN okudugu anahtarlar yazilir (config-hayaleti yok).
    """

    NAME:             str = "base"
    DESCRIPTION:      str = ""
    VERSION:          str = "1.0"
    PRIORITY_MODULES: List[str] = []
    EXCLUDED_MODULES: List[str] = []
    MIN_SEVERITY:     str = "info"
    TAGS:             List[str] = []
    ESTIMATED_MIN:    int = 0

    @abstractmethod
    def apply(self, cfg: dict) -> dict:
        """Profil ayarlarini cfg'ye uygula ve geri don."""
        ...

    def metadata(self) -> ProfileMetadata:
        return ProfileMetadata(
            name=self.NAME,
            profile_id=self.NAME.lower().replace(" ", "_"),
            description=self.DESCRIPTION,
            version=self.VERSION,
            tags=self.TAGS,
            min_severity=self.MIN_SEVERITY,
            estimated_duration_min=self.ESTIMATED_MIN,
        )

    # -- Paylasilmis yardimci metotlar ------------------------------------

    @staticmethod
    def _set_module(cfg: dict, module: str, enabled: bool) -> None:
        """Modül adını gerçek faz bayrak(lar)ına çevirip yazar; bilinmeyen ad yok sayılır.

        Açma, açıkça KAPATILMIŞ bir bayrağı ezmez: profil başlangıçtaki araç
        menüsünden (ToolManager: ffuf/nmap "hayır") SONRA uygulanır ve fazlar
        zaten varsayılan olarak açıktır.
        """
        top = _TOP_LEVEL_TOGGLES.get(module)
        nodes: List[dict] = []
        if top:
            nodes.append(cfg.setdefault(top, {}))
        else:
            paths = _MODULE_FLAGS.get(module) or (
                (module,) if module in _TOOL_PHASE_FLAGS else None)
            if not paths:
                _logger.debug("[ScanProfile] Bilinmeyen modul adi yok sayildi: %r", module)
                return
            off = cfg.setdefault("offensive", {})
            for path in paths:
                node = off
                for part in path.split("."):
                    node = node.setdefault(part, {})
                nodes.append(node)
        for node in nodes:
            if enabled and node.get("enabled") is False:
                continue
            node["enabled"] = enabled

    def _enable_modules(self, cfg: dict, modules: List[str]) -> None:
        cfg.setdefault("offensive", {})["enabled"] = True
        for mod in modules:
            self._set_module(cfg, mod, True)

    def _disable_modules(self, cfg: dict, modules: List[str]) -> None:
        for mod in modules:
            self._set_module(cfg, mod, False)

    def _enable_all_modules(self, cfg: dict) -> None:
        self._enable_modules(cfg, _ALL_MODULES)

    def _enable_only(self, cfg: dict, modules: List[str]) -> None:
        """Yalniz verilen modulleri ac, digerlerini kapat (faz varsayilani 'acik'tir)."""
        self._disable_modules(cfg, [m for m in _ALL_MODULES if m not in modules])
        self._enable_modules(cfg, modules)

    def _set_http(self, cfg: dict, *, timeout: int = 15,
                  retries: int = 2, rps: float = 10.0) -> None:
        h = cfg.setdefault("http", {})
        h["timeout_seconds"] = timeout
        h["retries"] = retries
        cfg.setdefault("anti_blocking", {}).setdefault("http", {})["rps"] = rps

    def _set_filter(self, cfg: dict, min_severity: str,
                    min_confidence: Optional[str] = None) -> None:
        """Rapor filtresi (reporting._pipeline): severity ve evidence_policy güveni."""
        flt = cfg.setdefault("filter", {})
        flt["min_severity"] = min_severity
        if min_confidence:
            flt["min_confidence"] = min_confidence

    @staticmethod
    def _set_waf(cfg: dict, max_variants: int) -> None:
        """WAF-bypass payload mutasyonu: analysis.get_waf_cfg 'waf' bölümünü okur."""
        cfg.setdefault("waf", {}).update({"enabled": True, "max_variants_per_payload": max_variants})

    @staticmethod
    def _set_nuclei(cfg: dict, *, rate_limit: int, concurrency: int,
                    severity: Optional[str] = None, bulk_size: Optional[int] = None,
                    tags: Optional[str] = None) -> None:
        nc: Dict[str, Any] = {"rate_limit": rate_limit, "concurrency": concurrency}
        if severity:
            nc["severity"] = severity
        if bulk_size:
            nc["bulk_size"] = bulk_size
        if tags:
            nc["tags"] = tags
        cfg.setdefault("_nuclei", {}).update(nc)

    def _mark_profile(self, cfg: dict) -> None:
        cfg.setdefault("settings", {})["scan_profile"] = self.NAME
        cfg.setdefault("_profile", {})["selected"] = self.NAME

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.NAME!r}>"


# ---------------------------------------------------------------------------
# Built-in Profil: Aggressive
# ---------------------------------------------------------------------------

class FullPowerProfile(ScanProfile):
    """
    Tam-güç profillerin (aggressive, stealth) ORTAK kapsam tanımı — tek kaynak.

    KAPSAM (her iki profilde BİREBİR aynı): tüm modüller, sqlmap risk 3/level 5
    + --forms --crawl=3, ffuf özyineleme derinliği 3, nuclei tüm severity/tag,
    WAF-bypass 10 varyant/payload, OAST (10 enjeksiyon/konum), istismar doğrulaması.
    Alt sınıflar YALNIZ taşıma katmanını (hız/eşzamanlılık/gizlilik) belirler:
    stealth'in agresiften tek farkı gizliliktir, kapsamı asla daraltmaz.
    """

    ESTIMATED_MIN = 30

    # Alt sınıfların doldurduğu taşıma (hız) ayarları
    _HTTP_TIMEOUT: int = 20
    _HTTP_RETRIES: int = 2
    _RPS: float = 15.0
    _SQLMAP_THREADS: int = 10
    _TOOL_THREADS: int = 50
    _NUCLEI_RATE: int = 200
    _NUCLEI_CONC: int = 50

    def _sqlmap_extra(self) -> List[str]:
        return ["--random-agent", "--batch", "--forms", "--crawl=3"]

    def _ffuf_extra(self) -> List[str]:
        return ["-rate", "200", "-recursion", "-recursion-depth", "3"]

    def _ferox_extra(self) -> List[str]:
        return ["--auto-tune"]

    def _apply_full_coverage(self, cfg: dict) -> None:
        self._mark_profile(cfg)
        self._enable_all_modules(cfg)
        self._set_http(cfg, timeout=self._HTTP_TIMEOUT, retries=self._HTTP_RETRIES, rps=self._RPS)
        cfg.setdefault("_sqlmap", {}).update({
            "risk": 3, "level": 5, "threads": self._SQLMAP_THREADS,
            "extra_args": self._sqlmap_extra(),
        })
        cfg.setdefault("_ffuf", {}).update({
            "threads": self._TOOL_THREADS, "extra_args": self._ffuf_extra(),
        })
        cfg.setdefault("_feroxbuster", {}).update({
            "threads": self._TOOL_THREADS, "extra_args": self._ferox_extra(),
        })
        self._set_nuclei(cfg, rate_limit=self._NUCLEI_RATE, concurrency=self._NUCLEI_CONC,
                         bulk_size=self._NUCLEI_CONC)
        self._set_waf(cfg, max_variants=10)
        cfg.setdefault("oast", {}).update({"enabled": True, "max_injections_per_loc": 10})
        cfg.setdefault("exploitation", {})["enabled"] = True

    def apply(self, cfg: dict) -> dict:
        self._apply_full_coverage(cfg)
        return cfg


class AggressiveProfile(FullPowerProfile):
    """
    Tam kapsam, maksimum hiz (doğrudan bağlantı, yüksek eşzamanlılık).
    """

    NAME          = "aggressive"
    DESCRIPTION   = "Tam kapsam, maksimum hiz. Tum moduller, tum payloadlar, yuksek RPS."
    PRIORITY_MODULES = ["sqli", "xss", "ssrf", "cmdi"]
    TAGS          = ["full-scope", "fast", "pentest"]


# ---------------------------------------------------------------------------
# Built-in Profil: Stealth
# ---------------------------------------------------------------------------

class StealthProfile(FullPowerProfile):
    """
    Tam kapsam (agresifle BİREBİR aynı) + gizlilik katmanı.

    Fark YALNIZ gizlilik: anonim çıkış (Tor/proxy) zorunlu, gerçek IP/parmak izi
    sızmaz, insan benzeri gecikme (jitter), sqlmap tamper, nmap'te evasion
    (bkz. integrations.nmap stealth modu). Hız, Tor'un taşıyabileceği kadardır;
    kapsam (modül/payload/wordlist/derinlik) hiçbir yerde düşürülmez.
    """

    NAME          = "stealth"
    DESCRIPTION   = "Tam kapsam + anonimlik. Agresifle ayni guc; Tor/proxy zorunlu, iz azaltma."
    PRIORITY_MODULES = ["sqli", "xss", "ssrf", "cmdi"]
    ESTIMATED_MIN = 120
    TAGS          = ["full-scope", "anonymous", "waf-bypass", "pentest"]

    # Taşıma: Tor devresi ~5 istek/sn taşır; eşzamanlılık Tor'u boğmayacak düzeyde.
    _HTTP_TIMEOUT = 30
    _HTTP_RETRIES = 3
    _RPS = 5.0
    _SQLMAP_THREADS = 3
    _TOOL_THREADS = 10
    _NUCLEI_RATE = 30
    _NUCLEI_CONC = 10

    def _sqlmap_extra(self) -> List[str]:
        return super()._sqlmap_extra() + [
            "--tamper=space2comment,between,randomcase,charencode",
        ]

    def _ffuf_extra(self) -> List[str]:
        # -rate yok: ffuf.run_scan proxy (Tor) varken devreye uygun hızı kendisi koyar.
        return ["-recursion", "-recursion-depth", "3"]

    def _ferox_extra(self) -> List[str]:
        return []

    def apply(self, cfg: dict) -> dict:
        self._apply_full_coverage(cfg)

        # İnsan benzeri zamanlama (iz azaltma) — kapsamı değil, ritmi etkiler.
        ab = cfg.setdefault("anti_blocking", {}).setdefault("http", {})
        ab["jitter_ms"] = [200, 1200]
        ab["max_extra_delay_ms"] = 1500

        # --- Privacy/proxy: stealth modunda anonim çıkış ZORUNLU ---
        # Asıl yönlendirme: proxy.enabled + proxy.url -> current_identity()
        #   -> session_factory (s.proxies). privacy.egress.required ise
        #   proxy hiç yoksa _enforce_egress_policy taramayı durdurarak sızıntıyı engeller.
        proxy = cfg.setdefault("proxy", {})
        proxy["enabled"] = True
        if not proxy.get("url"):
            proxy["url"] = "socks5://127.0.0.1:9050"  # Tor SOCKS (varsayılan)
        cfg.setdefault("privacy", {}).setdefault("egress", {})["required"] = True
        _logger.info(
            "[StealthProfile] Egress proxy zorunlu (privacy.egress.required=True, "
            "proxy=%s).", proxy.get("url"),
        )
        return cfg


# ---------------------------------------------------------------------------
# Built-in Profil: CI/CD
# ---------------------------------------------------------------------------

class CICDProfile(ScanProfile):
    """
    CI/CD boru hatti icin optimize edilmis profil.

    Hedef: < 5 dakikada kritik bulgulari bulmak.
      - YALNIZ hizli/kritik scanner'lar (geri kalan fazlar kapatilir)
      - Kisa timeout (10 sn), global tarama butcesi 5 dk
      - Nmap / subdomain / icerik kesfi / SQLMap devre disi
      - Nuclei sadece critical/high template'leri
    """

    NAME          = "cicd"
    DESCRIPTION   = "CI/CD optimize: < 5 dk, sadece Critical/High, hizli timeout."
    PRIORITY_MODULES = list(_FAST_MODULES)
    MIN_SEVERITY  = "high"
    ESTIMATED_MIN = 5
    TAGS          = ["cicd", "fast", "critical-first", "pipeline"]

    def apply(self, cfg: dict) -> dict:
        self._mark_profile(cfg)
        self._enable_only(cfg, _FAST_MODULES)
        self._set_http(cfg, timeout=10, retries=1, rps=20.0)
        self._set_filter(cfg, min_severity="high")

        # 5 dakika global tarama bütçesi (phases._plan global_timeout_s).
        cfg["global_timeout_s"] = 300
        # run_sqlmap_scan kendi kapısını da okur (sqlmap.enabled).
        cfg.setdefault("sqlmap", {})["enabled"] = False

        self._set_nuclei(cfg, rate_limit=300, concurrency=100, bulk_size=100,
                         severity="critical,high")
        cfg.setdefault("_ffuf", {}).update({
            "threads": 30,
            "extra_args": ["-rate", "300", "-timeout", "5"],
        })
        cfg.setdefault("crawl", {})["max_pages"] = 50
        self._set_waf(cfg, max_variants=3)
        cfg.setdefault("oast", {})["enabled"] = True

        _logger.info("[CICDProfile] CI/CD profili uygulandi: max 5 dk, sadece Critical/High.")
        return cfg


# ---------------------------------------------------------------------------
# Built-in Profil: Bug Bounty
# ---------------------------------------------------------------------------

class BugBountyProfile(ScanProfile):
    """
    Bug bounty programlari icin optimize edilmis profil.

    Hedef: Minimum false positive, maksimum gercek bulgu.
      - Yalniz yuksek-guvenli (evidence_policy confidence=high) Critical/High raporlanir
      - OOB/OAST her modulde aktif (blind tespitler icin)
      - WAF bypass guclu
      - SQLMap dogrulama ayari (agresif degil)
    """

    NAME          = "bug_bounty"
    DESCRIPTION   = "Bug bounty: min false positive, OOB/OAST, WAF bypass, sadece Critical/High."
    PRIORITY_MODULES = ["ssrf", "sqli", "xss", "xxe", "auth_scanners",
                        "idor", "file_upload", "cmdi", "ssti"]
    EXCLUDED_MODULES = ["passive_recon"]
    MIN_SEVERITY  = "high"
    ESTIMATED_MIN = 90
    TAGS          = ["bug-bounty", "low-fp", "oast", "waf-bypass"]

    def apply(self, cfg: dict) -> dict:
        self._mark_profile(cfg)
        self._enable_all_modules(cfg)
        self._disable_modules(cfg, self.EXCLUDED_MODULES)
        self._set_http(cfg, timeout=20, retries=3, rps=8.0)
        # Doğrulanmamış (düşük/orta güvenli) bulgular rapora girmez.
        self._set_filter(cfg, min_severity="high", min_confidence="high")

        cfg.setdefault("oast", {}).update({"enabled": True, "max_injections_per_loc": 5})
        self._set_waf(cfg, max_variants=8)
        cfg.setdefault("_sqlmap", {}).update({
            "risk": 2, "level": 3, "threads": 5,
            "extra_args": ["--random-agent", "--batch", "--flush-session"],
        })
        self._set_nuclei(cfg, rate_limit=100, concurrency=30, bulk_size=30,
                         severity="critical,high")

        # Rate limiting — hedefin rate limit'ini asma
        ab = cfg.setdefault("anti_blocking", {}).setdefault("http", {})
        ab["jitter_ms"] = 500
        ab["max_extra_delay_ms"] = 1000

        _logger.info("[BugBountyProfile] Bug bounty profili uygulandi.")
        return cfg


# ---------------------------------------------------------------------------
# Built-in Profil: Compliance
# ---------------------------------------------------------------------------

class ComplianceProfile(ScanProfile):
    """
    Uyumluluk denetimi profili: OWASP Top 10 odakli.

    Desteklenen standartlar: PCI-DSS v4 / HIPAA / ISO 27001:2022.
    Rapor: OWASP eslemesi + uyumluluk raporu (reporting._pipeline / _compliance).
    """

    NAME          = "compliance"
    DESCRIPTION   = "OWASP Top 10 + PCI-DSS/HIPAA/ISO27001 uyumluluk denetimi."
    PRIORITY_MODULES = _OWASP_TOP10_MODULES
    EXCLUDED_MODULES = ["passive_recon", "waf_fingerprint", "websocket_fuzz"]
    MIN_SEVERITY  = "medium"
    ESTIMATED_MIN = 60
    TAGS          = ["compliance", "owasp", "pci-dss", "hipaa", "iso27001"]

    # OWASP Top 10 (2021) modul esleme
    OWASP_MAP = {
        "A01:2021 - Broken Access Control":      ["idor", "csrf", "mass_assignment"],
        "A02:2021 - Cryptographic Failures":     ["tls", "headers"],
        "A03:2021 - Injection":                  ["sqli", "nosqli", "cmdi", "ssti", "xxe",
                                                  "server_injection"],
        "A04:2021 - Insecure Design":            ["auth_scanners"],
        "A05:2021 - Security Misconfiguration":  ["cors", "headers", "xxe", "web_cache"],
        "A06:2021 - Vulnerable Components":      ["owasp"],
        "A07:2021 - Auth Failures":              ["auth_scanners", "jwt_attacks"],
        "A08:2021 - Software/Data Integrity":    ["file_upload", "server_injection"],
        "A09:2021 - Logging Failures":           ["headers"],
        "A10:2021 - SSRF":                       ["ssrf"],
    }

    def apply(self, cfg: dict) -> dict:
        self._mark_profile(cfg)
        self._enable_modules(cfg, _OWASP_TOP10_MODULES)
        self._disable_modules(cfg, self.EXCLUDED_MODULES)
        self._set_http(cfg, timeout=20, retries=2, rps=5.0)
        self._set_filter(cfg, min_severity="medium")

        cfg.setdefault("scan", {}).update({
            "owasp_mapping": True,
            "generate_compliance_report": True,
            "compliance_standards": ["PCI-DSS", "HIPAA", "ISO27001"],
        })
        # OWASP map'i cfg'ye ekle (reporting._compliance okur)
        cfg["_owasp_coverage"] = self.OWASP_MAP

        self._set_nuclei(cfg, rate_limit=50, concurrency=20, severity="critical,high,medium")
        self._set_waf(cfg, max_variants=5)
        cfg.setdefault("oast", {})["enabled"] = True

        _logger.info("[ComplianceProfile] Uyumluluk profili: OWASP Top 10 + PCI-DSS/HIPAA.")
        return cfg


# ---------------------------------------------------------------------------
# Built-in Profil: API-Only
# ---------------------------------------------------------------------------

class APIOnlyProfile(ScanProfile):
    """
    Sadece REST / GraphQL / gRPC API yuzeyini tarayan profil.

    Browser-based scanner'lar, Nmap, subdomain, icerik kesfi devre disi.
    API guvenligi: Auth, IDOR, SQLi, NoSQLi, SSRF, Mass Assignment, Rate Limit.
    """

    NAME          = "api_only"
    DESCRIPTION   = "Yalnizca REST/GraphQL/gRPC yuzey: Auth, IDOR, SQLi, SSRF, Mass Assignment."
    PRIORITY_MODULES = ["auth_scanners", "idor", "sqli", "nosqli", "ssrf",
                        "mass_assignment", "jwt_attacks", "cors", "graphql", "race_condition"]
    EXCLUDED_MODULES = ["nmap", "subdomain", "passive_recon", "content_discovery",
                        "dom_xss", "csrf", "clickjacking",
                        "prototype_pollution", "websocket_fuzz",
                        "js_analyzer", "subdomain_takeover"]
    MIN_SEVERITY  = "medium"
    ESTIMATED_MIN = 25
    TAGS          = ["api", "rest", "graphql", "grpc", "idor", "auth"]

    def apply(self, cfg: dict) -> dict:
        self._mark_profile(cfg)
        self._enable_modules(cfg, self.PRIORITY_MODULES)
        self._disable_modules(cfg, self.EXCLUDED_MODULES)
        self._set_http(cfg, timeout=15, retries=2, rps=25.0)
        self._set_filter(cfg, min_severity="medium")

        # Crawler: minimal (API uçları keşif fazından gelir)
        cfg.setdefault("crawl", {})["max_pages"] = 20

        cfg.setdefault("_sqlmap", {}).update({
            "risk": 2, "level": 3, "threads": 8,
            "extra_args": ["--random-agent", "--batch", "--data", "{}",
                           "--headers", "Content-Type: application/json"],
        })
        self._set_nuclei(cfg, rate_limit=150, concurrency=40,
                         severity="critical,high,medium", tags="api")
        cfg.setdefault("oast", {})["enabled"] = True
        self._set_waf(cfg, max_variants=5)

        _logger.info("[APIOnlyProfile] API-only profili: REST/GraphQL/gRPC.")
        return cfg


# ---------------------------------------------------------------------------
# Built-in Profil: Authenticated
# ---------------------------------------------------------------------------

class AuthenticatedProfile(ScanProfile):
    """
    Login -> token -> tam tarama sablonu.

    Giris yapildiktan sonra oturumlu olarak tum yuzey taranir.
    Privilege escalation, IDOR, BOLA, session hijacking odakli.
    """

    NAME          = "authenticated"
    DESCRIPTION   = "Login -> token -> tam tarama. Auth bypass, PrivEsc, IDOR odakli."
    PRIORITY_MODULES = ["auth_scanners", "idor", "mass_assignment", "jwt_attacks",
                        "sqli", "xss", "ssrf", "csrf", "race_condition", "session_scanner"]
    EXCLUDED_MODULES = ["passive_recon"]
    MIN_SEVERITY  = "medium"
    ESTIMATED_MIN = 60
    TAGS          = ["authenticated", "idor", "privesc", "session", "pentest"]

    def apply(self, cfg: dict) -> dict:
        self._mark_profile(cfg)
        self._enable_all_modules(cfg)
        self._disable_modules(cfg, self.EXCLUDED_MODULES)
        self._set_http(cfg, timeout=20, retries=2, rps=10.0)
        self._set_filter(cfg, min_severity="medium")

        auth_cfg = cfg.setdefault("auth", {})
        if not auth_cfg.get("type"):
            auth_cfg["type"] = "form"

        cfg.setdefault("_sqlmap", {}).update({
            "risk": 2, "level": 4, "threads": 6,
            "extra_args": ["--random-agent", "--batch", "--forms"],
        })
        self._set_nuclei(cfg, rate_limit=80, concurrency=25, severity="critical,high,medium")
        cfg.setdefault("oast", {})["enabled"] = True
        self._set_waf(cfg, max_variants=6)

        _logger.info("[AuthenticatedProfile] Kimlik dogrulumali tarama profili uygulandi.")
        return cfg


# ---------------------------------------------------------------------------
# CustomProfile — YAML'dan Yuklenen Profil
# ---------------------------------------------------------------------------

class CustomProfile(ScanProfile):
    """YAML dosyasindan yuklenen ozel profil."""

    def __init__(self, data: Dict[str, Any], source_path: Optional[str] = None) -> None:
        self._data = data
        self.NAME        = data.get("profile_id") or data.get("name", "custom")
        self.DESCRIPTION = data.get("description", "")
        self.VERSION     = str(data.get("version", "1.0"))
        self.TAGS        = data.get("tags", [])
        self.MIN_SEVERITY = data.get("filter", {}).get("min_severity", "info")
        self.ESTIMATED_MIN = int(data.get("estimated_duration_min", 0))
        self.PRIORITY_MODULES = data.get("scan", {}).get("priority_modules", [])
        self.EXCLUDED_MODULES = data.get("scan", {}).get("disabled_modules", [])
        self._source_path = source_path

    def metadata(self) -> ProfileMetadata:
        m = super().metadata()
        m.yaml_path = self._source_path
        return m

    def apply(self, cfg: dict) -> dict:
        """YAML alanlarini YALNIZ tarayicinin okudugu yerlere yazar.

        Desteklenen YAML alanlari:
          scan.enabled_modules / scan.disabled_modules / scan.rps
          http.timeout_seconds / http.retries
          filter.min_severity / filter.min_confidence
          tools.{sqlmap,nuclei,ffuf,feroxbuster}  -> _<arac> (entegrasyon profil ayari)
          crawl.*  auth.*  oast.*  waf.max_variants_per_payload
        """
        self._mark_profile(cfg)
        data = self._data

        scan_cfg = data.get("scan") or {}
        enabled_mods = scan_cfg.get("enabled_modules") or []
        if enabled_mods:
            self._enable_modules(cfg, enabled_mods)
        else:
            self._enable_all_modules(cfg)
        disabled_mods = scan_cfg.get("disabled_modules") or []
        if disabled_mods:
            self._disable_modules(cfg, disabled_mods)

        http_cfg = data.get("http") or {}
        if http_cfg or "rps" in scan_cfg:
            self._set_http(
                cfg,
                timeout=int(http_cfg.get("timeout_seconds", 15)),
                retries=int(http_cfg.get("retries", 2)),
                rps=float(scan_cfg.get("rps", 10)),
            )

        filter_cfg = data.get("filter") or {}
        if filter_cfg.get("min_severity"):
            self._set_filter(cfg, filter_cfg["min_severity"], filter_cfg.get("min_confidence"))

        tools = data.get("tools") or {}
        for tool in ("sqlmap", "nuclei", "ffuf", "feroxbuster"):
            t_cfg = tools.get(tool)
            if isinstance(t_cfg, dict):
                cfg.setdefault(f"_{tool}", {}).update(t_cfg)

        for section in ("crawl", "auth", "oast"):
            sec = data.get(section)
            if isinstance(sec, dict) and sec:
                cfg.setdefault(section, {}).update(sec)

        waf_variants = (data.get("waf") or {}).get("max_variants_per_payload")
        if waf_variants:
            self._set_waf(cfg, max_variants=int(waf_variants))

        _logger.info(f"[CustomProfile] '{self.NAME}' profili uygulandi.")
        return cfg


# ---------------------------------------------------------------------------
# ProfileLoader — YAML Dosya Yukleyici
# ---------------------------------------------------------------------------

class ProfileLoader:
    """
    YAML profil dosyalarini yukler ve CustomProfile ornekleri doner.

    Kullanicinin kendi profilleri; arama yollari (sirasiyla):
      1. ~/.websecure/profiles/*.yml
      2. WEBSECURE_PROFILE_DIR ortam degiskeni
      3. extra_dirs constructor parametresi
    Yerlesik profiller (aggressive, stealth, cicd, bug_bounty, compliance, api_only,
    authenticated) siniftir; ayni profile_id'li YAML onlari bilincli olarak ezer.
    """

    # Zorunlu YAML alanlari
    REQUIRED_FIELDS = {"name", "profile_id"}

    def __init__(self, extra_dirs: Optional[List[str]] = None) -> None:
        self._extra_dirs = extra_dirs or []

    def load_all(self) -> List[CustomProfile]:
        profiles: List[CustomProfile] = []
        for path in self._find_profile_files():
            try:
                profile = self._load_file(path)
                if profile:
                    profiles.append(profile)
            except Exception as exc:
                _logger.warning(f"[ProfileLoader] {path.name} yuklenemedi: {exc!r}")
        return profiles


    def _load_file(self, path: Path) -> Optional[CustomProfile]:
        try:
            import yaml  # noqa: PLC0415
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if not isinstance(data, dict):
                _logger.warning(f"[ProfileLoader] {path.name} gecersiz format (dict bekleniyor).")
                return None
            missing = self.REQUIRED_FIELDS - data.keys()
            if missing:
                _logger.warning(f"[ProfileLoader] {path.name} eksik alan: {missing}")
                return None
            # Validate profile semantics before accepting
            validation_warnings = ProfileValidator.validate(data)
            for w in validation_warnings:
                _logger.warning("[ProfileLoader] %s dogrulama uyarisi: %s", path.name, w)
            profile = CustomProfile(data, source_path=str(path))
            _logger.debug(f"[ProfileLoader] Yuklendi: {path.name} -> '{profile.NAME}'")
            return profile
        except ModuleNotFoundError:
            # Her YAML profili için tekrar tekrar uyarma — süreç başına bir kez yeter.
            global _YAML_MISSING_WARNED
            if not _YAML_MISSING_WARNED:
                _logger.warning(
                    "[ProfileLoader] PyYAML yuklu degil — YAML profilleri atlaniyor. "
                    "`pip install pyyaml`"
                )
                _YAML_MISSING_WARNED = True
            return None

    def _find_profile_files(self):
        search_dirs: List[Path] = [
            Path.home() / ".websecure" / "profiles",
        ]
        env_dir = os.environ.get("WEBSECURE_PROFILE_DIR")
        if env_dir:
            search_dirs.append(Path(env_dir))
        for d in self._extra_dirs:
            search_dirs.append(Path(d))

        for d in search_dirs:
            if d.is_dir():
                yield from d.glob("*.yml")
                yield from d.glob("*.yaml")


# ---------------------------------------------------------------------------
# ProfileValidator — YAML Sema Dogrulama
# ---------------------------------------------------------------------------

class ProfileValidator:
    """YAML profil verilerini dogrular ve uyari listesi doner."""

    VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
    @staticmethod
    def _valid_auth_types() -> frozenset:
        """Geçerli auth türleri = AuthManager'ın gerçekten çalıştırabildikleri (tek kaynak)."""
        from websecure.core.auth_manager import AuthManager
        return AuthManager.SUPPORTED_TYPES

    @classmethod
    def validate(cls, data: Dict[str, Any]) -> List[str]:
        """Dogrulama uyarilarini liste olarak doner (bos = gecerli)."""
        warnings: List[str] = []

        if not data.get("name"):
            warnings.append("'name' alani bos olamaz.")
        if not data.get("profile_id"):
            warnings.append("'profile_id' alani bos olamaz.")

        scan = data.get("scan", {})
        if "rps" in scan and not isinstance(scan["rps"], (int, float)):
            warnings.append("scan.rps sayisal olmali.")

        filt = data.get("filter", {})
        if filt.get("min_severity") and filt["min_severity"] not in cls.VALID_SEVERITIES:
            warnings.append(
                f"filter.min_severity gecersiz: {filt['min_severity']}. "
                f"Gecerli: {cls.VALID_SEVERITIES}"
            )

        auth = data.get("auth", {})
        valid_auth = cls._valid_auth_types()
        if auth.get("type") and str(auth["type"]).lower() not in valid_auth:
            warnings.append(
                f"auth.type gecersiz: {auth['type']}. "
                f"Gecerli: {sorted(valid_auth)}"
            )

        return warnings


# ---------------------------------------------------------------------------
# ProfileRegistry — Singleton Kayit Defteri
# ---------------------------------------------------------------------------

class ProfileRegistry:
    """
    Tum profilleri kaydeden ve lookup saglayan singleton.

    Kullanim:
      registry = ProfileRegistry.instance()
      registry.register(CICDProfile())
      profile = registry.get("cicd")
      cfg = registry.apply("cicd", cfg)
    """

    _instance: Optional["ProfileRegistry"] = None
    _initialized: bool = False

    def __new__(cls) -> "ProfileRegistry":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._profiles: Dict[str, ScanProfile] = {}
        self._register_builtins()
        self._load_yaml_profiles()
        ProfileRegistry._initialized = True

    @classmethod
    def instance(cls) -> "ProfileRegistry":
        return cls()

    # -- Kayit yonetimi ----------------------------------------------------

    def register(self, profile: ScanProfile) -> None:
        self._profiles[profile.NAME] = profile
        _logger.debug(f"[ProfileRegistry] Kaydedildi: '{profile.NAME}'")

    def get(self, name: str) -> Optional[ScanProfile]:
        return self._profiles.get(normalize_profile_name(name))

    def list(self) -> List[str]:
        return sorted(self._profiles.keys())


    def apply(self, name: str, cfg: dict) -> dict:
        """Profil adina gore cfg'yi uygula. Profil bulunamazsa cfg degismez."""
        profile = self.get(name)
        if profile is None:
            _logger.warning(f"[ProfileRegistry] Profil bulunamadi: '{name}'")
            return cfg
        return profile.apply(cfg)

    # -- Dahili kayit ------------------------------------------------------

    def _register_builtins(self) -> None:
        for profile_cls in [
            AggressiveProfile, StealthProfile, CICDProfile,
            BugBountyProfile, ComplianceProfile, APIOnlyProfile,
            AuthenticatedProfile,
        ]:
            self.register(profile_cls())

    def _load_yaml_profiles(self) -> None:
        loader = ProfileLoader()
        try:
            for custom_profile in loader.load_all():
                self.register(custom_profile)
        except Exception as exc:
            _logger.warning(f"[ProfileRegistry] YAML profil yukleme hatasi: {exc!r}")


# ---------------------------------------------------------------------------
# Module-level kolaylik fonksiyonlari (geri uyumluluk kopruleri)
# ---------------------------------------------------------------------------

_PROFILE_ALIASES: Dict[str, str] = {
    "default": "aggressive",
    "agresif": "aggressive",
    "bugbounty": "bug_bounty",
    "apionly": "api_only",
    "api": "api_only",
    "ci": "cicd",
    "auth": "authenticated",
}


def normalize_profile_name(name: Any) -> str:
    """CLI/YAML/kullanıcı yazımını kayıtlı profil adına çevirir.

    ``websecure`` CLI'si 'bugbounty', 'api-only', 'default' sunuyordu ama kayıt
    'bug_bounty', 'api_only' bekliyor → bu seçimler sessizce agresife düşüyordu.
    """
    key = str(name or "").strip().lower().replace("-", "_")
    return _PROFILE_ALIASES.get(key, key)


def get_registry() -> ProfileRegistry:
    """Global ProfileRegistry singleton'ina erisim."""
    return ProfileRegistry.instance()


def apply_profile(name: str, cfg: dict) -> dict:
    """Profil adina gore cfg'ye profili uygula."""
    return get_registry().apply(name, cfg)



__all__ = [
    "ScanProfile",
    "ProfileMetadata",
    "ProfileRegistry",
    "ProfileLoader",
    "ProfileValidator",
    "AggressiveProfile",
    "StealthProfile",
    "CICDProfile",
    "BugBountyProfile",
    "ComplianceProfile",
    "APIOnlyProfile",
    "AuthenticatedProfile",
    "CustomProfile",
    "get_registry",
    "apply_profile",
    "normalize_profile_name",
    "FullPowerProfile",
]
