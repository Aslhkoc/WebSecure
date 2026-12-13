"""
websecure.core.tech_inventory
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Unified technology inventory — the single, source-agnostic model that every
detection source (HTTP fingerprint, nmap, JS analyzer, cloud detector) feeds
into, and that the CVE-correlation engine consumes.

Design (SOLID):
  * SRP   — this module owns the detection *model* and CPE generation only.
            It does NOT fetch anything and does NOT query CVE databases.
  * OCP   — new product→CPE mappings are added to the table, no code change.
  * DIP   — feeders depend on the ``DetectedProduct`` abstraction, not on each
            other; the CVE engine depends on ``TechInventory``, not on the
            individual scanners.

Why this exists
---------------
Before this module, each source emitted findings in its own shape and nobody
produced a *version* + *CPE* for the web layer. CVE correlation is only as
strong as the detection feeding it, so everything funnels through one clean
inventory of :class:`DetectedProduct` with (name, version, cpe, category).

A :class:`DetectedProduct` without a version is still useful (keyword OSV
lookup); one *with* a CPE enables precise NVD/CPE version-range matching.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

_logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Categories — a closed vocabulary so consumers can branch reliably.
# ---------------------------------------------------------------------------
CAT_SERVER = "server"          # Apache, nginx, IIS, LiteSpeed
CAT_LANGUAGE = "language"      # PHP, Node.js runtime, Python, Ruby
CAT_FRAMEWORK = "framework"    # Laravel, Django, Rails, Express, Spring
CAT_CMS = "cms"                # WordPress, Drupal, Joomla, Magento
CAT_CMS_PLUGIN = "cms-plugin"  # WordPress plugin/theme
CAT_DATABASE = "database"      # MySQL, PostgreSQL, Oracle, MSSQL, MongoDB
CAT_JS_LIBRARY = "js-library"  # jQuery, Angular, Vue, Bootstrap, lodash
CAT_CRYPTO = "crypto"          # OpenSSL, LibreSSL (often in Server header)
CAT_CLOUD = "cloud"            # AWS, Azure, GCP, Oracle Cloud, DigitalOcean
CAT_CDN = "cdn"                # Cloudflare, Fastly, Akamai
CAT_WAF = "waf"                # Cloudflare WAF, Imperva, Sucuri
CAT_OS = "os"                  # operating system (nmap -O)
CAT_SERVICE = "service"        # SSH/FTP/SMTP/SMB/RDP (nmap -sV)

_KNOWN_CATEGORIES = frozenset({
    CAT_SERVER, CAT_LANGUAGE, CAT_FRAMEWORK, CAT_CMS, CAT_CMS_PLUGIN,
    CAT_DATABASE, CAT_JS_LIBRARY, CAT_CRYPTO, CAT_CLOUD, CAT_CDN,
    CAT_WAF, CAT_OS, CAT_SERVICE,
})


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------

# A version token: 1–4 dotted numeric groups, optional trailing letter/qualifier
# captured loosely (e.g. "2.4.49", "1.1.1f", "7.4.3", "9").  We intentionally
# do NOT grab a bare single integer that is clearly not a version (handled by
# callers that pass a known "name/version" token).
_VERSION_RE = re.compile(r"(?<![\d.])(\d+(?:\.\d+){1,3}[a-z]?)(?![\d.])")
# "name/version" token inside e.g. a Server header: "Apache/2.4.49", "PHP/7.4.3"
_NAME_VER_RE = re.compile(r"([A-Za-z][A-Za-z0-9._+\-]*)/(\d+(?:\.\d+){0,3}[a-z]?)")


def parse_version(text: Optional[str]) -> Optional[str]:
    """Extract the first version-looking token from a free string, or None."""
    if not text:
        return None
    m = _VERSION_RE.search(text)
    return m.group(1) if m else None


def parse_name_version_tokens(text: Optional[str]) -> List[Tuple[str, Optional[str]]]:
    """
    Parse ``name/version`` tokens out of a header value.

    ``"Apache/2.4.49 (Ubuntu) PHP/7.4.3 OpenSSL/1.1.1f mod_perl/2.0.11"``
      → [("Apache","2.4.49"), ("PHP","7.4.3"),
         ("OpenSSL","1.1.1f"), ("mod_perl","2.0.11")]

    Only tokens that actually carry a ``name/version`` shape are returned; the
    free-text parenthetical ("(Ubuntu)") is ignored.
    """
    if not text:
        return []
    out: List[Tuple[str, Optional[str]]] = []
    for m in _NAME_VER_RE.finditer(text):
        name = m.group(1).strip()
        ver = m.group(2).strip() or None
        if name:
            out.append((name, ver))
    return out


# ---------------------------------------------------------------------------
# Product → CPE mapping
# ---------------------------------------------------------------------------
# Maps a (lower-cased) product label we detect to the official CPE
# (part, vendor, product) triple used by NVD.  Keys cover the common aliases
# we emit from headers / nmap / JS.  Unknown products get no CPE but still keep
# name+version for keyword-based OSV lookup.
#
# part: "a" application, "o" operating system, "h" hardware.
_CPE_MAP: Dict[str, Tuple[str, str, str]] = {
    # Web servers
    "apache": ("a", "apache", "http_server"),
    "apache httpd": ("a", "apache", "http_server"),
    "httpd": ("a", "apache", "http_server"),
    "nginx": ("a", "nginx", "nginx"),
    "openresty": ("a", "openresty", "openresty"),
    "iis": ("a", "microsoft", "internet_information_services"),
    "microsoft-iis": ("a", "microsoft", "internet_information_services"),
    "litespeed": ("a", "litespeedtech", "litespeed_web_server"),
    "caddy": ("a", "caddyserver", "caddy"),
    "tomcat": ("a", "apache", "tomcat"),
    "apache tomcat": ("a", "apache", "tomcat"),
    "jetty": ("a", "eclipse", "jetty"),
    # Languages / runtimes
    "php": ("a", "php", "php"),
    "node.js": ("a", "nodejs", "node.js"),
    "nodejs": ("a", "nodejs", "node.js"),
    "python": ("a", "python", "python"),
    "ruby": ("a", "ruby-lang", "ruby"),
    "perl": ("a", "perl", "perl"),
    "openssl": ("a", "openssl", "openssl"),
    "mod_ssl": ("a", "apache", "mod_ssl"),
    # Frameworks
    "express": ("a", "openjsf", "express"),
    "django": ("a", "djangoproject", "django"),
    "flask": ("a", "palletsprojects", "flask"),
    "laravel": ("a", "laravel", "laravel"),
    "rails": ("a", "rubyonrails", "rails"),
    "ruby on rails": ("a", "rubyonrails", "rails"),
    "spring": ("a", "vmware", "spring_framework"),
    "asp.net": ("a", "microsoft", ".net_framework"),
    # CMS
    "wordpress": ("a", "wordpress", "wordpress"),
    "drupal": ("a", "drupal", "drupal"),
    "joomla": ("a", "joomla", "joomla\\!"),
    "magento": ("a", "magento", "magento"),
    "opencart": ("a", "opencart", "opencart"),
    "prestashop": ("a", "prestashop", "prestashop"),
    "typo3": ("a", "typo3", "typo3"),
    "phpbb": ("a", "phpbb", "phpbb"),
    # Databases
    "mysql": ("a", "mysql", "mysql"),
    "mariadb": ("a", "mariadb", "mariadb"),
    "postgresql": ("a", "postgresql", "postgresql"),
    "postgres": ("a", "postgresql", "postgresql"),
    "mssql": ("a", "microsoft", "sql_server"),
    "sql server": ("a", "microsoft", "sql_server"),
    "mongodb": ("a", "mongodb", "mongodb"),
    "redis": ("a", "redis", "redis"),
    "oracle": ("a", "oracle", "database_server"),
    # JS libraries
    "jquery": ("a", "jquery", "jquery"),
    "angular": ("a", "angular", "angular"),
    "angularjs": ("a", "angularjs", "angular.js"),
    "react": ("a", "facebook", "react"),
    "vue": ("a", "vuejs", "vue.js"),
    "vue.js": ("a", "vuejs", "vue.js"),
    "bootstrap": ("a", "getbootstrap", "bootstrap"),
    "lodash": ("a", "lodash", "lodash"),
    "moment.js": ("a", "momentjs", "moment"),
    "moment": ("a", "momentjs", "moment"),
    "d3": ("a", "d3js", "d3.js"),
    "underscore": ("a", "underscorejs", "underscore"),
    "handlebars": ("a", "handlebarsjs", "handlebars"),
    "ember": ("a", "emberjs", "ember.js"),
    "ember.js": ("a", "emberjs", "ember.js"),
    "axios": ("a", "axios", "axios"),
    "next.js": ("a", "vercel", "next.js"),
    "nuxt": ("a", "nuxt", "nuxt"),
    "nuxt.js": ("a", "nuxt", "nuxt"),
    # Additional servers / app servers / proxies
    "lighttpd": ("a", "lighttpd", "lighttpd"),
    "haproxy": ("a", "haproxy", "haproxy"),
    "gunicorn": ("a", "gunicorn", "gunicorn"),
    "wildfly": ("a", "redhat", "wildfly"),
    "glassfish": ("a", "oracle", "glassfish_server"),
    "weblogic": ("a", "oracle", "weblogic_server"),
    "websphere": ("a", "ibm", "websphere_application_server"),
    "coldfusion": ("a", "adobe", "coldfusion"),
    # Additional frameworks
    "symfony": ("a", "sensiolabs", "symfony"),
    "codeigniter": ("a", "codeigniter", "codeigniter"),
    "cakephp": ("a", "cakephp", "cakephp"),
    "struts": ("a", "apache", "struts"),
    "struts2": ("a", "apache", "struts"),
    "asp.net core": ("a", "microsoft", "asp.net_core"),
    # Additional CMS / apps (security-relevant)
    "mediawiki": ("a", "mediawiki", "mediawiki"),
    "moodle": ("a", "moodle", "moodle"),
    "sharepoint": ("a", "microsoft", "sharepoint_server"),
    "jira": ("a", "atlassian", "jira"),
    "confluence": ("a", "atlassian", "confluence"),
    "jenkins": ("a", "jenkins", "jenkins"),
    "gitlab": ("a", "gitlab", "gitlab"),
    "grafana": ("a", "grafana", "grafana"),
    "kibana": ("a", "elastic", "kibana"),
    "phpmyadmin": ("a", "phpmyadmin", "phpmyadmin"),
    # Additional databases / stores / search
    "elasticsearch": ("a", "elastic", "elasticsearch"),
    "solr": ("a", "apache", "solr"),
    "couchdb": ("a", "apache", "couchdb"),
    "memcached": ("a", "memcached", "memcached"),
    # Services (nmap)
    "openssh": ("a", "openbsd", "openssh"),
    "vsftpd": ("a", "vsftpd_project", "vsftpd"),
    "proftpd": ("a", "proftpd", "proftpd"),
    "postfix": ("a", "postfix", "postfix"),
    "exim": ("a", "exim", "exim"),
    "samba": ("a", "samba", "samba"),
    "dovecot": ("a", "dovecot", "dovecot"),
    "bind": ("a", "isc", "bind"),
}

# Alias normalisation: label we might see → canonical key in _CPE_MAP / display.
_ALIASES: Dict[str, str] = {
    "microsoft-iis": "iis",
    "apache httpd": "apache",
    "httpd": "apache",
    "apache tomcat": "tomcat",
    "node.js": "nodejs",
    "ruby on rails": "rails",
    "sql server": "mssql",
    "postgres": "postgresql",
    "vue": "vue.js",
    "moment": "moment.js",
}


def normalize_name(name: str) -> str:
    """Lower-case + alias-fold a product label to its canonical key."""
    key = (name or "").strip().lower()
    return _ALIASES.get(key, key)


def build_cpe(name: str, version: Optional[str] = None) -> Optional[str]:
    """
    Build a CPE 2.3 formatted string for a product label, or None if the
    product is not in the mapping table.

        build_cpe("Apache", "2.4.49")
          → "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        build_cpe("nginx")
          → "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
    """
    triple = _CPE_MAP.get(normalize_name(name))
    if not triple:
        return None
    part, vendor, product = triple
    ver = (version or "*").strip() or "*"
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"


def cpe_with_version(cpe: str, version: Optional[str]) -> str:
    """
    Return a copy of a CPE 2.3 string with its version component replaced.
    Used to enrich an nmap-supplied CPE (often version-less) once we learn a
    version from another source. Invalid CPEs are returned unchanged.
    """
    if not version:
        return cpe
    parts = cpe.split(":")
    # cpe:2.3:part:vendor:product:version:...  → index 5 is version
    if len(parts) >= 13 and parts[0] == "cpe" and parts[1] == "2.3":
        parts[5] = version
        return ":".join(parts)
    return cpe


# ---------------------------------------------------------------------------
# DetectedProduct
# ---------------------------------------------------------------------------

@dataclass
class DetectedProduct:
    """
    One piece of the target's technology stack, from any detection source.

    Only ``name`` is required. ``version``/``cpe`` may be absent (banner hid
    the version, or the product is not in the CPE table); the CVE engine then
    falls back to keyword lookup and lower confidence.
    """
    name: str
    category: str
    version: Optional[str] = None
    cpe: Optional[str] = None
    source: str = ""          # header | body | cookie | js | nmap | cloud | ...
    port: Optional[int] = None
    confidence: float = 0.5
    evidence: str = ""        # the raw string we matched on

    def __post_init__(self) -> None:
        if self.category not in _KNOWN_CATEGORIES:
            _logger.debug("[Inventory] unknown category %r for %r", self.category, self.name)
        # Derive a CPE if we don't have one and the product is known.
        if not self.cpe:
            self.cpe = build_cpe(self.name, self.version)
        elif self.version:
            # nmap gave us a (possibly version-less) CPE — ensure the version is set.
            self.cpe = cpe_with_version(self.cpe, self.version)

    @property
    def dedup_key(self) -> Tuple[str, str, Optional[int]]:
        return (normalize_name(self.name), self.category, self.port)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "version": self.version,
            "cpe": self.cpe,
            "source": self.source,
            "port": self.port,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence[:300],
        }


# ---------------------------------------------------------------------------
# TechInventory
# ---------------------------------------------------------------------------

class TechInventory:
    """
    Aggregates :class:`DetectedProduct` instances from every source, dedups
    and merges them, and exposes a clean list for the CVE engine.

    Merge policy for the same (name, category, port):
      * keep the higher confidence,
      * prefer the entry that carries a version (and its CPE),
      * union the evidence/source labels.
    """

    def __init__(self) -> None:
        self._items: Dict[Tuple[str, str, Optional[int]], DetectedProduct] = {}

    # -- ingestion ---------------------------------------------------------

    def add(self, product: DetectedProduct) -> None:
        if not product or not product.name:
            return
        key = product.dedup_key
        existing = self._items.get(key)
        if existing is None:
            self._items[key] = product
            return
        self._items[key] = self._merge(existing, product)

    @staticmethod
    def _merge(a: DetectedProduct, b: DetectedProduct) -> DetectedProduct:
        # Decide which carries the stronger identity.
        a_has_ver, b_has_ver = bool(a.version), bool(b.version)
        if a_has_ver and not b_has_ver:
            winner, loser = a, b
        elif b_has_ver and not a_has_ver:
            winner, loser = b, a
        elif b.confidence > a.confidence:
            winner, loser = b, a
        else:
            winner, loser = a, b

        # Fill a missing version/cpe from the loser if the winner lacks it.
        if not winner.version and loser.version:
            winner.version = loser.version
            winner.cpe = winner.cpe or build_cpe(winner.name, loser.version)
        if winner.version and winner.cpe:
            winner.cpe = cpe_with_version(winner.cpe, winner.version)

        winner.confidence = max(a.confidence, b.confidence)
        sources = {s for s in (a.source, b.source) if s}
        winner.source = "+".join(sorted(sources))
        if loser.evidence and loser.evidence not in winner.evidence:
            winner.evidence = (winner.evidence + " | " + loser.evidence).strip(" |")[:300]
        return winner

    # -- access ------------------------------------------------------------

    def products(self) -> List[DetectedProduct]:
        """All products, most confident first."""
        return sorted(self._items.values(), key=lambda p: p.confidence, reverse=True)

    def versioned(self) -> List[DetectedProduct]:
        """Products that carry a version — the CVE engine's primary targets."""
        return [p for p in self.products() if p.version]

    def cpes(self) -> List[str]:
        """Distinct CPE strings (version-bearing preferred), for NVD lookup."""
        seen: Dict[str, str] = {}
        for p in self.products():
            if not p.cpe:
                continue
            # Prefer the versioned CPE over a wildcard one for the same base.
            base = ":".join(p.cpe.split(":")[:5])
            if base not in seen or (":*:" not in p.cpe and ":*:" in seen[base]):
                seen[base] = p.cpe
        return list(seen.values())

    def __len__(self) -> int:
        return len(self._items)

    def is_empty(self) -> bool:
        return not self._items

    def to_dict(self) -> Dict[str, Any]:
        prods = self.products()
        return {
            "count": len(prods),
            "versioned": sum(1 for p in prods if p.version),
            "products": [p.to_dict() for p in prods],
            "cpes": self.cpes(),
        }


# ---------------------------------------------------------------------------
# Feeders — translate each source's native shape into DetectedProducts.
# Kept here (not in the scanners) so every source shares one canonical mapping.
# ---------------------------------------------------------------------------

# Server-header token → (canonical display name, category). Tokens we don't
# recognise are still ingested as generic products so nothing is silently lost.
_SERVER_TOKEN_CAT: Dict[str, str] = {
    "apache": CAT_SERVER, "nginx": CAT_SERVER, "openresty": CAT_SERVER,
    "microsoft-iis": CAT_SERVER, "iis": CAT_SERVER, "litespeed": CAT_SERVER,
    "caddy": CAT_SERVER, "tomcat": CAT_SERVER, "jetty": CAT_SERVER,
    "php": CAT_LANGUAGE, "perl": CAT_LANGUAGE, "python": CAT_LANGUAGE,
    "mod_perl": CAT_LANGUAGE, "mod_python": CAT_LANGUAGE, "mod_wsgi": CAT_LANGUAGE,
    "openssl": CAT_CRYPTO, "mod_ssl": CAT_CRYPTO, "libressl": CAT_CRYPTO,
}


def ingest_server_header(inv: TechInventory, server_value: Optional[str],
                         source: str = "header") -> None:
    """Parse a ``Server:`` header's ``name/version`` tokens into the inventory."""
    for name, ver in parse_name_version_tokens(server_value):
        cat = _SERVER_TOKEN_CAT.get(normalize_name(name), CAT_SERVER)
        inv.add(DetectedProduct(
            name=name, category=cat, version=ver, source=source,
            confidence=0.8 if ver else 0.6,
            evidence=f"Server: {server_value}"[:300],
        ))


def ingest_powered_by(inv: TechInventory, value: Optional[str],
                      source: str = "header") -> None:
    """Parse ``X-Powered-By`` (PHP/7.4.3, ASP.NET, Express) into the inventory."""
    if not value:
        return
    toks = parse_name_version_tokens(value)
    if toks:
        for name, ver in toks:
            inv.add(DetectedProduct(
                name=name, category=CAT_LANGUAGE, version=ver, source=source,
                confidence=0.85 if ver else 0.6,
                evidence=f"X-Powered-By: {value}"[:300]))
        return
    # No name/version token (e.g. "ASP.NET", "Express") — record name-only.
    label = value.strip().split(",")[0].strip()
    if label:
        inv.add(DetectedProduct(
            name=label, category=CAT_LANGUAGE, version=parse_version(value),
            source=source, confidence=0.6, evidence=f"X-Powered-By: {value}"[:300]))


def ingest_nmap_ports(inv: TechInventory, ports: List[Dict[str, Any]]) -> None:
    """
    Feed nmap ``-sV`` port results (product/version/cpe/service/port) into the
    inventory. nmap is today the only source with reliable versions + CPEs for
    non-HTTP services, so this is a key feeder.
    """
    for p in ports or []:
        if not isinstance(p, dict):
            continue
        product = (p.get("product") or "").strip()
        service = (p.get("service") or "").strip()
        version = (p.get("version") or "").strip() or None
        name = product or service
        if not name:
            continue
        cpe_list = p.get("cpe") or []
        cpe = next((c for c in cpe_list if isinstance(c, str) and c.startswith("cpe:")), None)
        try:
            port_num: Optional[int] = int(p.get("port")) if p.get("port") else None
        except (TypeError, ValueError):
            port_num = None
        # A recognised service (ssh/ftp/smtp...) is categorised as a service;
        # an HTTP product is better treated as a server.
        cat = CAT_SERVER if service in ("http", "https", "http-proxy") else CAT_SERVICE
        inv.add(DetectedProduct(
            name=name, category=cat, version=version, cpe=cpe, source="nmap",
            port=port_num, confidence=0.9 if version else 0.7,
            evidence=f"nmap {service} {product} {version or ''}".strip()))


def ingest_cloud(inv: TechInventory, providers: List[str],
                 source: str = "cloud") -> None:
    """
    Record detected cloud/CDN providers (AWS, Azure, GCP, Oracle Cloud,
    DigitalOcean, Cloudflare…). These carry no version/CPE — they answer
    "what is the target hosted on" rather than feeding version→CVE matching,
    but they belong in the single inventory for a complete picture.
    """
    for prov in providers or []:
        if not prov:
            continue
        inv.add(DetectedProduct(
            name=prov, category=CAT_CLOUD, source=source,
            confidence=0.8, evidence=f"cloud: {prov}"[:200]))


def _product_from_dict(d: Dict[str, Any]) -> Optional[DetectedProduct]:
    """Rebuild a DetectedProduct from its ``to_dict()`` form (accumulator)."""
    if not isinstance(d, dict) or not d.get("name"):
        return None
    try:
        conf = float(d.get("confidence", 0.5))
    except (TypeError, ValueError):
        conf = 0.5
    return DetectedProduct(
        name=d.get("name", ""), category=d.get("category", CAT_SERVER),
        version=d.get("version"), cpe=d.get("cpe"), source=d.get("source", ""),
        port=d.get("port"), confidence=conf, evidence=d.get("evidence", ""))


def inventory_from_results(results: Dict[str, Any],
                           extra_products: Optional[List[Any]] = None) -> TechInventory:
    """
    Assemble the full :class:`TechInventory` from a scan's ``results`` dict —
    the single build point the CVE engine (Faz 1) calls at the end of a scan.

    Sources merged:
      * ``extra_products`` — DetectedProduct objects passed directly
        (e.g. the HTTP fingerprint's ``profile.products``),
      * ``results["detected_products"]`` — the cross-phase accumulator that
        JS-library / DB / cloud detectors append to during scanning,
      * ``results["nmap"]`` / ``results["port_scan"]`` — nmap service versions.
    """
    inv = TechInventory()
    for p in (extra_products or []):
        if isinstance(p, DetectedProduct):
            inv.add(p)
        elif isinstance(p, dict):
            inv.add(_product_from_dict(p))
    for d in (results.get("detected_products") or []):
        inv.add(_product_from_dict(d))
    ingest_nmap_ports(inv, results.get("nmap") or results.get("port_scan") or [])
    return inv


__all__ = [
    # categories
    "CAT_SERVER", "CAT_LANGUAGE", "CAT_FRAMEWORK", "CAT_CMS", "CAT_CMS_PLUGIN",
    "CAT_DATABASE", "CAT_JS_LIBRARY", "CAT_CRYPTO", "CAT_CLOUD", "CAT_CDN",
    "CAT_WAF", "CAT_OS", "CAT_SERVICE",
    # model
    "DetectedProduct", "TechInventory",
    # helpers
    "parse_version", "parse_name_version_tokens", "normalize_name",
    "build_cpe", "cpe_with_version",
    # feeders / assembly
    "ingest_server_header", "ingest_powered_by", "ingest_nmap_ports",
    "ingest_cloud", "inventory_from_results",
]
