import os
import re
import json
import math
import ipaddress
import logging
from urllib.parse import urljoin, urlparse
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from .base import BaseScanner
from websecure.core.reporting import add_result as _add_result
from websecure.core.tech_inventory import DetectedProduct, CAT_CMS_PLUGIN
from websecure.core.utils.net import is_junk_url, is_public_dns_name, is_static_asset, registrable_domain
from websecure.core.concurrency import ContextThreadPoolExecutor

logger = logging.getLogger(__name__)

# --- Sensitive File List: loaded from wordlist, fallback to built-in ---
def _load_sensitive_files() -> List[str]:
    """Load sensitive file paths from wordlists/files.txt; fall back to built-in list."""
    try:
        _here = os.path.dirname(__file__)
        wl_path = os.path.normpath(os.path.join(_here, "..", "wordlists", "files.txt"))
        with open(wl_path, "r", encoding="utf-8", errors="ignore") as fh:
            paths = []
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    # Strip leading slash for urljoin compatibility
                    paths.append(line.lstrip("/"))
            if paths:
                return paths
    except Exception as exc:
        logger.debug(f"[PassiveRecon] Could not load files.txt: {exc!r}")

    # Built-in fallback (critical subset)
    return [
        ".env", ".env.local", ".env.production", ".env.backup",
        ".git/HEAD", ".git/config", ".git/COMMIT_EDITMSG",
        ".svn/entries", ".svn/wc.db", ".DS_Store", "Thumbs.db",
        "config.json", "config.yaml", "config.yml", "settings.json",
        "web.config", "app.config", "appsettings.json",
        "database.yml", "database.json", "db.json",
        "security.txt", ".well-known/security.txt",
        "crossdomain.xml", "clientaccesspolicy.xml",
        "backup.sql", "dump.sql", "db.sql",
        "backup.zip", "backup.tar.gz",
        "phpinfo.php", "info.php", "test.php",
        "package.json", "composer.json", "requirements.txt",
        "yarn.lock", "package-lock.json",
        "main.js.map", "app.js.map", "bundle.js.map",
        "sitemap.xml", "robots.txt",
        "error.log", "access.log", "debug.log", "app.log",
        ".ssh/id_rsa", "id_rsa", "private.key", "server.key",
        "wp-config.php", "configuration.php",
        "secrets.json", "credentials.json", "credentials.txt",
    ]

SENSITIVE_FILES: List[str] = _load_sensitive_files()

# FALSE-POSITIVE FIX (2026-06-21): bu dosyalar STANDART GEREĞİ HERKESE AÇIK olacak
# şekilde tasarlanmıştır — varlıkları bir zafiyet/sızıntı DEĞİL, çoğu kez İYİ bir
# güvenlik pratiğidir. "Sensitive File Exposure" olarak (üstelik CVSS-otoritesi onu
# High'a şişirerek) raporlanmaları FP'dir (gerçek taramada security.txt +
# .well-known/security.txt iki sahte High üretti). Bunları duyarlı-dosya bulgu
# yolundan eleriz; robots/sitemap zaten ayrı Info kayıtlarıyla raporlanır.
_PUBLIC_BY_DESIGN_FILES: frozenset = frozenset({
    "security.txt", ".well-known/security.txt",
    "robots.txt", "humans.txt", "sitemap.xml", "sitemap_index.xml",
    ".well-known/change-password",
    ".well-known/apple-app-site-association",
    ".well-known/assetlinks.json",
    ".well-known/openid-configuration",
})


def _is_public_by_design(fname: str) -> bool:
    """RFC/konvansiyon gereği herkese açık olması beklenen dosya mı?"""
    f = (fname or "").lstrip("/").lower()
    return f in _PUBLIC_BY_DESIGN_FILES

# --- Soft-404 / SPA-fallback aware sensitive-file probing -------------------
# Many modern targets (Angular/React SPAs, or catch-all frameworks) reply with
# HTTP 200 and the SAME app-shell HTML for EVERY path — including files that do
# NOT exist. A naive "status == 200 → exposed" check then flags hundreds of
# non-existent files. In a real juice-shop scan this produced 436 false
# positives (every /.env, /wp-config.php, /error.log … returned index.html).
# Three layers defend against this: (1) a catch-all baseline probe, (2) app-shell
# (HTML) detection, (3) per-file positive content signatures.

# Markers that identify an HTML application shell / SPA index page (NOT a leaked
# config/secret file). Checked against the response body's head, case-insensitive.
_HTML_SHELL_MARKERS = (
    "<!doctype html", "<html", "<head>", "<head ", "<body", "<app-root",
    "<title>", "ng-version", "__nuxt__", "data-reactroot", "id=\"root\"",
    "id='root'", "<base href",
)

# Positive content signatures. Each rule = (filename predicate, required body
# regex). The FIRST predicate that matches the filename decides; the body must
# then match the regex for the file to count as a genuine exposure. A regex of
# None means "type recognised but not content-verifiable" (caller suppresses it
# on catch-all servers, accepts it on well-behaved servers). Specific filenames
# precede generic extensions so e.g. security.txt is not swallowed by ".txt".
_FILE_CONTENT_SIGNATURES = [
    (lambda f: f.endswith("security.txt"),            r"(?im)^\s*contact\s*:"),
    (lambda f: f.endswith(("crossdomain.xml", "clientaccesspolicy.xml")),
                                                       r"(?i)<(cross-domain-policy|access-policy)"),
    (lambda f: f.endswith("git/head"),                r"(?im)^(ref:\s*refs/|[0-9a-f]{40}\b)"),
    (lambda f: f.endswith("git/config"),              r"(?i)\[core\]|repositoryformatversion"),
    (lambda f: f.endswith(("git/commit_editmsg", "svn/entries", "svn/wc.db",
                            ".ds_store", "thumbs.db")), None),
    (lambda f: ".env" in f,                            r"(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\s*="),
    (lambda f: f.endswith((".json",)),                 r"^\s*[\{\[]"),
    (lambda f: f.endswith((".yml", ".yaml")),          r"(?m)^\s*[\w.\-]+\s*:"),
    (lambda f: f.endswith((".php",)),                  r"<\?php|=\s*['\"][^'\"]+['\"]\s*;"),
    (lambda f: f.endswith((".sql",)),                  r"(?i)(create table|insert into|drop table|alter table|--\s)"),
    (lambda f: f.endswith((".map",)),                  r'"version"\s*:|"sources"\s*:|"mappings"\s*:'),
    (lambda f: f.endswith(("id_rsa", ".key")) or "/id_rsa" in f or "private" in f,
                                                       r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    (lambda f: f.endswith((".config", "web.config")), r"(?i)<\?xml|<configuration"),
    (lambda f: f.endswith((".xml",)),                  r"(?i)<\?xml|<\w+[\s>]"),
    (lambda f: f.endswith((".zip", ".gz", ".tar", ".tgz", ".rar", ".7z")),
                                                       r"^PK\x03\x04|^\x1f\x8b|^Rar!|^7z\xbc"),
    # Plain-text / log files: real content varies too much to fingerprint
    # reliably, so they carry no positive signature (None → suppressed on
    # catch-all servers, accepted on servers that return a real 404 for misses).
    (lambda f: f.endswith((".log", ".txt", ".bak", ".old", ".save", ".swp", "~")), None),
]


def looks_like_html_shell(content: str, content_type: str) -> bool:
    """True if the body is an HTML application shell (SPA index / catch-all
    page) rather than the requested raw config/secret file. Shared with
    core.active_verifier (re-verification uses the same definition)."""
    ct = (content_type or "").lower()
    head = (content or "")[:2048].lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    return any(m in head for m in _HTML_SHELL_MARKERS)


def file_content_signature(fname: str, content: str) -> Optional[bool]:
    """Positive content validation. Returns True (body matches the known
    signature), False (known type but body does not match → false positive),
    or None (no signature known for this file type)."""
    f = fname.lower()
    head = (content or "")[:4096]
    for predicate, sig in _FILE_CONTENT_SIGNATURES:
        try:
            if not predicate(f):
                continue
        except Exception as exc:
            logger.debug(f"[PassiveRecon] imza yüklemi hatası ({fname}): {exc!r}")
            continue
        if sig is None:
            return None
        return bool(re.search(sig, head))
    return None



# Sır-pattern TEK KAYNAĞI: js_analyzer._SECRET_PATTERNS (30+ compiled pattern, capture-group
# destekli). PassiveJSScanner artık bunu kullanır → secret listesi tek yerde bakımlanır (dedup,
# Madde 3). Import edilemezse sınıf-içi SECRET_PATTERNS (18 pattern alt-küme) fallback olur.
try:
    from websecure.scanners.js_analyzer import _SECRET_PATTERNS as _JS_SECRET_PATTERNS
    # Public-by-design tipler (Google OAuth client ID, Firebase API key, Sentry DSN,
    # Internal IP) client bundle'a TASARIMI GEREĞİ gömülür → js_analyzer bunları Low'a
    # indirir. passive_recon aynı pattern'leri kullandığından AYNI downgrade'i uygulamalı;
    # yoksa juice-shop Google-OAuth-client-ID gibi public tanımlayıcılar burada sahte
    # High çıkar (severity-inflation FP).
    from websecure.scanners.js_analyzer import classify_client_secret as _classify_secret
    from websecure.scanners.js_analyzer import redact_secret as _redact_secret
    from websecure.scanners.js_analyzer import secret_finding_type as _secret_finding_type
except Exception:  # pragma: no cover - defensive
    _JS_SECRET_PATTERNS = None

    def _classify_secret(secret_type: str, value: str):
        return {"severity": "High", "locked": False, "evidence": {}}

    def _redact_secret(value: str) -> str:
        value = value or ""
        return value[:6] + "****" + value[-2:] if len(value) > 10 else "****"

    def _secret_finding_type(secret_type: str) -> str:
        return f"Hardcoded Secret: {secret_type}"


class PassiveJSScanner(BaseScanner):
    """
    Scans JavaScript files for hardcoded secrets, endpoints, emails, and source maps.

    Sır pattern havuzu js_analyzer._SECRET_PATTERNS'ten gelir (tek kaynak, daha geniş);
    aşağıdaki SECRET_PATTERNS yalnız o modül import edilemezse fallback'tir.
    """
    SECRET_PATTERNS = {
        "AWS Access Key":       r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key":       r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
        "Google API Key":       r"AIza[0-9A-Za-z\-_]{35}",
        "Google OAuth":         r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
        "Slack Token":          r"xox[baprs]-[0-9A-Za-z\-]{10,48}",
        "Slack Webhook":        r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+",
        "GitHub Token":         r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}",
        "GitLab Token":         r"glpat-[0-9a-zA-Z\-_]{20}",
        "Stripe Key":           r"(?:r|s)k_(?:live|test)_[0-9a-zA-Z]{24,}",
        "Twilio":               r"SK[0-9a-fA-F]{32}",
        "SendGrid":             r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
        "JWT":                  r"eyJ[a-zA-Z0-9\-_]+\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+",
        "S3 Bucket":            r"s3://[a-z0-9.\-]+|[a-z0-9.\-]+\.s3(?:\.[a-z0-9\-]+)?\.amazonaws\.com",
        "Generic API Key":      r"(?i)(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]([a-zA-Z0-9\-_]{16,})['\"]",
        "Private Key":          r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
        "Bearer Token":         r"(?i)Authorization\s*:\s*Bearer\s+[a-zA-Z0-9\-_\.]+",
        "Email Address":        r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        "Internal IP":          r"(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}",
    }

    def scan(self, js_urls: List[str]) -> List[Dict[str, Any]]:
        findings = []
        for url in js_urls:
            try:
                content = self.session.get(url, timeout=5).text
                findings.extend(self._analyze_content(url, content))
            except Exception as e:
                logger.debug(f"Error fetching JS {url}: {e}")
        return findings

    def _secret_finding(self, url: str, name: str, secret: str, *, severity: str,
                        severity_locked: bool = False,
                        extra_evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """js_analyzer ile AYNI tür/parametre/maskeleme → rapor tekilleştirmesi aynı sırrı
        tek bulguya çöker (O7b: "JS Secret Exposure" + "Hardcoded Secret" çift bulgu) ve ham
        sır değeri rapora yazılmaz (eskiden evidence.snippet maskesizdi)."""
        redacted = _redact_secret(secret)
        return self.create_finding(
            type=_secret_finding_type(name),
            url=url,
            severity=severity,
            details=f"Potential {name} in JS. Value (redacted): {redacted}",
            evidence={"redacted_value": redacted, "location": url, **(extra_evidence or {})},
            parameter=name,
            severity_locked=severity_locked,
            source="passive_recon",
        )

    def _analyze_content(self, url: str, content: str) -> List[Dict]:
        results = []
        # Secret Scan — güçlü js_analyzer pattern havuzunu (tek kaynak) kullan; capture-group
        # varsa onu al (yoksa tam eşleşme). Modül yoksa yerel SECRET_PATTERNS fallback.
        if _JS_SECRET_PATTERNS:
            for name, rx in _JS_SECRET_PATTERNS:
                for match in rx.finditer(content):
                    secret = match.group(match.lastindex) if match.lastindex else match.group(0)
                    if self._is_false_positive(secret):
                        continue
                    # Önem derecesi js_analyzer ile TEK kaynaktan: public tanımlayıcı
                    # Low, anon JWT Info, ayrıcalıklı JWT Critical, sahte JWT elenir.
                    _cls = _classify_secret(name, secret)
                    if _cls is None:
                        continue
                    results.append(self._secret_finding(
                        url, name, secret, severity=_cls["severity"],
                        severity_locked=_cls["locked"], extra_evidence=_cls["evidence"]))
        else:
            for name, pattern in self.SECRET_PATTERNS.items():
                for match in re.finditer(pattern, content):
                    secret = match.group(0)
                    if not self._is_false_positive(secret):
                        results.append(self._secret_finding(url, name, secret, severity="High"))
        
        # Endpoint Scan
        endpoints = self._find_endpoints(content)
        if endpoints:
            results.append(self.create_finding(
                type="JS Hardcoded Endpoints",
                url=url,
                severity="Info",
                details=f"Found {len(endpoints)} hardcoded paths/urls",
                evidence={"endpoints": endpoints[:20]}
            ))
            
        return results

    def _is_false_positive(self, secret: str) -> bool:
        # Shannon Entropy Check
        if len(secret) < 8: return True
        entropy = -sum((secret.count(c)/len(secret)) * math.log2(secret.count(c)/len(secret)) for c in set(secret))
        return entropy < 3.5

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        js_urls = kwargs.get("js_urls") or [target]
        return self.scan(js_urls)

    def _find_endpoints(self, content: str) -> List[str]:
        """Extract relative and absolute URLs/paths from JS content."""
        found = set()
        # Absolute URLs
        for m in re.finditer(r"""['"]?(https?://[a-zA-Z0-9_.\-/?=&%#+:@]+)['"]?""", content):
            found.add(m.group(1).strip("'\""))
        # Relative paths (at least 2 segments, no extension or .json/.xml/.php etc.)
        for m in re.finditer(r"""['"](/(?:[a-zA-Z0-9_\-]+/)*[a-zA-Z0-9_\-]+(?:\.[a-zA-Z]{2,4})?)['"]""", content):
            found.add(m.group(1))
        # fetch/axios/XMLHttpRequest patterns
        for m in re.finditer(r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|url\s*[:=])\s*['"]((?:https?://|/)[^'"]+)['"]""", content):
            found.add(m.group(1))
        return list(found)[:50]  # cap to avoid noise


class ContentDiscoveryScanner(BaseScanner):
    """
    Performs passive content discovery via Robots.txt, Sitemap.xml, and common file probing.
    """
    def scan(self, target_url: str) -> List[Dict[str, Any]]:
        findings = []
        
        # 1. Robots.txt
        findings.extend(self._check_robots(target_url))
        
        # 2. Sitemap.xml
        findings.extend(self._check_sitemap(target_url))
        
        # 3. Common Files Probe
        findings.extend(self._probe_files(target_url))
        
        return findings

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(target)

    def _check_robots(self, base_url: str) -> List[Dict]:
        findings = []
        robots_url = urljoin(base_url, "/robots.txt")
        try:
            resp = self.session.get(robots_url, timeout=5)
            if resp.status_code == 200 and "User-agent" in resp.text:
                findings.append(self.create_finding(
                    type="Robots.txt Found",
                    url=robots_url,
                    severity="Info",
                    details="Robots.txt file is accessible.",
                    evidence={"content": resp.text[:500]}
                ))
                # Parse Disallow
                disallowed = re.findall(r"Disallow:\s*(.+)", resp.text)
                if disallowed:
                     findings.append(self.create_finding(
                        type="Robots.txt Disallowed Paths",
                        url=robots_url,
                        severity="Info",
                        details=f"Found {len(disallowed)} disallowed paths.",
                        evidence={"paths": disallowed}
                    ))
                
                # Check for subdomains in robots.txt
                subs = self._extract_subdomains(resp.text, base_url)
                if subs:
                    logger.info("[PassiveRecon] Alt Sistemler (Robots.txt): %s", ', '.join(subs))
                    findings.append(self.create_finding(
                        type="Subsystems Identified (Robots)",
                        url=robots_url,
                        severity="Info",
                        details=f"Found {len(subs)} subdomains in robots.txt",
                        evidence={"subdomains": list(subs)}
                    ))

        except Exception as exc:
            logger.debug(f"[scanners.passive_recon] {type(exc).__name__}: {exc!r}")
        return findings

    def _check_sitemap(self, base_url: str) -> List[Dict]:
        findings = []
        # Try standard sitemap + those found in robots
        # Simulating logic for brevity
        sitemap_url = urljoin(base_url, "/sitemap.xml")
        try:
            resp = self.session.get(sitemap_url, timeout=5)
            if resp.status_code == 200 and "<urlset" in resp.text:
                 findings.append(self.create_finding(
                    type="Sitemap Found",
                    url=sitemap_url,
                    severity="Info",
                    details="Sitemap.xml is accessible."
                ))
                 
                 # Check for subdomains in sitemap
                 subs = self._extract_subdomains(resp.text, base_url)
                 if subs:
                    logger.info("[PassiveRecon] Alt Sistemler (Sitemap): %s", ', '.join(subs))
                    findings.append(self.create_finding(
                        type="Subsystems Identified (Sitemap)",
                        url=sitemap_url,
                        severity="Info",
                        details=f"Found {len(subs)} subdomains in sitemap.xml",
                        evidence={"subdomains": list(subs)}
                    ))
        except Exception as exc:
            logger.debug(f"[scanners.passive_recon] {type(exc).__name__}: {exc!r}")
        return findings

    def _extract_subdomains(self, content: str, base_url: str) -> Set[str]:
        """Extracts unique subdomains from text content that match the base domain's root."""
        subdomains = set()
        try:
            parsed_base = urlparse(base_url)
            base_domain = parsed_base.netloc
            # Remove www. or similar prefixes to get root (simplified)
            root_parts = base_domain.split('.')
            if len(root_parts) > 2:
                root_domain = ".".join(root_parts[-2:]) # e.g. example.com
            else:
                root_domain = base_domain
            
            # Find all URLs
            urls = re.findall(r'(https?://[a-zA-Z0-9.-]+)', content)
            for u in urls:
                domain = urlparse(u).netloc
                if domain and domain.endswith(root_domain) and domain != base_domain:
                    subdomains.add(domain)
        except Exception as exc:
            logger.debug(f"[scanners.passive_recon] {type(exc).__name__}: {exc!r}")
        return subdomains

    def _looks_like_html_shell(self, content: str, content_type: str) -> bool:
        return looks_like_html_shell(content, content_type)

    def _catch_all_baseline(self, base_url: str) -> Optional[List[tuple]]:
        """Detect a soft-404 / catch-all server by requesting random paths that
        cannot exist. Returns a list of (length, body_prefix) for the random
        probes that still returned 200 (→ server serves a catch-all page for
        every path); None if the server correctly 404s missing files."""
        samples: List[tuple] = []
        for ext in (".env", ".txt", ".json", ".bak"):
            rnd = "ws-nonexistent-" + os.urandom(8).hex() + ext
            try:
                r = self.session.get(urljoin(base_url, f"/{rnd}"), timeout=4,
                                     allow_redirects=False)
            except Exception as exc:
                logger.debug(f"[scanners.passive_recon] baseline probe: {exc!r}")
                continue
            if r.status_code == 200:
                body = r.text or ""
                samples.append((len(body), body[:512]))
        return samples or None

    def _matches_baseline(self, content: str, baseline: List[tuple]) -> bool:
        """True if the response closely matches a catch-all baseline sample
        (same page the server returns for non-existent paths)."""
        body = content or ""
        ln = len(body)
        prefix = body[:512]
        for b_len, b_prefix in baseline:
            # Near-identical length (SPA shells are byte-identical) OR identical
            # leading bytes ⇒ this is the catch-all page, not the real file.
            if abs(ln - b_len) <= max(64, int(b_len * 0.05)):
                return True
            if prefix and prefix == b_prefix:
                return True
        return False

    def _content_signature(self, fname: str, content: str):
        return file_content_signature(fname, content)

    def _probe_files(self, base_url: str) -> List[Dict]:
        findings = []
        # Establish whether the server serves a catch-all page for missing files.
        # On such servers a bare 200 proves nothing — every probe "succeeds".
        baseline = self._catch_all_baseline(base_url)
        if baseline:
            logger.info(
                "[PassiveRecon] Catch-all/soft-404 tespit edildi (%d örnek) — "
                "duyarlı dosya bulguları içerik imzasıyla doğrulanacak.", len(baseline)
            )
        for f in SENSITIVE_FILES:
            # Standartça herkese açık dosyalar duyarlı-sızıntı sayılmaz (FP fix).
            if _is_public_by_design(f):
                continue
            url = urljoin(base_url, f"/{f}")
            try:
                resp = self.session.get(url, timeout=4, allow_redirects=False)
                if resp.status_code != 200:
                    continue

                content = resp.text or ""
                ctype = resp.headers.get("Content-Type", "")

                # Empty 200 → nothing actually exposed.
                if not content.strip():
                    continue

                # (1) Catch-all server: response equal to the random-path page ⇒
                #     the file does not exist, the server just echoes its shell.
                if baseline and self._matches_baseline(content, baseline):
                    continue

                # (2) We asked for a config/secret file but got an HTML app shell
                #     (SPA index / framework catch-all). Not the file itself.
                _is_markup = f.lower().endswith((".html", ".htm", ".xml", "crossdomain.xml",
                                                 "clientaccesspolicy.xml"))
                if not _is_markup and self._looks_like_html_shell(content, ctype):
                    continue

                # (3) Positive content signature gate.
                sig = self._content_signature(f, content)
                if sig is False:
                    # Known file type whose body does not look like that file.
                    continue
                if sig is None and baseline:
                    # Unverifiable type on a catch-all server → suppress to avoid
                    # the false-positive flood. Real, verifiable leaks (sig True)
                    # still get through on the same server.
                    continue

                severity = "Medium"
                details = f"Sensitive file '{f}' is publicly accessible"

                # Elevate severity for high-value files
                if any(x in f for x in (".env", ".git", ".sql", "private", "secret", "password", "credential")):
                    severity = "High"
                    details += " — may contain credentials or secrets"
                elif f.endswith(".map"):
                    severity = "Low"
                    details += " — source map exposes original source code"
                elif f in ("phpinfo.php", "info.php"):
                    severity = "High"
                    details += " — PHP configuration disclosure"

                # Content-based severity boost
                if re.search(r"(?i)(password|secret|private_key|api_key)\s*=\s*[^\s]{4,}", content):
                    severity = "Critical"
                    details += " — credential pattern found in content"

                findings.append(self.create_finding(
                    type="Sensitive File Exposure",
                    url=url,
                    severity=severity,
                    details=details,
                    evidence={"content_snippet": content[:300]},
                ))
            except Exception as exc:
                logger.debug(f"[scanners.passive_recon] {type(exc).__name__}: {exc!r}")
        return findings

class APISchemaDiscovery(BaseScanner):
    """
    Discovers OpenAPI/Swagger schema endpoints and parses them to extract
    parameterized API paths for active scanner seeding.
    """

    _SCHEMA_PATHS = [
        "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
        "/api-docs", "/api-docs.json", "/api/api-docs",
        "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
        "/openapi.json", "/openapi.yaml", "/openapi/v3/api-docs",
        "/api/swagger.json", "/api/openapi.json",
        "/swagger-ui/swagger.json",
        "/.well-known/openapi",
        "/rest/swagger.json", "/graphql/schema",
        "/api/schema", "/api/schema.json", "/api/schema.yaml",
        "/spec", "/spec.json", "/spec.yaml",
        "/api/v1/swagger.json", "/api/v2/swagger.json",
    ]

    def scan(self, base_url: str) -> List[Dict[str, Any]]:
        findings = []
        parsed_base = urlparse(base_url)
        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"

        for path in self._SCHEMA_PATHS:
            schema_url = origin + path
            try:
                resp = self.session.get(schema_url, timeout=5, allow_redirects=True)
                if resp.status_code != 200:
                    continue
                content_type = resp.headers.get("Content-Type", "")
                body = resp.text

                # Must look like a schema
                if not any(k in body for k in ("swagger", "openapi", "paths", "info")):
                    continue

                logger.info(f"[APISchema] Found schema at {schema_url}")

                # Try to parse as JSON
                schema = None
                if "json" in content_type or body.strip().startswith("{"):
                    try:
                        schema = resp.json()
                    except Exception as exc:
                        logger.debug(f"[scanners.passive_recon] {type(exc).__name__}: {exc!r}")

                endpoints = []
                if schema:
                    endpoints = self._extract_endpoints(schema, origin)

                findings.append(self.create_finding(
                    type="API Schema Exposed",
                    url=schema_url,
                    severity="Medium",
                    details=f"API schema publicly accessible — {len(endpoints)} endpoints extracted",
                    evidence={"endpoints": endpoints[:30]},
                ))

                # Seed extracted endpoints into results for active scanners
                if endpoints and isinstance(self.results, dict):
                    existing = self.results.setdefault("endpoints", [])
                    for ep in endpoints:
                        if ep not in existing:
                            existing.append(ep)
                    logger.info(f"[APISchema] Seeded {len(endpoints)} endpoints from {schema_url}")

            except Exception as e:
                logger.debug(f"[APISchema] {schema_url}: {e}")

        return findings

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(target)

    def _extract_endpoints(self, schema: Dict, origin: str) -> List[str]:
        """Parse OpenAPI 2/3 schema, return fully qualified parameterized URLs."""
        paths = schema.get("paths") or {}
        base_path = schema.get("basePath", "")  # OAS2
        # OAS3 servers list
        servers = schema.get("servers", [])
        server_url = ""
        if servers:
            server_url = (servers[0].get("url") or "").rstrip("/")
            if server_url.startswith("/"):
                server_url = origin + server_url
            elif not server_url.startswith("http"):
                server_url = origin + "/" + server_url

        results = []
        for path, methods in paths.items():
            # Collect query parameters defined for this path
            query_params = set()
            for method_data in methods.values():
                if not isinstance(method_data, dict):
                    continue
                for param in method_data.get("parameters", []):
                    if isinstance(param, dict) and param.get("in") == "query":
                        name = param.get("name")
                        if name:
                            query_params.add(name)
                # OAS3 requestBody schema keys
                rb = method_data.get("requestBody", {})
                content = rb.get("content", {}) if isinstance(rb, dict) else {}
                for ct_data in content.values():
                    schema_obj = ct_data.get("schema", {}) if isinstance(ct_data, dict) else {}
                    for prop in (schema_obj.get("properties") or {}).keys():
                        query_params.add(prop)

            # Build URL
            full_path = (server_url or origin + base_path) + path
            # Replace OAS path params like {id} with 1
            full_path = re.sub(r"\{[^}]+\}", "1", full_path)
            if query_params:
                qs = "&".join(f"{p}=1" for p in list(query_params)[:5])
                full_path = f"{full_path}?{qs}"
            results.append(full_path)

        return results


# ---------------------------------------------------------------------------
# Hedef-adı türevli pasif keşif için ortak yardımcılar (kapsam + DNS-over-HTTPS)
# ---------------------------------------------------------------------------

# DNS-over-HTTPS JSON API'leri. Taramanın kendi oturumu kullanılır → Tor modunda
# DNS de Tor'dan geçer (dig/nslookup alt süreci veya socket.gethostbyname socket
# yamasını atlayıp sızdırırdı), platformdan/dil ayarından bağımsızdır ve NXDOMAIN'i
# "sorgu başarısız"dan ayırabilir.
_DOH_RESOLVERS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
_DNS_NOERROR, _DNS_NXDOMAIN = 0, 3
_DNS_TYPES = {"A": 1, "CNAME": 5, "TXT": 16}
_TXT_CHUNK_RX = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _is_global_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _doh_records(session, name: str, rtype: str) -> Optional[List[str]]:
    """``name`` için ``rtype`` (A / CNAME / TXT) kayıt verileri.

    ``[]``  → kesin "kayıt yok" (NOERROR boş yanıt / NXDOMAIN).
    ``None`` → belirsiz (ağ/çözücü hatası); çağıran bu durumda bulgu ÜRETMEMELİ —
    aksi halde ağ kesintisi "Missing SPF" gibi sahte bulguya dönüşür.
    """
    type_code = _DNS_TYPES[rtype]
    for resolver in _DOH_RESOLVERS:
        try:
            r = session.get(resolver, params={"name": name, "type": rtype},
                            headers={"Accept": "application/dns-json"}, timeout=8)
            data = json.loads(r.text) if r.status_code == 200 else None
        except Exception as exc:
            logger.debug(f"[DoH] {resolver} ({rtype} {name}): {type(exc).__name__}")
            continue
        if not isinstance(data, dict):
            continue
        if data.get("Status") == _DNS_NXDOMAIN:
            return []
        if data.get("Status") != _DNS_NOERROR:
            continue
        values = [str(a.get("data", "")) for a in (data.get("Answer") or [])
                  if isinstance(a, dict) and a.get("type") == type_code]
        if rtype == "TXT":   # uzun TXT birden çok tırnaklı parçaya bölünür: "v=spf1 ..." " -all"
            return ["".join(_TXT_CHUNK_RX.findall(v)) or v for v in values]
        return [v.rstrip(".") for v in values]
    return None


# ---------------------------------------------------------------------------
# CloudBucketScanner — S3 / GCS / Azure Blob kova keşfi
# ---------------------------------------------------------------------------

class _BucketProvider(NamedTuple):
    label: str
    url: Callable[[str], str]   # kova adı → liste URL'si
    list_marker: str            # herkese açık listeleme yanıtında bulunur
    missing_marker: str         # "kova yok" yanıtı ("" = takeover anlamsız)
    # Var-ama-kısıtlı kovada sağlayıcının XML hata kodları. Gövdesiz/HTML 403 (Tor
    # çıkışını engelleyen Google sayfası, WAF) kovanın varlığını KANITLAMAZ.
    private_codes: tuple = ()


class CloudBucketScanner(BaseScanner):
    """
    Hedefin kullandığı ve adından türetilen bulut kovalarını sınar.

    Sahiplik kanıtı: kova adı hedefin sayfasında geçiyorsa *atfedilmiş* sayılır.
    Yalnız isim tahmini olan kova başkasına ait olabilir; bu yüzden:

      ==============  =========================  ==========================
      Durum           Atfedilmiş (sayfada geçer)  Tahmin (sahiplik belirsiz)
      ==============  =========================  ==========================
      Herkese açık    Critical                   High
      Mevcut değil    High (takeover)            — (raporlanmaz)
      Erişim kısıtlı  Info                       Info
      ==============  =========================  ==========================
    """
    name = "cloud_bucket"

    _SUFFIXES = (
        "", "-prod", "-production", "-dev", "-development", "-staging",
        "-stage", "-uat", "-qa", "-test", "-backup", "-bak", "-old",
        "-static", "-assets", "-media", "-img", "-images", "-cdn",
        "-files", "-data", "-storage", "-archive", "-public", "-private",
        "-internal", "-api", "-app", "-web", "-frontend", "-backend",
        "-upload", "-uploads", "-logs", "-log", "-www", "-resources",
    )
    _PROVIDERS: Dict[str, _BucketProvider] = {
        "s3": _BucketProvider(
            "S3 Bucket",
            lambda n: (f"https://s3.amazonaws.com/{n}/" if "." in n   # noktalı ad: sertifika uyumu için path-style
                       else f"https://{n}.s3.amazonaws.com/"),
            "<ListBucketResult", "NoSuchBucket",
            ("AccessDenied", "AllAccessDisabled", "PermanentRedirect")),
        "gcs": _BucketProvider(
            "GCS Bucket",
            lambda n: f"https://storage.googleapis.com/{n}/",
            "<ListBucketResult", "NoSuchBucket",
            ("AccessDenied", "UserProjectAccountProblem", "UserProjectRequired")),
        # Azure adı "hesap/konteyner"; hesap yoksa DNS çözülmez (takeover HTTP ile ölçülemez).
        "azure": _BucketProvider(
            "Azure Blob",
            lambda n: "https://{0}.blob.core.windows.net/{1}?restype=container&comp=list".format(*n.split("/", 1)),
            "<EnumerationResults", "",
            ("PublicAccessNotPermitted", "AuthorizationFailure", "NoAuthenticationInformation")),
    }
    _NAME_RX = {
        "s3": re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"),
        "gcs": re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$"),
        "azure": re.compile(r"^[a-z0-9]{3,24}/[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$"),
    }
    # Sayfa içeriğindeki kova referansları → (sağlayıcı, ad)
    _REF_RX = (
        ("s3", re.compile(r"\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", re.I)),
        ("s3", re.compile(r"(?<![a-z0-9.-])s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])", re.I)),
        ("gcs", re.compile(r"(?<![a-z0-9.-])storage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])", re.I)),
        ("gcs", re.compile(r"\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com", re.I)),
        ("azure", re.compile(r"\b([a-z0-9]{3,24}\.blob\.core\.windows\.net/[a-z0-9][a-z0-9-]{1,61}[a-z0-9])", re.I)),
    )
    _PRIVATE_STATUSES = frozenset({301, 401, 403, 409})  # 301: S3 başka bölgede; 401/403: anonim ret; 409: Azure public kapalı
    _CODE_RX = re.compile(r"<Code>\s*([A-Za-z]+)\s*</Code>")

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        host = kwargs.get("domain") or urlparse(target).hostname or target
        page = kwargs.get("page_text")
        if page is None:
            page = self._fetch_page(target)
        return self.scan(host, page_text=page)

    def scan(self, host: str, page_text: str = "") -> List[Dict[str, Any]]:
        referenced = self._referenced(page_text)
        candidates = set(referenced)
        if is_public_dns_name(host):
            candidates |= self._guessed(host)
        else:
            logger.debug(f"[CloudBucket] {host!r} genel alan adı değil — isim tahmini atlandı")
        if not candidates:
            return []

        workers = max(1, min(20, int(self._max_workers or 8)))
        # Taban çizgisi: var olamayacak rastgele ad da "kısıtlı" yanıtı alıyorsa o
        # sağlayıcının yanıtı ayırt edici değil (proxy/WAF/Tor bloğu) → Private yok.
        self._indistinct = {prov for prov in {c[0] for c in candidates}
                            if self._random_name_looks_private(prov)}
        findings: List[Dict[str, Any]] = []
        with ContextThreadPoolExecutor(max_workers=workers) as ex:
            for f in ex.map(lambda c: self._probe(c[0], c[1], c in referenced), candidates):
                if f:
                    findings.append(f)
        logger.info(f"[CloudBucket] {host}: {len(candidates)} aday "
                    f"({len(referenced)} sayfadan) → {len(findings)} bulgu")
        return findings

    # -- aday üretimi --------------------------------------------------------

    def _fetch_page(self, target: str) -> str:
        if not str(target).startswith(("http://", "https://")):
            return ""
        try:
            return self.session.get(target, timeout=8).text or ""
        except Exception as exc:
            logger.debug(f"[CloudBucket] Sayfa alınamadı ({target}): {exc!r}")
            return ""

    def _valid(self, provider: str, name: str) -> bool:
        return bool(self._NAME_RX[provider].match(name))

    def _referenced(self, page_text: str) -> Set[tuple]:
        refs: Set[tuple] = set()
        for provider, rx in self._REF_RX:
            for m in rx.finditer(page_text or ""):
                name = m.group(1).lower().replace(".blob.core.windows.net", "")
                if self._valid(provider, name):
                    refs.add((provider, name))
        return refs

    def _guessed(self, host: str) -> Set[tuple]:
        apex = registrable_domain(host)
        stems = {apex.split(".")[0], apex.replace(".", "-")}
        out: Set[tuple] = set()
        for name in (f"{s}{suf}" for s in stems for suf in self._SUFFIXES):
            account = name.replace("-", "")          # Azure hesabı: yalnız [a-z0-9]
            out |= {("s3", name), ("gcs", name), ("azure", f"{account}/{name}")}
        return {c for c in out if self._valid(*c)}

    # -- sınama --------------------------------------------------------------

    def _private_signal(self, provider: str, status: int, body: str) -> bool:
        """Yanıt "kova var, anonim erişim kısıtlı" mı? Durum kodu + sağlayıcının
        kendi XML hata kodu birlikte gerekir."""
        if status not in self._PRIVATE_STATUSES:
            return False
        m = self._CODE_RX.search(body or "")
        return bool(m and m.group(1) in self._PROVIDERS[provider].private_codes)

    def _random_name_looks_private(self, provider: str) -> bool:
        import secrets as _secrets
        name = f"wsprobe{_secrets.token_hex(8)}"
        if provider == "azure":
            name = f"{name[:24]}/{name}"
        try:
            r = self.session.get(self._PROVIDERS[provider].url(name), timeout=6,
                                 allow_redirects=False)
        except Exception as exc:
            logger.debug(f"[CloudBucket] taban çizgisi ({provider}): {type(exc).__name__}")
            return False
        looks = self._private_signal(provider, r.status_code, (r.text or "")[:20000])
        if looks:
            logger.info(f"[CloudBucket] {provider}: rastgele ad da 'kısıtlı' yanıtı aldı — "
                        "Private tespiti bu sağlayıcıda güvenilmez, atlanıyor")
        return looks

    def _probe(self, provider: str, name: str, attributed: bool) -> Optional[Dict[str, Any]]:
        p = self._PROVIDERS[provider]
        url = p.url(name)
        try:
            r = self.session.get(url, timeout=6, allow_redirects=False)
        except Exception as exc:     # DNS yok / bağlantı hatası → kova yok sayılır
            logger.debug(f"[CloudBucket] {url}: {type(exc).__name__}")
            return None
        status, body = r.status_code, (r.text or "")[:20000]
        evidence = {"bucket": name, "provider": provider, "status": status,
                    "referenced_by_target": attributed}
        origin = ("hedef sayfada referans veriliyor" if attributed
                  else "yalnız isim tahmini — sahiplik doğrulanmadı")

        if status == 200 and p.list_marker in body:
            return self.create_finding(
                type=f"{p.label}: Herkese Açık", url=url,
                severity="Critical" if attributed else "High",
                details=f"{p.label} '{name}' anonim olarak listelenebiliyor ({origin}).",
                evidence=evidence)
        if status == 404 and attributed and p.missing_marker and p.missing_marker in body:
            return self.create_finding(
                type=f"{p.label}: Takeover Riski (Mevcut Değil)", url=url, severity="High",
                details=(f"Hedef sayfa '{name}' kovasına referans veriyor ama kova mevcut değil; "
                         "saldırgan aynı adla kovayı oluşturup içerik sunabilir."),
                evidence=evidence)
        if (self._private_signal(provider, status, body)
                and provider not in getattr(self, "_indistinct", set())):
            # Taban çizgisi taramanın BAŞINDA bir kez alınıyor; Tor çıkışı sonradan
            # değişince Google/AWS o çıkışa her ada 403 AccessDenied verebiliyor
            # (circlecoffee 2026-12-13: var olmayan 51 GCS kovası "Private" raporlandı,
            # aynı adlar doğrudan ve Tor'da 404 NoSuchBucket). Her olumlu yanıtı AYNI
            # anda rastgele bir adla yeniden sına; o da "kısıtlı" diyorsa ayırt edici değil.
            if self._random_name_looks_private(provider):
                if not hasattr(self, "_indistinct"):
                    self._indistinct = set()
                self._indistinct.add(provider)
                return None
            return self.create_finding(
                type=f"{p.label}: Tespit Edildi (Private)", url=url, severity="Info",
                details=f"{p.label} '{name}' mevcut, erişim kısıtlı ({origin}).",
                evidence=evidence)
        return None


# ---------------------------------------------------------------------------
# ShodanScanner — pasif servis/banner keşfi
# ---------------------------------------------------------------------------

class ShodanScanner(BaseScanner):
    """
    Shodan ile hedefin açık port / banner / CVE bilgisini ve (alan adıysa)
    alt alan adlarını toplar. SHODAN_API_KEY varsa tam API; YOKSA Shodan'ın
    anahtarsız kamu servisi InternetDB (``internetdb.shodan.io/<ip>``: port, CPE,
    CVE, hostname — haftalık arşiv) kullanılır. Eskiden anahtarsız hiç çalışmıyordu.

    Kapsam: yalnız genel alan adı veya global IP. Çözümleme Shodan'ın
    ``/dns/resolve`` uç noktasıyla oturum üzerinden yapılır (yerel
    ``socket.gethostbyname`` Tor yamasını atlayıp DNS sızdırırdı).
    """
    _BASE = "https://api.shodan.io"
    _INTERNETDB = "https://internetdb.shodan.io"
    _RISKY_PORTS = frozenset({21, 22, 23, 25, 110, 143, 3306, 5432, 6379, 8080, 27017, 9200, 11211})

    def _key(self) -> Optional[str]:
        return os.environ.get("SHODAN_API_KEY") or (self.results or {}).get("shodan_api_key")

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(kwargs.get("domain") or urlparse(target).hostname or target)

    def scan(self, domain: str) -> List[Dict[str, Any]]:
        host = (domain or "").strip().strip("[]").lower()
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None and not ip_obj.is_global:
            return []                            # özel/loopback IP: Shodan'da veri yok
        if ip_obj is None and not is_public_dns_name(host):
            return []
        key = self._key()
        if not key:
            return self._scan_internetdb(host, is_ip=ip_obj is not None)

        findings: List[Dict[str, Any]] = []
        if ip_obj is None:
            findings += self._subdomains(registrable_domain(host), key)
            ip = self._resolve(host, key)
        else:
            ip = host
        if ip:
            findings += self._host_info(host, ip, key)
        logger.info(f"[Shodan] {host}: {len(findings)} bulgu")
        return findings

    def _get_json(self, path: str, key: str, **params) -> Optional[Any]:
        try:
            r = self.session.get(f"{self._BASE}{path}", params={"key": key, **params}, timeout=15)
            return r.json() if r.status_code == 200 else None
        except Exception as exc:
            logger.debug(f"[Shodan] {path}: {type(exc).__name__}")
            return None

    def _resolve(self, host: str, key: str) -> Optional[str]:
        data = self._get_json("/dns/resolve", key, hostnames=host)
        return (data or {}).get(host) if isinstance(data, dict) else None

    def _subdomains(self, apex: str, key: str) -> List[Dict[str, Any]]:
        data = self._get_json(f"/dns/domain/{apex}", key)
        if not isinstance(data, dict):
            return []
        return [
            self.create_finding(
                type="Shodan: Subdomain Keşfi", url=f"https://{sub}.{apex}", severity="Info",
                details=f"Shodan DNS kaydında tespit: {sub}.{apex}",
                evidence={"tags": data.get("tags", []), "source": "shodan_dns"})
            for sub in data.get("subdomains", []) if sub
        ]

    def _host_info(self, host: str, ip: str, key: str) -> List[Dict[str, Any]]:
        h = self._get_json(f"/shodan/host/{ip}", key)
        if not isinstance(h, dict):
            return []
        vulns = list((h.get("vulns") or {}).keys()) if isinstance(h.get("vulns"), dict) else list(h.get("vulns") or [])
        banners = sorted({d.get("product", "") for d in h.get("data", []) if isinstance(d, dict) and d.get("product")})
        return self._port_cve_findings(host, ip, h.get("ports", []), vulns,
                                       {"banners": banners[:10], "os": h.get("os") or ""},
                                       source="Shodan arşivi")

    def _port_cve_findings(self, host: str, ip: str, raw_ports: Iterable[Any], vulns: List[str],
                           extra: Dict[str, Any], source: str) -> List[Dict[str, Any]]:
        """Port + CVE bulguları — tam API ve InternetDB yolunun TEK üreticisi."""
        findings: List[Dict[str, Any]] = []
        ports = sorted({int(p) for p in (raw_ports or []) if str(p).isdigit()})
        if ports:
            sev = "High" if self._RISKY_PORTS.intersection(ports) else ("Medium" if len(ports) > 5 else "Info")
            findings.append(self.create_finding(
                type="Shodan: Açık Port Tespiti", url=f"https://{host}", severity=sev,
                details=f"IP {ip} — {len(ports)} açık port ({source}; nmap ile doğrulanmalı)",
                evidence={"ports": ports, "ip": ip, "source": source, **extra}))
        if vulns:
            # Shodan CVE'leri banner-sürümünden çıkarılır, sömürü doğrulaması değildir.
            findings.append(self.create_finding(
                type="Shodan: Bilinen CVE Tespiti", url=f"https://{host}", severity="High",
                details=f"Shodan {len(vulns)} CVE eşleştirdi (banner-sürüm tabanlı, doğrulanmamış; {source})",
                evidence={"cves": list(vulns)[:20], "ip": ip, "source": source}, unconfirmed=True))
        return findings

    def _scan_internetdb(self, host: str, is_ip: bool) -> List[Dict[str, Any]]:
        """Anahtarsız yol: InternetDB. IP, DoH ile oturum üzerinden çözülür (yerel
        çözücü Tor dışına DNS sızdırırdı)."""
        if is_ip:
            ip: Optional[str] = host
        else:
            ip = next((a for a in (_doh_records(self.session, host, "A") or [])
                       if _is_global_ip(a)), None)
        if not ip:
            logger.debug(f"[Shodan/InternetDB] {host}: IP çözülemedi")
            return []
        try:
            r = self.session.get(f"{self._INTERNETDB}/{ip}", timeout=15)
        except Exception as exc:
            logger.debug(f"[Shodan/InternetDB] {ip}: {type(exc).__name__}")
            return []
        if r.status_code != 200:           # 404 = arşivde kayıt yok
            return []
        try:
            data = r.json()
        except ValueError:
            return []
        if not isinstance(data, dict):
            return []
        findings = self._port_cve_findings(
            host, ip, data.get("ports") or [], list(data.get("vulns") or []),
            {"cpes": list(data.get("cpes") or [])[:15], "tags": list(data.get("tags") or [])},
            source="Shodan InternetDB (anahtarsız)")
        if not is_ip:
            apex = registrable_domain(host)
            for hn in sorted({str(h).lower().rstrip(".") for h in (data.get("hostnames") or [])}):
                if hn != host and (hn == apex or hn.endswith("." + apex)):
                    findings.append(self.create_finding(
                        type="Shodan: Subdomain Keşfi", url=f"https://{hn}", severity="Info",
                        details=f"Shodan InternetDB aynı IP'de ({ip}) tespit: {hn}",
                        evidence={"source": "internetdb", "ip": ip}))
        logger.info(f"[Shodan/InternetDB] {host} ({ip}): {len(findings)} bulgu")
        return findings


# ---------------------------------------------------------------------------
# GitHubDorkScanner — GitHub Search API ile gizli bilgi sızıntısı
# ---------------------------------------------------------------------------

class GitHubDorkScanner(BaseScanner):
    """
    Herkese açık kod depolarında hedefin alan adını gizli-bilgi anahtar
    kelimeleriyle birlikte içeren dosyaları bulur. Eşleşme yalnız bir İPUCUDUR
    (dosyanın gerçek sır içerdiği doğrulanmaz) → Medium + ``unconfirmed``.

    İki arka uç: GITHUB_TOKEN varsa GitHub kod-arama API'si; YOKSA anahtarsız
    Sourcegraph genel araması (GitHub/GitLab kamu depoları). Sourcegraph'ta AYNI
    SATIRDA alan adı + sır anahtar kelimesi + atama (``=``/``:``) aranır — dork
    metnini anlatan doküman satırları eşleşmez. Rapora giden satırdaki olası
    gerçek değer maskelenir. Eskiden token yoksa hiç çalışmıyordu.
    """
    _API = "https://api.github.com/search/code"
    _SOURCEGRAPH = "https://sourcegraph.com/.api/search/stream"
    _SG_KEYWORDS = r"(?:password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token|private_?key|client_?secret|aws_secret_access_key|db_pass(?:word)?)"
    _SG_MAX_FINDINGS = 10
    # Örnek/test/doküman yolları sorgudan; yer tutucu değerler sonuçtan elenir.
    _SG_EXCLUDE_PATHS = r"(^|/)(tests?|specs?|__tests__|fixtures?|mocks?|examples?|samples?|docs?|demo)/|[._-](test|spec)\.[a-z]+$|\.(md|markdown|rst|adoc|txt)$"
    _PLACEHOLDER_RX = re.compile(
        r"""[:=]\s*["']?\s*(?:your|example|changeme|change_me|xxx|placeholder|dummy|sample|test|fake|"""
        r"""secret\b|password\b|<|\$\{|\{\{|%\(|\*{3})""", re.IGNORECASE)
    _NOISE_PATH_RX = re.compile(r"(?i)test|spec|mock|fixture|example|sample|demo|(^|/)docs?/|(^|/)(vendor|node_modules|third_party)/|\.(md|rst|txt|adoc)$")
    _DORK_TEMPLATES = (
        '"{domain}" password',
        '"{domain}" api_key',
        '"{domain}" apiKey',
        '"{domain}" secret',
        '"{domain}" access_token',
        '"{domain}" private_key',
        '"{domain}" aws_access_key_id',
        '"{domain}" db_password',
        'org:{org} password filename:.env',
        'org:{org} secret filename:config',
        'org:{org} apikey',
        'org:{org} BEGIN RSA PRIVATE KEY',
    )

    def _token(self) -> str:
        return os.environ.get("GITHUB_TOKEN") or (self.results or {}).get("github_token", "")

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(kwargs.get("domain") or urlparse(target).hostname or target)

    def scan(self, domain: str) -> List[Dict[str, Any]]:
        if not is_public_dns_name(domain):
            return []                # "127.0.0.1" password → rastgele depolar (FP seli)
        apex = registrable_domain(domain)
        token = self._token()
        if not token:
            return self._scan_sourcegraph(apex)
        return self._scan_github(apex, token)

    # -- anahtarsız arka uç ------------------------------------------------
    def _sg_line_rx(self, apex: str) -> "re.Pattern[str]":
        d = re.escape(apex)
        kw = self._SG_KEYWORDS
        assign = r"""["']?\s*[:=]"""
        return re.compile(rf"(?i)(?:{d}.{{0,120}}\b{kw}{assign}|\b{kw}{assign}.{{0,120}}{d})")

    def _is_secret_line(self, line: str, rx: "re.Pattern[str]") -> bool:
        """Satır alan adı+anahtar kelime+atama içeriyor VE atanan değer sır gibi mi?

        Değer: ≥6 karakter, URL/yer tutucu değil, rakam ya da büyük-küçük harf
        karışımı içerir (``"correct"``, ``"https://…"``, ``secret=1`` elenir).
        """
        if not rx.search(line) or self._PLACEHOLDER_RX.search(line):
            return False
        for m in re.finditer(rf"""(?i)\b{self._SG_KEYWORDS}["']?\s*[:=]\s*["']?([^\s"',;)}}\]]+)""", line):
            val = m.group(1)
            if m.start() and line[m.start() - 1] in "?&":   # URL sorgu parametresi (?access_token=…)
                continue
            if len(val) < 6 or val.lower().startswith(("http", "www.")):
                continue
            if any(c.isdigit() for c in val) or (any(c.isupper() for c in val) and any(c.islower() for c in val)):
                return True
        return False

    @staticmethod
    def _mask_secret(line: str) -> str:
        """``key = "s3cr3tvalue"`` → ``key = "s3cr****"`` — rapor gerçek sırrı taşımaz."""
        masked = re.sub(r"""([:=]\s*["']?)([^"'\s,;]{4})[^"'\s,;]*""",
                        lambda m: m.group(1) + m.group(2) + "****", line)
        return masked.strip()[:240]

    def _scan_sourcegraph(self, apex: str) -> List[Dict[str, Any]]:
        rx = self._sg_line_rx(apex)
        query = f"patterntype:regexp count:60 -file:{self._SG_EXCLUDE_PATHS} {rx.pattern}"
        try:
            r = self.session.get(self._SOURCEGRAPH, params={"q": query, "display": 60},
                                 headers={"Accept": "text/event-stream"}, timeout=45)
        except Exception as exc:
            logger.debug(f"[Sourcegraph] arama hatası: {type(exc).__name__}")
            return []
        if r.status_code != 200:
            logger.debug(f"[Sourcegraph] HTTP {r.status_code}")
            return []
        findings: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str]] = set()
        for match in self._sg_matches(r.text or ""):
            repo, path = str(match.get("repository", "")), str(match.get("path", ""))
            if not repo or (repo, path) in seen:
                continue
            if self._NOISE_PATH_RX.search(path):
                continue
            hit = next((lm for lm in (match.get("lineMatches") or [])
                        if isinstance(lm, dict) and self._is_secret_line(str(lm.get("line", "")), rx)),
                       None)
            if hit is None:
                continue
            seen.add((repo, path))
            line_no = int(hit.get("lineNumber", 0) or 0) + 1
            url = f"https://sourcegraph.com/{repo}/-/blob/{path}?L{line_no}"
            findings.append(self.create_finding(
                type="GitHub: Potansiyel Secret Sızıntısı", url=url, severity="Medium",
                details=(f"Kamu kod deposunda {apex} ile aynı satırda gizli-bilgi ataması "
                         f"(Sourcegraph, anahtarsız; manuel doğrulama gerekli): {repo}/{path}"),
                evidence={"repository": repo, "file": path, "line": line_no,
                          "snippet": self._mask_secret(str(hit.get("line", ""))),
                          "source": "sourcegraph"},
                unconfirmed=True))
            if len(findings) >= self._SG_MAX_FINDINGS:
                break
        logger.info(f"[Sourcegraph] {apex}: {len(findings)} potansiyel sızıntı")
        return findings

    @staticmethod
    def _sg_matches(body: str) -> List[Dict[str, Any]]:
        """SSE gövdesinden ``event: matches`` verilerini (içerik eşleşmeleri) çıkarır."""
        out: List[Dict[str, Any]] = []
        event = ""
        for raw in body.splitlines():
            if raw.startswith("event:"):
                event = raw[6:].strip()
            elif raw.startswith("data:") and event == "matches":
                try:
                    items = json.loads(raw[5:].strip())
                except ValueError:
                    continue
                out.extend(i for i in (items or [])
                           if isinstance(i, dict) and i.get("type") == "content")
        return out

    # -- anahtarlı arka uç (GitHub kod-arama API) --------------------------
    def _scan_github(self, apex: str, token: str) -> List[Dict[str, Any]]:
        import time as _time
        org = apex.split(".")[0]
        headers = {"Accept": "application/vnd.github.v3+json", "Authorization": f"token {token}"}
        findings: List[Dict[str, Any]] = []
        for i, dork in enumerate(t.format(domain=apex, org=org) for t in self._DORK_TEMPLATES):
            if i:
                _time.sleep(2.0)     # ikincil rate-limit (~10 istek/dk)
            try:
                r = self.session.get(self._API, params={"q": dork, "per_page": 5},
                                     headers=headers, timeout=15)
                if r.status_code != 200:
                    logger.debug(f"[GitHub] HTTP {r.status_code}: {dork}")
                    continue
                for item in (r.json().get("items") or [])[:3]:
                    html_url = item.get("html_url", "")
                    findings.append(self.create_finding(
                        type="GitHub: Potansiyel Secret Sızıntısı", url=html_url, severity="Medium",
                        details=f"GitHub kod eşleşmesi (manuel doğrulama gerekli). Dork: '{dork}'",
                        evidence={"dork": dork, "file_url": html_url,
                                  "repository": (item.get("repository") or {}).get("full_name", "")},
                        unconfirmed=True))
            except Exception as exc:
                logger.debug(f"[GitHub] Dork hatası '{dork}': {exc!r}")
        logger.info(f"[GitHub] {apex}: {len(findings)} potansiyel sızıntı")
        return findings


# ---------------------------------------------------------------------------
# WaybackScanner — Wayback Machine CDX API ile tarihi URL keşfi
# ---------------------------------------------------------------------------

def _strip_www(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _add_endpoints(results: Dict[str, Any], urls: Iterable[str], limit: int) -> int:
    """Endpoint havuzuna (list veya set) tekrarsız ekler; eklenen sayıyı döndürür."""
    pool = results.setdefault("endpoints", [])
    existing = set(pool)
    added = 0
    for u in urls:
        if added >= limit:
            break
        if u in existing:
            continue
        if isinstance(pool, set):
            pool.add(u)
        else:
            pool.append(u)
        existing.add(u)
        added += 1
    return added


class WaybackScanner(BaseScanner):
    """
    Web Archive CDX API ile hedefin arşivlenmiş URL'lerini keşfeder (auth gerekmez).

    Kapsam kuralı: aktif tarayıcıların havuzuna (results['endpoints']) YALNIZ hedef
    host'un URL'leri, hedefin şema+port'una taşınarak ve çöp/statik süzgecinden
    geçirilerek eklenir. Diğer alt alan adları yalnız rapor kanıtıdır (saldırı
    kapsamı dışı). IP/localhost hedefte arşiv sorgusu yapılmaz — "127.0.0.1"
    arşivi dünyanın her yerinden alakasız yerel sunucuların kaydıdır.
    """
    _CDX = "https://web.archive.org/cdx/search/cdx"
    _MAX_POOL = 500
    _INTERESTING_RE = re.compile(
        r"(?:/admin|/api|/backup|/config|/debug|/dev|/export|/hidden|/internal|"
        r"/login|/manage|/panel|/secret|/staging|/swagger|/token|/upload|"
        r"\.php|\.asp|\.aspx|\.jsp|\.env|\.json|\.xml|\.yaml|\.yml|"
        r"/v\d+/|/graphql|/rest|/rpc)(?:[/?#]|$)",
        re.IGNORECASE,
    )

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(target)

    def scan(self, target: str) -> List[Dict[str, Any]]:
        p = urlparse(target if "://" in str(target) else f"https://{target}")
        host = (p.hostname or "").lower()
        if not is_public_dns_name(host):
            logger.debug(f"[Wayback] {host!r} genel alan adı değil — atlandı")
            return []
        archived = self._fetch(registrable_domain(host))
        if not archived:
            return []

        origin = f"{p.scheme}://{p.netloc}"
        in_scope = sorted({u for u in (self._rebase(a, host, origin) for a in archived) if u})
        added = _add_endpoints(self.results, in_scope, self._MAX_POOL) if self.results is not None else 0
        other_hosts = sorted({h for h in ((urlparse(a).hostname or "").lower() for a in archived)
                              if h and _strip_www(h) != _strip_www(host)})
        interesting = [a for a in archived if self._INTERESTING_RE.search(a)]
        logger.info(f"[Wayback] {host}: {len(archived)} arşiv URL, {len(in_scope)} kapsamda, "
                    f"{added} havuza eklendi")
        return [self.create_finding(
            type="Wayback: Tarihi URL Keşfi", url=origin, severity="Info",
            details=(f"Wayback Machine: {len(archived)} URL ({len(in_scope)} hedef host'ta, "
                     f"{added} saldırı havuzuna eklendi), {len(interesting)} ilginç"),
            evidence={"total_urls": len(archived), "in_scope": len(in_scope), "added": added,
                      "interesting": interesting[:30], "other_hosts": other_hosts[:50]},
        )]

    def _fetch(self, apex: str) -> List[str]:
        try:
            r = self.session.get(self._CDX, params={
                "url": f"*.{apex}/*", "output": "json", "fl": "original",
                "collapse": "urlkey", "limit": "2000", "filter": "statuscode:200",
            }, timeout=30)
            rows = r.json() if r.status_code == 200 else []
        except Exception as exc:
            logger.debug(f"[Wayback] CDX hatası: {exc!r}")
            return []
        return sorted({row[0] for row in rows[1:] if isinstance(row, list) and row and row[0]}) \
            if isinstance(rows, list) and len(rows) > 1 else []

    @staticmethod
    def _rebase(archived: str, host: str, origin: str) -> Optional[str]:
        """Hedef host'a ait arşiv URL'sini hedefin origin'ine taşır; değilse None."""
        try:
            a = urlparse(archived)
        except ValueError:
            return None
        if _strip_www((a.hostname or "").lower()) != _strip_www(host):
            return None
        url = origin + (a.path or "/") + (f"?{a.query}" if a.query else "")
        return None if is_junk_url(url) or is_static_asset(url) else url


# ---------------------------------------------------------------------------
# CloudDetector — HTTP yanıt başlıkları + CNAME ile cloud tespiti
# ---------------------------------------------------------------------------

class CloudDetector(BaseScanner):
    """
    Yanıt başlıkları ve CNAME kaydıyla hedefin barındığı bulut/CDN altyapısını
    tespit eder (Info). Subdomain takeover DOĞRULAMASI bu sınıfın işi değildir —
    parmak izi doğrulamalı ``subdomain_takeover`` fazı yapar (SRP).
    """
    _HEADER_SIGS: Dict[str, Tuple[str, ...]] = {
        "AWS / EC2":        ("x-amzn-requestid", "x-amz-id-2", "x-amz-request-id"),
        "AWS S3":           ("x-amz-bucket-region", "x-amz-delete-marker", "x-amz-version-id"),
        "AWS CloudFront":   ("x-amz-cf-id", "x-amz-cf-pop"),
        "GCP":              ("x-guploader-uploadid", "x-goog-generation"),
        "Azure":            ("x-azure-ref", "x-ms-request-id", "x-ms-version"),
        "Oracle Cloud":     ("opc-request-id", "x-oracle-dms-ecid", "opc-client-info"),
        "Cloudflare":       ("cf-ray", "cf-cache-status"),
        "Fastly":           ("x-fastly-request-id", "fastly-restarts"),
        "Akamai":           ("x-check-cacheable", "x-akamai-transformed"),
        "Vercel":           ("x-vercel-id", "x-vercel-cache"),
        "Netlify":          ("x-nf-request-id",),
        "Heroku":           ("x-heroku-queue-wait-time", "x-heroku-dynos-in-use"),
    }
    _CNAME_PROVIDERS: Dict[str, str] = {
        "s3.amazonaws.com":      "AWS S3",
        "cloudfront.net":        "AWS CloudFront",
        "github.io":             "GitHub Pages",
        "azurewebsites.net":     "Azure App Service",
        "azurefd.net":           "Azure Front Door",
        "googleusercontent.com": "GCP",
        "appspot.com":           "GCP App Engine",
        "oraclecloud.com":       "Oracle Cloud",
        "oci.customer-oci.com":  "Oracle Cloud",
        "ondigitalocean.app":    "DigitalOcean App Platform",
        "digitaloceanspaces.com": "DigitalOcean Spaces",
        "netlify.app":           "Netlify",
        "vercel.app":            "Vercel",
        "fastly.net":            "Fastly",
        "herokudns.com":         "Heroku",
        "shopify.com":           "Shopify",
        "unbouncepages.com":     "Unbounce",
        "cargo.site":            "Cargo",
    }

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(target)

    def scan(self, url: str) -> List[Dict[str, Any]]:
        host = (urlparse(url).hostname or "").lower()
        detected = self._from_headers(url)
        cnames = (_doh_records(self.session, host, "CNAME") or []) if is_public_dns_name(host) else []
        for cname in cnames:
            detected.update(provider for suffix, provider in self._CNAME_PROVIDERS.items()
                            if cname == suffix or cname.endswith("." + suffix))
        if not detected:
            return []
        logger.info(f"[CloudDetect] {url}: {', '.join(sorted(detected))}")
        return [self.create_finding(
            type="Cloud Altyapı Tespiti", url=url, severity="Info",
            details=f"Tespit edilen cloud sağlayıcı(lar): {', '.join(sorted(detected))}",
            evidence={"providers": sorted(detected), "domain": host, "cnames": cnames})]

    def _from_headers(self, url: str) -> Set[str]:
        try:
            keys = {k.lower() for k in self.session.head(url, timeout=10, allow_redirects=True).headers}
        except Exception as exc:
            logger.debug(f"[CloudDetect] HTTP hatası: {exc!r}")
            return set()
        return {provider for provider, sigs in self._HEADER_SIGS.items() if keys.intersection(sigs)}


# ---------------------------------------------------------------------------
# EmailHarvester — sayfa tarama + Hunter.io API
# ---------------------------------------------------------------------------

class EmailHarvester(BaseScanner):
    """
    Hedefin sayfalarından ve (HUNTER_API_KEY varsa) Hunter.io'dan, hedefin
    kayıt-edilebilir alan adına (veya alt alanına) ait e-posta adreslerini toplar.
    """
    _PAGES = (
        "", "/contact", "/about", "/team", "/careers", "/support",
        "/contact-us", "/about-us", "/staff", "/people", "/press",
        "/our-team", "/leadership", "/management",
    )
    _EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}")

    def _hunter_key(self) -> Optional[str]:
        return os.environ.get("HUNTER_API_KEY") or (self.results or {}).get("hunter_api_key")

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(target, kwargs.get("domain") or urlparse(target).hostname or target)

    def scan(self, target_url: str, domain: str) -> List[Dict[str, Any]]:
        if not is_public_dns_name(domain):
            return []                # IP/localhost: e-postayı hedefe atfedecek alan adı yok
        apex = registrable_domain(domain)
        parsed = urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        found: Set[str] = set()

        for path in self._PAGES:
            try:
                r = self.session.get(origin + path, timeout=8, allow_redirects=True)
                if r.status_code == 200:
                    found.update(e.lower() for e in self._EMAIL_RE.findall(r.text or "")
                                 if self._belongs(e, apex))
            except Exception as exc:
                logger.debug(f"[EmailHarvester] {path or '/'}: {type(exc).__name__}")

        key = self._hunter_key()
        if key:
            try:
                r = self.session.get("https://api.hunter.io/v2/domain-search",
                                     params={"domain": apex, "api_key": key, "limit": 100}, timeout=15)
                if r.status_code == 200:
                    found.update(str(em.get("value", "")).lower()
                                 for em in (r.json().get("data") or {}).get("emails", [])
                                 if em.get("value") and self._belongs(str(em["value"]), apex))
            except Exception as exc:
                logger.debug(f"[Hunter] API hatası: {exc!r}")

        if not found:
            return []
        logger.info(f"[EmailHarvester] {apex}: {len(found)} email")
        return [self.create_finding(
            type="Email Adresi Tespiti", url=target_url, severity="Info",
            details=f"{len(found)} e-posta adresi tespit edildi — spear phishing riski",
            evidence={"emails": sorted(found), "count": len(found)})]

    @staticmethod
    def _belongs(email: str, apex: str) -> bool:
        d = email.rsplit("@", 1)[-1].lower()
        return d == apex or d.endswith("." + apex)


# ---------------------------------------------------------------------------
# Plugin API — run()
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# CMSEnumScanner — WordPress plugin/theme + version enumeration (Faz 0)
# ---------------------------------------------------------------------------

class CMSEnumScanner(BaseScanner):
    """
    CMS bileşen (eklenti/tema) + SÜRÜM enumerasyonu — önce WordPress (eklentileri
    gerçek dünyada #1 CVE vektörü). Az-istek tasarımı:
      1. PASİF: hedef HTML'inden /wp-content/plugins|themes/<slug>/…?ver=X.Y
         referanslarını çıkarır (ek istek yok),
      2. AKTİF (yalnız keşfedilen slug'lar için): readme.txt (plugin) / style.css
         (theme) çekip sürümü doğrular — ASLA kör slug wordlist brute'u yapmaz.
    Bulunan bileşenler results["detected_products"]'a (CAT_CMS_PLUGIN) yazılır →
    CVE motoru "contact-form-7 5.3.1" gibi eşleme yapabilir.
    """
    name = "cms_enum"

    _WP_REF_RE = re.compile(
        r"/wp-content/(plugins|themes)/([a-z0-9][a-z0-9._-]{1,60})/"
        r"[^\"'\s?>]*(?:\?ver=([0-9][0-9.]*))?",
        re.I)
    _STABLE_RE = re.compile(r"(?:Stable tag|Version)\s*:\s*([0-9][0-9.]+)", re.I)
    _MAX_COMPONENTS = 40  # patlama koruması

    def scan(self, url: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        try:
            resp = self.session.get(url, timeout=10, allow_redirects=True)
        except Exception as exc:
            self.logger.debug(f"[CMSEnum] fetch failed {url}: {exc!r}")
            return findings
        body = resp.text or ""
        if "/wp-content/" not in body:
            return findings  # şimdilik yalnız WordPress

        comps: Dict[Tuple[str, str], Optional[str]] = {}
        for m in self._WP_REF_RE.finditer(body):
            key = (m.group(1).lower(), m.group(2).lower())  # (kind, slug)
            ver = m.group(3)
            if ver and not comps.get(key):
                comps[key] = ver
            else:
                comps.setdefault(key, None)
            if len(comps) >= self._MAX_COMPONENTS:
                break

        acc = (self.results.setdefault("detected_products", [])
               if isinstance(self.results, dict) else None)
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        for (kind, slug), ver in comps.items():
            if not ver:
                ver = self._confirm_version(base, kind, slug)
            kind_label = "plugin" if kind == "plugins" else "theme"
            prod = DetectedProduct(
                name=slug, category=CAT_CMS_PLUGIN, version=ver, source="cms-enum",
                confidence=0.75 if ver else 0.5,
                evidence=f"WordPress {kind_label}: /wp-content/{kind}/{slug}/ (ver={ver or '?'})")
            if isinstance(acc, list):
                acc.append(prod.to_dict())
            findings.append(self.create_finding(
                type="CMS Component Detected",
                url=f"{base}/wp-content/{kind}/{slug}/",
                severity="Info",
                details=f"WordPress {kind_label}: {slug}" + (f" v{ver}" if ver else ""),
                evidence={"cms": "WordPress", "kind": kind_label, "slug": slug, "version": ver}))
        if findings:
            self.logger.info("[CMSEnum] %d WordPress bileşeni", len(findings))
        return findings

    def _confirm_version(self, base: str, kind: str, slug: str) -> Optional[str]:
        """readme.txt (plugin) / style.css (theme) başlığından sürümü doğrular."""
        path = (f"/wp-content/plugins/{slug}/readme.txt" if kind == "plugins"
                else f"/wp-content/themes/{slug}/style.css")
        try:
            r = self.session.get(base + path, timeout=8, allow_redirects=False)
            if r.status_code == 200 and r.text:
                m = self._STABLE_RE.search(r.text[:4000])
                if m:
                    return m.group(1)
        except Exception as exc:
            self.logger.debug(f"[CMSEnum] version confirm failed {slug}: {exc!r}")
        return None


def run(target: str, session=None, results=None, **kwargs):
    if results is None:
        results = {}
    results.setdefault("passive", [])
    results.setdefault("endpoints", [])

    parsed = urlparse(target)
    domain = parsed.hostname or target.split("://")[-1].split("/")[0].split(":")[0]

    # 1. Content Discovery (robots.txt, sitemap.xml, hassas dosyalar)
    cd_scanner = ContentDiscoveryScanner(session, results)
    results["passive"].extend(cd_scanner.scan(target))

    # 2. API Schema Discovery (OpenAPI / Swagger)
    api_scanner = APISchemaDiscovery(session, results)
    results["passive"].extend(api_scanner.scan(target))

    # 3. JS Secret & Endpoint Scan
    js_urls: List[str] = []
    discovery = results.get("discovery", {})
    if isinstance(discovery, dict):
        for u in discovery.get("js", []) + discovery.get("query", []):
            if isinstance(u, str) and u.endswith(".js"):
                js_urls.append(u)
    for u in kwargs.get("js_urls", []):
        if u not in js_urls:
            js_urls.append(u)
    if target.endswith(".js") and target not in js_urls:
        js_urls.append(target)
    if not js_urls and session:
        try:
            resp = session.get(target, timeout=8)
            if resp.status_code == 200:
                for m in re.finditer(
                    r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
                    resp.text, re.IGNORECASE,
                ):
                    js_full = urljoin(target, m.group(1))
                    if js_full not in js_urls:
                        js_urls.append(js_full)
        except Exception as e:
            logger.debug(f"[PassiveRecon] JS çıkarımı başarısız: {e}")
    if js_urls:
        logger.info(f"[PassiveRecon] {len(js_urls)} JS dosyası taranıyor")
        js_scanner = PassiveJSScanner(session, results)
        for finding in js_scanner.scan(js_urls):
            _add_result("passive", finding)
            results["passive"].append(finding)

    # 4. Cloud Altyapı Tespiti
    cloud_scanner = CloudDetector(session, results)
    results["passive"].extend(cloud_scanner.scan(target))

    # 4b. CMS eklenti/tema + sürüm enumerasyonu (WordPress) — versiyon→CVE
    cms_scanner = CMSEnumScanner(session, results)
    results["passive"].extend(cms_scanner.scan(target))

    # 5. Wayback Machine — tarihi URL keşfi
    wayback_scanner = WaybackScanner(session, results)
    results["passive"].extend(wayback_scanner.run(target))

    # 6. S3 / GCS / Azure kova keşfi (sayfa referansı + apex adı tahmini)
    bucket_scanner = CloudBucketScanner(session, results)
    results["passive"].extend(bucket_scanner.run(target, domain=domain))

    # 7. Kod deposu dorking (GITHUB_TOKEN varsa GitHub API; yoksa anahtarsız Sourcegraph)
    gh_scanner = GitHubDorkScanner(session, results)
    results["passive"].extend(gh_scanner.scan(domain))

    # 8. Shodan (SHODAN_API_KEY varsa tam API; yoksa anahtarsız InternetDB)
    shodan_scanner = ShodanScanner(session, results)
    results["passive"].extend(shodan_scanner.scan(domain))

    # 9. Email Harvesting
    email_scanner = EmailHarvester(session, results)
    results["passive"].extend(email_scanner.scan(target, domain))

    # 10. E-posta güvenliği (SPF / DKIM / DMARC) — alan adı spoofing riski
    email_sec = EmailSecurityScanner(session, results)
    results["passive"].extend(email_sec.scan(domain))


# =============================================================================
# EmailSecurityScanner — SPF / DKIM / DMARC
# =============================================================================

class EmailSecurityScanner(BaseScanner):
    """
    Kayıt-edilebilir alan adının (apex) SPF / DMARC / DKIM politikalarını denetler.
    SPF/DMARC eksikliği → alan adı adına sahte e-posta (spoofing) riski.

    Sağlamlık kuralları:
      * IP / localhost / iç-ağ host'ları atlanır (e-posta DNS'i olamaz).
      * Alt alan değil apex sorgulanır (``www.acme.com`` → ``acme.com``).
      * DNS sonucu belirsizse ilgili kontrol bulgu üretmez.
    """
    name = "email_security"

    _DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim", "smtp")
    _SPF_ALL_RX = re.compile(r"(?:^|\s)([+?~-]?)all(?:\s|$)", re.I)
    _DMARC_NONE_RX = re.compile(r"(?:^|;)\s*p\s*=\s*none\s*(?:;|$)", re.I)

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        return self.scan(kwargs.get("domain") or urlparse(target).hostname or target)

    def scan(self, domain: str) -> List[Dict[str, Any]]:
        if not is_public_dns_name(domain):
            logger.debug(f"[EmailSecurity] {domain!r} genel alan adı değil — atlandı")
            return []
        apex = registrable_domain(domain)
        checks = (self._check_spf, self._check_dmarc, self._check_dkim)
        return [f for f in (check(apex) for check in checks) if f]

    @staticmethod
    def _finding(type_: str, severity: str, domain: str, evidence: str, description: str) -> Dict[str, Any]:
        return {"type": type_, "severity": severity, "url": domain,
                "evidence": evidence, "description": description}

    def _check_spf(self, domain: str) -> Optional[Dict[str, Any]]:
        records = _doh_records(self.session, domain, "TXT")
        if records is None:
            return None
        spf = [r for r in records if r.lower().startswith("v=spf1")]
        if not spf:
            return self._finding(
                "Missing SPF Record", "Medium", domain, f"No SPF TXT record found for {domain}",
                "Without SPF, anyone can send email appearing to be from this domain (spoofing).")
        policy = spf[0]
        if "redirect=" in policy.lower():      # politika başka alan adında tanımlı
            return None
        m = self._SPF_ALL_RX.search(policy)
        qualifier = m.group(1) if m else None
        if qualifier == "~":
            return self._finding(
                "Weak SPF Policy (~all)", "Low", domain, policy[:200],
                "SPF uses ~all (softfail) instead of -all (hardfail). Spoofed mail may still be delivered.")
        if qualifier in ("", "+", "?"):
            return self._finding(
                f"Permissive SPF Policy ({qualifier or '+'}all)", "Medium", domain, policy[:200],
                "SPF ends with +all/?all, which authorises (or does not reject) every sender.")
        if qualifier is None:
            return self._finding(
                "SPF Without 'all' Mechanism", "Low", domain, policy[:200],
                "SPF has no terminating 'all' mechanism; unmatched senders get a neutral result.")
        return None

    def _check_dmarc(self, domain: str) -> Optional[Dict[str, Any]]:
        records = _doh_records(self.session, f"_dmarc.{domain}", "TXT")
        if records is None:
            return None
        dmarc = next((r for r in records if r.replace(" ", "").upper().startswith("V=DMARC1")), None)
        if dmarc is None:
            return self._finding(
                "Missing DMARC Record", "Medium", domain, f"No DMARC TXT at _dmarc.{domain}",
                "Without DMARC, receiving servers don't know how to handle SPF/DKIM failures.")
        if self._DMARC_NONE_RX.search(dmarc):
            return self._finding(
                "Weak DMARC Policy (p=none)", "Low", domain, dmarc[:200],
                "DMARC policy p=none only monitors, does not reject spoofed mail.")
        return None

    def _check_dkim(self, domain: str) -> Optional[Dict[str, Any]]:
        # DKIM seçici adı DNS'ten listelenemez; yaygın seçicilerde bulunmaması
        # kanıt değildir → yalnız Info, ve herhangi bir sorgu belirsizse hiç raporlanmaz.
        for selector in self._DKIM_SELECTORS:
            records = _doh_records(self.session, f"{selector}._domainkey.{domain}", "TXT")
            if records is None:
                return None
            if any("v=dkim1" in r.lower() or "p=" in r for r in records):
                return None
        return self._finding(
            "DKIM Not Detected", "Info", domain,
            f"No DKIM key at common selectors ({', '.join(self._DKIM_SELECTORS)}) on {domain}",
            "DKIM could not be confirmed with common selectors; a custom selector may still be in use.")
