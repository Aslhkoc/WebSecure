"""
websecure.scanners.js_analyzer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
JavaScript file analysis scanner.
- Discovers all JS files linked from target pages
- Extracts hidden API endpoints, paths, routes
- Detects hardcoded secrets, tokens, API keys
- Reports discovered files with extension-based risk analysis
"""
from __future__ import annotations

import re
import logging
from typing import Any, Dict, List, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse

from websecure.core.reporting import add_result
from websecure.core.concurrency import ContextThreadPoolExecutor
from websecure.core.tech_inventory import DetectedProduct, CAT_JS_LIBRARY


def redact_secret(value: str) -> str:
    """Rapora yazılacak sır değerinin maskelenmiş hali (tek kaynak: js_analyzer + passive_recon)."""
    value = value or ""
    return value[:6] + "****" + value[-2:] if len(value) > 10 else "****"


def secret_finding_type(secret_type: str) -> str:
    """Gömülü sır bulgusunun KANONİK türü — iki tarayıcı aynı sırrı tek bulguya çöker."""
    return f"Hardcoded Secret: {secret_type}"

logger = logging.getLogger(__name__)


def _decode_jwt_claims(token: str) -> Optional[Dict[str, Any]]:
    """JWT header+payload'ı doğrula ve (imza doğrulamadan) çöz.

    Yapısal olarak GEÇERLİ bir JWT mi (header.payload.signature, header'da `alg`)?
    Değilse None döner → arayan bunu Next.js Flight/base64-config gibi sahte-JWT
    eşleşmelerini elemek için kullanır. Geçerliyse triyaj için anlamlı claim'leri
    (alg, exp/expired, iss, role, scope, sub) döndürür — bu GERÇEK kanıttır ve
    `evidence:null` Critical'ları ortadan kaldırır.
    """
    import base64 as _b64
    import json as _json
    import time as _time

    parts = token.split(".")
    if len(parts) != 3:
        return None

    def _b64url(seg: str) -> Optional[dict]:
        try:
            pad = "=" * (-len(seg) % 4)
            raw = _b64.urlsafe_b64decode(seg + pad)
            obj = _json.loads(raw.decode("utf-8", "replace"))
            return obj if isinstance(obj, dict) else None
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "scanners.js_analyzer._b64url", _swallowed)
            return None

    header = _b64url(parts[0])
    payload = _b64url(parts[1])
    if not header or "alg" not in header:
        return None  # gerçek JWT header'ı değil → sahte eşleşme (FP)

    claims: Dict[str, Any] = {"alg": header.get("alg"), "typ": header.get("typ")}
    if isinstance(payload, dict):
        exp = payload.get("exp")
        try:
            if exp is not None:
                claims["exp"] = int(exp)
                claims["expired"] = bool(int(exp) < int(_time.time()))
        except (TypeError, ValueError):
            pass
        for k in ("iss", "sub", "aud", "role", "roles", "scope", "scp", "email", "name"):
            if k in payload:
                v = payload[k]
                claims[k] = (v[:64] if isinstance(v, str) else v)
    return claims

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# API endpoint / path patterns inside JS
_RE_PATHS = re.compile(
    r"""["'`](\s*/(?:api|v\d|graphql|rest|rpc|internal|admin|auth|oauth|user|account|data|service|backend|endpoint|mobile|public|private|secure|upload|download|file|static|assets|config|settings|manage|panel|dashboard)[/a-zA-Z0-9_\-\.?&=%]*)["'`]""",
    re.IGNORECASE,
)

# Generic path-like strings (e.g. "/users/profile", "/checkout")
_RE_GENERIC_PATHS = re.compile(
    r"""["'`](/[a-zA-Z0-9_\-]{2,}/[a-zA-Z0-9_\-/\.]{2,})["'`]"""
)

# fetch / axios / XMLHttpRequest / jQuery AJAX URL extraction
_RE_FETCH_URLS = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch|request)|"url"\s*:|\$\.(?:ajax|get|post))\s*\(?\s*["'`]((?:https?://|/)[^"'`\s]{3,})["'`]""",
    re.IGNORECASE,
)

# Template-literal API calls in bundled SPAs (Angular/React/Vue):
#   `${this.hostServer}/rest/products/search?q=${t}`
# The leading ${…} is the API host, so the string never starts with "/" and the
# patterns above miss it — Juice Shop's whole /rest API was invisible (O7b).
# Query values that are ${…} expressions are captured and become a canary.
_RE_TEMPLATE_API = re.compile(
    r"""`\$\{[^}`]{1,80}\}(/[A-Za-z0-9_\-/\.]{2,}(?:\?[A-Za-z0-9_\-]+=(?:\$\{[^}`]{1,60}\}|[A-Za-z0-9_\-\.]*)(?:&[A-Za-z0-9_\-]+=(?:\$\{[^}`]{1,60}\}|[A-Za-z0-9_\-\.]*))*)?)"""
)
_RE_TEMPLATE_EXPR = re.compile(r"\$\{[^}`]{1,60}\}")

# Relative links WITH a query string in bundled templates/route tables:
#   `./redirect?to=https://github.com/juice-shop/juice-shop`
# They start with "./" (not "/") so every pattern above misses them, and the
# query carries a real parameter (with its real value) — O7b: Juice Shop's
# /redirect?to= allowlist bypass was never tested because of this.
_RE_RELATIVE_QUERY = re.compile(
    r"""["'`]\./([A-Za-z0-9_\-][A-Za-z0-9_\-/\.]{1,80}\?[A-Za-z0-9_\-]+=[^"'`\s<>]{1,200})["'`]"""
)

# Client-side router navigations that carry query parameters (SPA DOM sources):
#   let i={queryParams:{q:t}}; … this.router.navigate([`/search`],i)
# The page /#/search?q= exists only inside the bundle — no link, no form — so the
# DOM XSS scanner never received it (O7b: Juice Shop search DOM XSS was missed).
# A queryParams key is paired with the NEAREST route literal (window below).
_RE_ROUTER_NAV = re.compile(
    r"""(?:\.navigate(?:ByUrl)?|router\.push|history\.push)\(\s*\[?\s*["'`](/[A-Za-z0-9_\-/]{1,60})["'`]"""
)
_RE_QUERY_PARAMS = re.compile(r"""queryParams\s*:\s*\{\s*["']?([A-Za-z_$][\w$]{0,40})["']?\s*:""")
_RE_HASH_ROUTING = re.compile(r"useHash\s*:\s*(?:!0|true)|createWebHashHistory|HashRouter|HashLocationStrategy")
_ROUTE_PARAM_WINDOW = 300


# Angular/servis sınıflarında API kökü bir alana yazılır, çağrılar onu birleştirir:
#   host=this.hostServer+`/rest/products`; …
#   this.http.patch(this.host+`/reviews`,t)  /  this.http.get(`${this.host}/${t}/reviews`)
# Yol hiçbir dizgide bütün halde geçmez → eskiden /rest/products/reviews (Juice NoSQL
# ucu) ve HTTP yöntemi hiç çıkarılamıyordu (O7b kimlikli Juice).
_RE_SERVICE_BASE = re.compile(
    r"""\b([A-Za-z_$][\w$]{0,40})\s*=\s*(?:this\.[\w$]+\s*\+\s*`(/[A-Za-z0-9_\-/\.]{1,80})`|`\$\{[^}`]{1,60}\}(/[A-Za-z0-9_\-/\.]{1,80})`)"""
)
_RE_SERVICE_CALL = re.compile(
    r"""\.http\.(get|post|put|patch|delete)\(\s*(?:this\.([\w$]+)\s*\+\s*`([^`]{0,120})`|`\$\{this\.([\w$]+)\}([^`]{0,120})`|this\.([\w$]+)\s*[,)])""",
    re.IGNORECASE,
)


def service_api_calls(content: str) -> Set[Tuple[str, str]]:
    """Servis-alanı + birleştirme ile kurulan API çağrıları → {(YÖNTEM, "/yol")}.

    Her çağrının alanı, kendisinden ÖNCEKİ en yakın aynı-adlı tanıma bağlanır (her
    servis sınıfı kendi "host" alanını tanımlar). ${…} ifadeleri "1" olur.
    """
    text = content or ""
    bases: Dict[str, List[Tuple[int, str]]] = {}
    for m in _RE_SERVICE_BASE.finditer(text):
        bases.setdefault(m.group(1), []).append((m.start(), m.group(2) or m.group(3)))
    if not bases:
        return set()
    out: Set[Tuple[str, str]] = set()
    for m in _RE_SERVICE_CALL.finditer(text):
        field = m.group(2) or m.group(4) or m.group(6)
        rest = m.group(3) if m.group(2) else (m.group(5) if m.group(4) else "")
        prior = [b for pos, b in bases.get(field, ()) if pos < m.start()]
        if not prior:
            continue
        path = prior[-1].rstrip("/") + _RE_TEMPLATE_EXPR.sub("1", rest or "")
        if re.fullmatch(r"/[A-Za-z0-9_\-/\.?=&]{1,200}", path):
            out.add((m.group(1).upper(), path))
    return out


def client_route_urls(content: str) -> Set[str]:
    """Bundle'daki istemci rotası + sorgu parametresi çiftleri → "/#/route?k=1" (hash
    yönlendirmeli SPA) ya da "/route?k=1". Rota bulunamayan queryParams atlanır."""
    routes = [(m.start(), m.group(1)) for m in _RE_ROUTER_NAV.finditer(content or "")]
    if not routes:
        return set()
    prefix = "/#" if _RE_HASH_ROUTING.search(content) else ""
    out: Set[str] = set()
    for m in _RE_QUERY_PARAMS.finditer(content):
        pos, key = m.start(), m.group(1)
        dist, route = min((abs(rp - pos), r) for rp, r in routes)
        if dist <= _ROUTE_PARAM_WINDOW:
            out.add(f"{prefix}{route}?{key}=1")
    return out


# Endpoint strings that are never server-side attack surface.
_STATIC_SUFFIXES = (
    ".js", ".mjs", ".map", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf",
)
_MAX_SURFACE_URLS = 150

# Source map reference inside JS files
_RE_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)", re.IGNORECASE)

# Hardcoded secret / credential patterns — genişletilmiş set (30+ pattern)
_SECRET_PATTERNS: List[tuple] = [
    # Cloud provider keys
    ("AWS Access Key",      re.compile(r"""AKIA[0-9A-Z]{16}""")),
    ("AWS Secret Key",      re.compile(r"""(?i)aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key\s*[:=]\s*["'`]([A-Za-z0-9/+=]{40})["'`]""")),
    ("Google API Key",      re.compile(r"""AIza[0-9A-Za-z\-_]{35}""")),
    ("Google OAuth",        re.compile(r"""[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com""")),
    ("Firebase URL",        re.compile(r"""https://[a-z0-9-]+\.firebaseio\.com""", re.I)),
    ("Firebase API Key",    re.compile(r"""(?:firebase[Aa]pi[Kk]ey|FIREBASE_API_KEY)\s*[:=]\s*["'`]([A-Za-z0-9_\-]{32,})["'`]""")),
    # Token patterns
    ("GitHub Token",        re.compile(r"""ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}|gho_[0-9a-zA-Z]{36}""")),
    ("GitLab Token",        re.compile(r"""glpat-[0-9a-zA-Z\-_]{20}""")),
    ("Slack Token",         re.compile(r"""xox[baprs]-[0-9A-Za-z\-]{10,48}""")),
    ("Slack Webhook",       re.compile(r"""https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+""")),
    ("Stripe Key",          re.compile(r"""(?:r|s)k_(?:live|test)_[0-9a-zA-Z]{24,}""")),
    ("Stripe Webhook",      re.compile(r"""whsec_[0-9a-zA-Z]{32,}""")),
    ("Twilio",              re.compile(r"""SK[0-9a-fA-F]{32}""")),
    ("SendGrid",            re.compile(r"""SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}""")),
    ("NPM Token",           re.compile(r"""(?:npm_[A-Za-z0-9]{36}|//registry\.npmjs\.org/:_authToken\s*=\s*([^\s]+))""")),
    ("Docker Hub Token",    re.compile(r"""(?i)docker(?:hub)?[_\-\s]?(?:token|password|secret)\s*[:=]\s*["'`]([A-Za-z0-9_\-\.]{16,})["'`]""")),
    ("Heroku API Key",      re.compile(r"""(?i)heroku[_\-\s]?(?:api[_\-\s]?)?key\s*[:=]\s*["'`]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["'`]""")),
    ("Mailchimp",           re.compile(r"""[0-9a-f]{32}-us[0-9]{1,2}""")),
    ("Mailgun",             re.compile(r"""key-[0-9a-zA-Z]{32}""")),
    ("Zendesk Token",       re.compile(r"""(?i)zendesk[_\-\s]?(?:api[_\-\s]?)?(?:token|key)\s*[:=]\s*["'`]([A-Za-z0-9_\-]{20,})["'`]""")),
    ("Shopify Token",       re.compile(r"""shpss_[0-9a-fA-F]{32}|shpat_[0-9a-fA-F]{32}""")),
    ("Mapbox Token",        re.compile(r"""sk\.[0-9a-zA-Z]{60,}""")),
    ("Sentry DSN",          re.compile(r"""https://[0-9a-zA-Z]+@o\d+\.ingest\.sentry\.io/\d+""")),
    # Generic credential patterns
    ("API Key",             re.compile(r"""(?:apiKey|api_key|apikey|API_KEY)\s*[:=]\s*["'`]([A-Za-z0-9_\-]{16,})["'`]""", re.I)),
    ("Access Token",        re.compile(r"""(?:access_token|accessToken|ACCESS_TOKEN)\s*[:=]\s*["'`]([A-Za-z0-9_\-\.]{16,})["'`]""", re.I)),
    ("Auth Token",          re.compile(r"""(?:auth_token|authToken|AUTH_TOKEN|bearer_token)\s*[:=]\s*["'`]([A-Za-z0-9_\-\.]{16,})["'`]""", re.I)),
    ("Bearer Token",        re.compile(r"""[Bb]earer\s+([A-Za-z0-9\-_\.]{20,})""")),
    ("Secret Key",          re.compile(r"""(?:secret_key|secretKey|SECRET_KEY|app_secret|APP_SECRET)\s*[:=]\s*["'`]([A-Za-z0-9_\-\.!@#]{10,})["'`]""", re.I)),
    ("Password",            re.compile(r"""(?:password|passwd|pwd|PASSWORD|PASSWD)\s*[:=]\s*["'`]([^\s"'`]{6,})["'`]""", re.I)),
    ("Database URL",        re.compile(r"""(?:DATABASE_URL|db_url|DB_URL|connection_string)\s*[:=]\s*["'`]((?:postgres|mysql|mongodb|redis|mssql)://[^\s"'`]{8,})["'`]""", re.I)),
    ("Private Key",         re.compile(r"""-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----""")),
    ("JWT Token",           re.compile(r"""eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}""")),
    ("S3 Bucket",           re.compile(r"""s3\.amazonaws\.com/[a-zA-Z0-9_\-\.]+""", re.I)),
    ("Internal IP",         re.compile(r"""["'`]((?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3})["'`]""")),
]

# TASARIMI GEREĞİ PUBLIC olan "secret" türleri. Bunlar client-side JS bundle'a
# KASITLI gömülür ve tek başlarına sömürülemez (güvenlik server tarafı kural/
# kısıtlamasıyla sağlanır). Bir client bundle'da bulununca "High hardcoded
# secret" demek severity ŞİŞMESİdir (juice-shop main.js'teki Google OAuth
# CLIENT ID'si bu yüzden sahte High çıkıyordu). Low/Info'ya indirilir + CVSS
# şişmesini önlemek için severity_locked. (OAuth client SECRET'ı, AWS/Stripe
# anahtarı gibi GERÇEK sırlar bu listede DEĞİL → High/Critical kalır.)
_PUBLIC_CLIENT_SECRET_TYPES: frozenset = frozenset({
    "Google OAuth",     # OAuth2 client ID — public clients için gizli değildir
    "Firebase URL",     # public proje tanımlayıcısı
    "Firebase API Key", # web API key = tanımlayıcı, sır değil (güvenlik = rules)
    "Sentry DSN",       # client'a gömülmek üzere tasarlanmış public endpoint
    "Internal IP",      # bilgi sızıntısı sinyali — sömürülebilir sır değil
})

# BaaS (Supabase vb.) JWT rolleri: anon = istemciye TASARIMI GEREĞİ gömülür
# (güvenlik sunucu tarafı RLS kurallarında); service_role = tüm kuralları aşar.
_PUBLIC_JWT_ROLES = frozenset({"anon", "anonymous", "public"})
_PRIVILEGED_JWT_ROLES = frozenset({"service_role", "admin", "supabase_admin", "root"})
_CRITICAL_SECRET_TYPES = frozenset({
    "AWS Access Key", "AWS Secret Key", "Private Key", "Database URL", "Stripe Key",
})


def classify_client_secret(secret_type: str, value: str) -> Optional[Dict[str, Any]]:
    """İstemci tarafı koddaki bir sır eşleşmesinin önem derecesi — TEK KAYNAK
    (js_analyzer + passive_recon; eskiden passive_recon JWT'yi çözmeden High
    yazıyor, CVSS onu Critical'a şişiriyordu: circlecoffee Supabase anon anahtarı).

    None → sahte eşleşme (yapısal olarak JWT değil), raporlanmaz. Aksi halde
    ``{"severity", "locked", "evidence"}`` (evidence: ek kanıt alanları)."""
    sev = "Critical" if secret_type in _CRITICAL_SECRET_TYPES else "High"
    locked = False
    ev: Dict[str, Any] = {}
    if secret_type in _PUBLIC_CLIENT_SECRET_TYPES:
        sev, locked = "Low", True
        ev["note"] = (f"{secret_type} client-side JS'e TASARIMI GEREĞİ gömülür (public "
                      "tanımlayıcı/endpoint) — tek başına sömürülemez. Gerçek risk için "
                      "karşılık gelen SERVER-SIDE sırrı (client secret / private key) arayın.")
    elif secret_type in ("JWT Token", "JWT"):
        claims = _decode_jwt_claims(value)
        if claims is None:
            return None
        ev["jwt_claims"] = claims
        role = str(claims.get("role") or "").lower()
        locked = True
        if claims.get("expired"):
            sev, ev["note"] = "Low", "JWT süresi dolmuş (exp geçmiş) — canlı sır değil"
        elif role in _PRIVILEGED_JWT_ROLES:
            sev, ev["note"] = "Critical", (
                f"Ayrıcalıklı rol ('{role}') taşıyan JWT istemci koduna gömülmüş — sunucu "
                "kurallarını (RLS) aşar; derhal iptal edin.")
        elif role in _PUBLIC_JWT_ROLES:
            sev, ev["note"] = "Info", (
                f"Rolü '{role}' olan public/anon anahtar (ör. Supabase anon key) istemciye "
                "tasarımı gereği gömülür; güvenlik sunucu tarafı kurallarına (RLS) bağlıdır.")
        else:
            sev, ev["note"] = "High", ("Client-side JS bundle'ında JWT — public/anon token "
                                       "olabilir; claim'lere göre doğrulayın (alg/role/exp).")
    return {"severity": sev, "locked": locked, "evidence": ev}


# JS file extensions we want to analyse
_JS_EXTENSIONS = {".js", ".mjs", ".jsx", ".ts", ".tsx", ".vue"}

# File extensions considered sensitive if discovered via fuzzing
SENSITIVE_EXTENSIONS = {
    ".env": "Critical",
    ".bak": "High",
    ".sql": "High",
    ".zip": "Medium",
    ".tar": "Medium",
    ".gz":  "Medium",
    ".log": "Medium",
    ".xml": "Low",
    ".json": "Low",
    ".config": "High",
    ".cfg": "High",
    ".ini": "Medium",
    ".swp": "Medium",
    ".old": "Medium",
    ".orig": "Medium",
    ".backup": "High",
    ".dump": "High",
    ".db": "Critical",
    ".sqlite": "Critical",
    ".key": "Critical",
    ".pem": "Critical",
    ".p12": "Critical",
    ".pfx": "Critical",
}


# ---------------------------------------------------------------------------
# JS library version fingerprints (Faz 0 — feeds the CVE-correlation engine).
# Conservative, low-FP patterns only: a version banner comment or a versioned
# filename (jquery-3.4.1.min.js) or a library's own version property. Outdated
# jQuery/Angular/Bootstrap/lodash are among the biggest real-world CVE sources.
# ---------------------------------------------------------------------------
_JS_LIB_SIGNATURES: List[Tuple[Any, str]] = [
    (re.compile(r"/\*!?\s*jQuery\s+(?:JavaScript Library\s+)?v?(\d+\.\d+\.\d+)", re.I), "jQuery"),
    (re.compile(r"jQuery\.fn\.jquery\s*=\s*[\"'](\d+\.\d+\.\d+)", re.I), "jQuery"),
    (re.compile(r"\bjquery[.\-](\d+\.\d+\.\d+)(?:\.min|\.slim)?\.js", re.I), "jQuery"),
    (re.compile(r"Bootstrap\s+v(\d+\.\d+\.\d+)", re.I), "Bootstrap"),
    (re.compile(r"\bbootstrap[.\-](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)", re.I), "Bootstrap"),
    (re.compile(r"angular\.version\s*=\s*\{\s*full:\s*[\"'](\d+\.\d+\.\d+)", re.I), "AngularJS"),
    (re.compile(r"\bangular[.\-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), "AngularJS"),
    (re.compile(r"Vue\.js\s+v(\d+\.\d+\.\d+)", re.I), "Vue.js"),
    (re.compile(r"\bvue[.\-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), "Vue.js"),
    (re.compile(r"\breact(?:-dom)?[.\-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), "React"),
    (re.compile(r"\blodash[.\-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), "lodash"),
    (re.compile(r"\bmoment[.\-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), "moment.js"),
    (re.compile(r"//!\s*moment\.js[\s\S]{0,60}?version\s*[:=]?\s*[\"']?(\d+\.\d+\.\d+)", re.I), "moment.js"),
]


# ---------------------------------------------------------------------------
# Main scanner
# ---------------------------------------------------------------------------

class JSAnalyzer:
    """Discovers and analyses JavaScript files for hidden endpoints and secrets."""

    def __init__(self, session=None, results: Dict = None, debug: bool = False):
        self.session = session
        self.results = results if results is not None else {}
        self.debug = debug
        self._visited_js: Set[str] = set()
        self._seen_libs: Set[Tuple[str, str]] = set()

    # ------------------------------------------------------------------
    def run(self, url: str, **kwargs) -> List[Dict[str, Any]]:
        """
        Entry point.  Discovers JS files linked from *url* and all crawler
        endpoints already stored in self.results, then analyses each one.
        """
        findings: List[Dict[str, Any]] = []

        js_urls = self._collect_js_urls(url)
        logger.info(f"[JSAnalyzer] {len(js_urls)} JS file(s) found.")

        for js_url in js_urls:
            if js_url in self._visited_js:
                continue
            self._visited_js.add(js_url)
            findings.extend(self._analyse_js_file(js_url))

        # SRI missing + Dependency confusion checks
        findings.extend(self._check_sri_missing(url))
        findings.extend(self._check_dependency_confusion(url))

        return findings

    @staticmethod
    def attack_surface_urls(findings: List[Dict[str, Any]], base_url: str) -> List[str]:
        """JS'ten çıkarılan uç noktalardan saldırı tarayıcılarına verilecek mutlak,
        aynı-site URL'ler (statik dosya, şablon kalıntısı ve dış site hariç).

        Eskiden bu uçlar yalnız rapora "JS Endpoint Discovered" (Info) olarak
        yazılıyordu; hiçbir tarayıcıya ulaşmıyordu → SPA'nın gerçek API'si
        (juice-shop /rest/products/search?q=, /rest/user/login …) hiç denenmiyordu.
        Sıra: parametreli olanlar önce; deterministik; _MAX_SURFACE_URLS ile sınırlı.
        """
        from websecure.core.utils import is_junk_url, same_site
        seen: Set[str] = set()
        out: List[str] = []
        for f in findings:
            if not isinstance(f, dict) or f.get("type") != "JS Endpoint Discovered":
                continue
            ep = str(f.get("parameter") or "").strip()
            # "/#/route?k=1" = hash yönlendirmeli SPA'nın istemci rotası (DOM XSS
            # kaynağı) — diğer "#" içeren dizgiler şablon/çapa kalıntısıdır.
            _client_route = ep.startswith("/#/")
            if not ep or ep.startswith("//") or ("#" in ep and not _client_route):
                continue
            if not (ep.startswith("/") or ep.lower().startswith(("http://", "https://"))):
                continue
            url = urljoin(base_url, ep)
            path = urlparse(url).path.lower()
            if path.endswith(_STATIC_SUFFIXES) or (path in ("", "/") and not _client_route):
                continue
            try:
                if not same_site(url, base_url) or is_junk_url(url):
                    continue
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "scanners.js_analyzer.attack_surface_urls", _swallowed)
                continue
            if url not in seen:
                seen.add(url)
                out.append(url)
        out.sort(key=lambda u: (0 if "?" in u else 1, u))
        return out[:_MAX_SURFACE_URLS]

    @staticmethod
    def api_method_hints(findings: List[Dict[str, Any]], base_url: str) -> Dict[str, List[str]]:
        """JS'ten okunan HTTP yöntemleri: {mutlak URL: ["PATCH", …]} (yalnız bilinenler).

        Tarayıcılar uçları yalnız GET/POST ile deniyordu; PATCH/PUT gövdeli API'ler
        (Juice /rest/products/reviews NoSQL) hiç doğru yöntemle sınanmıyordu.
        """
        out: Dict[str, Set[str]] = {}
        for f in findings:
            if not isinstance(f, dict) or f.get("type") != "JS Endpoint Discovered" or not f.get("methods"):
                continue
            url = urljoin(base_url, str(f.get("parameter") or ""))
            out.setdefault(url, set()).update(str(m).upper() for m in f["methods"])
        return {u: sorted(ms) for u, ms in out.items()}

    def _check_sri_missing(self, url: str) -> List[Dict[str, Any]]:
        """
        Subresource Integrity (SRI) eksikliği — CDN'den yüklenen script/style
        integrity attribute içermiyorsa, CDN compromise → XSS.
        """
        import re as _re
        findings: List[Dict[str, Any]] = []
        try:
            resp = self.session.get(url, timeout=10)
            html = resp.text or ""
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "scanners.js_analyzer._check_sri_missing", _swallowed)
            return findings

        # <script src="https://cdn...." > or <link href="https://cdn...." >
        # that do NOT have integrity=
        # BUG FIX: capture grubu '(https?://...' kapanmıyordu — negatif lookahead'in
        # ')' kapanışı yanlışlıkla grubu değil sadece lookahead'i kapatıyor, geriye
        # dengesiz parantez kalıyordu → re.compile her BAŞARILI yanıtta PatternError
        # fırlatıyordu (SRI + dependency-confusion kontrolleri HİÇ çalışmıyordu).
        # Düzeltme: netloc'tan sonra lookahead'i ')' ile kapat, ardından grup gövdesi
        # ve grup kapanışını ekle: (?!(?:NETLOC))[^"'>\s]+)
        cdn_pattern = _re.compile(
            r'<(?:script|link)[^>]+(?:src|href)=["\']?(https?://(?!(?:' + _re.escape(
                __import__('urllib.parse', fromlist=['urlparse']).urlparse(url).netloc
            ) + r'))[^"\'>\s]+)["\']?[^>]*>',
            _re.IGNORECASE | _re.DOTALL,
        )
        for match in cdn_pattern.finditer(html):
            tag = match.group(0)
            if 'integrity=' not in tag.lower():
                cdn_url = _re.search(r'(?:src|href)=["\']?(https?://[^"\'>\s]+)', tag, _re.I)
                if cdn_url:
                    findings.append({
                        "type": "Missing Subresource Integrity (SRI)",
                        "severity": "Medium",
                        "url": url,
                        "evidence": f"External resource without integrity attribute: {cdn_url.group(1)[:120]}",
                        "description": (
                            "External script/stylesheet loaded without SRI integrity hash. "
                            "If the CDN is compromised, attackers can inject malicious code."
                        ),
                    })
                    # NOT: bulgu zaten 'findings' listesine eklendi ve run() ile
                    # döndürülüp bridge run()'da add_result ediliyor. self.add YOK
                    # (JSAnalyzer BaseScanner değil) — eski self.add çağrısı her
                    # başarılı yanıtta AttributeError fırlatıyordu (regex bug'ı
                    # düzeltilince ortaya çıktı). Kaldırıldı.
                    if len(findings) >= 5:
                        break  # cap noise

        return findings

    # node_modules yolu (geliştirme paketi / kaynak haritası "sources") ve güçlü iç-paket
    # işaretli import'lar. Jenerik son-ekler (-lib/-utils/-sdk) public paketlerle
    # (aws-sdk, date-utils) çakışıp sahte bulgu üretiyordu → yalnız güçlü işaretler.
    _NODE_MODULES_RX = re.compile(r"node_modules/((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)", re.I)
    _INTERNAL_IMPORT_RX = re.compile(
        r"""(?:require|from)\s*\(?\s*['"]((?:@[a-z0-9_-]+/[a-z0-9_.-]+)|"""
        r"""(?:[a-z][a-z0-9_-]*-(?:internal|private|corp|company)))['"]""", re.I)
    _SOURCEMAP_RX = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
    _NPM_NAME_RX = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
    DEPCONF_MAX_PACKAGES = 20
    DEPCONF_MAX_JS = 8

    def _bundle_package_names(self, js_url: str, content: str) -> Set[str]:
        """Paket adları: bundle'daki node_modules yolları + iç-paket import'ları +
        (erişilebilirse) kaynak haritasının ``sources`` listesi."""
        names = {m.group(1) for m in self._NODE_MODULES_RX.finditer(content)}
        names |= {m.group(1) for m in self._INTERNAL_IMPORT_RX.finditer(content)}
        sm = self._SOURCEMAP_RX.search(content[-4000:])
        if sm and not sm.group(1).startswith("data:"):
            map_url = urljoin(js_url, sm.group(1))
            if urlparse(map_url).netloc == urlparse(js_url).netloc:
                try:
                    data = self.session.get(map_url, timeout=8).json()
                    for src in (data.get("sources") or [])[:5000] if isinstance(data, dict) else []:
                        m = self._NODE_MODULES_RX.search(str(src))
                        if m:
                            names.add(m.group(1))
                except Exception as exc:  # noqa: BLE001 — harita yok/bozuk
                    logger.debug(f"[JSAnalyzer] kaynak haritası okunamadı {map_url}: {exc!r}")
        return {n.lower() for n in names if self._NPM_NAME_RX.match(n.lower())
                and not n.startswith((".", "_"))}

    def _npm_status(self, name: str) -> Optional[int]:
        try:
            return int(self.session.get(f"https://registry.npmjs.org/{name.replace('/', '%2f')}",
                                        timeout=8).status_code)
        except Exception as exc:  # noqa: BLE001 — registry erişilemezse karar yok
            logger.debug(f"[JSAnalyzer] npm sorgusu başarısız {name}: {exc!r}")
            return None

    def _npm_scope_public(self, scope: str) -> Optional[bool]:
        """Kapsamda (``@org``) public paket var mı → kapsam bir npm kuruluşuna ait."""
        try:
            r = self.session.get("https://registry.npmjs.org/-/v1/search",
                                 params={"text": f"scope:{scope.lstrip('@')}", "size": 1}, timeout=8)
            return int((r.json() or {}).get("total", 0)) > 0 if r.status_code == 200 else None
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[JSAnalyzer] npm kapsam sorgusu başarısız {scope}: {exc!r}")
            return None

    def _check_dependency_confusion(self, url: str) -> List[Dict[str, Any]]:
        """Dependency confusion: bundle'dan sızan paket adı public npm'de YOKSA (404)
        derleme ortamı public kayda düşerse saldırganın aynı adla yayınladığı paket
        kurulabilir (geliştirici/CI makinesinde kod çalıştırma).

        Eski sürüm kapsamlı (@org/x) paketlerde ad karşılaştırması hiç tutmuyordu ve
        her kapsamlı 404'ü "ele geçirilebilir" sayıyordu; oysa @org kapsamına yalnız
        o npm kuruluşu yayın yapabilir. Kapsam public pakete sahipse (kuruluş var)
        rapor edilmez; public paketler (200) hiç rapor edilmez."""
        findings: List[Dict[str, Any]] = []
        origin: Dict[str, str] = {}
        for js_url in list(self._visited_js)[: self.DEPCONF_MAX_JS]:
            try:
                content = self.session.get(js_url, timeout=8).text or ""
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "scanners.js_analyzer._check_dependency_confusion", _swallowed)
                continue
            for name in self._bundle_package_names(js_url, content):
                origin.setdefault(name, js_url)
        scope_cache: Dict[str, Optional[bool]] = {}
        for name in sorted(origin)[: self.DEPCONF_MAX_PACKAGES]:
            if self._npm_status(name) != 404:
                continue                     # public (ya da registry yanıt vermedi)
            if name.startswith("@"):
                scope = name.split("/", 1)[0]
                if scope not in scope_cache:
                    scope_cache[scope] = self._npm_scope_public(scope)
                if scope_cache[scope] is not False:
                    continue                 # kapsam bir kuruluşa ait / bilinmiyor
                detail = (f"'{scope}' kapsamında public npm paketi yok — kapsam adı npm'de "
                          "sahipsiz olabilir; saldırgan kuruluşu açıp bu adla paket yayınlayabilir")
            else:
                detail = "kapsamsız ad public npm'de kayıtlı değil — herkes bu adla paket yayınlayabilir"
            findings.append({
                "type": "Dependency Confusion — Private Package Name Unclaimed on npm",
                "severity": "Medium",
                "confidence": "medium",
                "needs_manual_verification": True,
                "url": origin[name],
                "param": name,
                "evidence": f"'{name}' sitenin JS paketinde/kaynak haritasında geçiyor; npm 404. {detail}",
                "description": (
                    f"İç paket '{name}' public npm'de yok. Derleme ortamı (CI, geliştirici) "
                    "paketleri public kayıttan da çözüyorsa saldırganın yayınlayacağı daha "
                    "yüksek sürüm kurulur. Paketin özel kayıttan (.npmrc kapsam eşlemesi) "
                    "çözüldüğünü doğrulayın ya da adı npm'de sahiplenin."),
            })
        return findings

    # ------------------------------------------------------------------
    def _collect_js_urls(self, base_url: str) -> Set[str]:
        """
        Collects JS file URLs from:
        1. HTML source of the base page
        2. Already crawled endpoints in self.results
        3. Common JS paths probed directly
        """
        js_urls: Set[str] = set()

        # 1. Fetch base page and extract <script src="...">
        try:
            resp = self.session.get(base_url, timeout=10)
            js_urls.update(self._extract_script_tags(resp.text, base_url))
        except Exception as e:
            logger.warning(f"[JSAnalyzer] Base page fetch failed: {e}")

        # 2. Endpoints from crawler results
        for ep in self.results.get("endpoints", []):
            if isinstance(ep, str) and any(ep.endswith(ext) for ext in _JS_EXTENSIONS):
                js_urls.add(ep if ep.startswith("http") else urljoin(base_url, ep))

        # 3. Common JS paths (genişletilmiş)
        common_js_paths = [
            "/main.js", "/app.js", "/bundle.js", "/chunk.js", "/index.js",
            "/static/js/main.js", "/assets/js/app.js", "/js/app.js",
            "/dist/main.js", "/build/static/js/main.chunk.js",
            "/webpack-runtime.js", "/vendor.js", "/common.js",
            "/runtime.js", "/polyfills.js", "/scripts.js",
            "/assets/index.js", "/dist/bundle.js", "/dist/app.js",
            "/static/bundle.js", "/public/bundle.js",
        ]
        for path in common_js_paths:
            candidate = urljoin(base_url, path)
            try:
                r = self.session.head(candidate, timeout=5, allow_redirects=True)
                if r.status_code == 200:
                    js_urls.add(candidate)
            except Exception as _fix_e:
                logger.debug(f"[scanners.js_analyzer] {type(_fix_e).__name__}: {_fix_e!r}")

        # 4. Webpack chunk discovery — numbered chunk files (0.chunk.js ... 20.chunk.js)
        parsed_base = urlparse(base_url)
        chunk_prefixes = [
            f"{parsed_base.scheme}://{parsed_base.netloc}/static/js/",
            f"{parsed_base.scheme}://{parsed_base.netloc}/assets/js/",
            f"{parsed_base.scheme}://{parsed_base.netloc}/dist/",
            f"{parsed_base.scheme}://{parsed_base.netloc}/build/static/js/",
        ]
        # Try numbered chunks in parallel
        def _probe_chunk(args):
            prefix, n = args
            for suffix in [f"{n}.chunk.js", f"chunk.{n}.js", f"{n}.js"]:
                url = prefix + suffix
                try:
                    r = self.session.head(url, timeout=4, allow_redirects=True)
                    if r.status_code == 200:
                        return url
                except Exception as _fix_e:
                    logger.debug(f"[scanners.js_analyzer] {type(_fix_e).__name__}: {_fix_e!r}")
            return None

        chunk_args = [(prefix, n) for prefix in chunk_prefixes for n in range(15)]
        with ContextThreadPoolExecutor(max_workers=10) as ex:
            for result in ex.map(_probe_chunk, chunk_args):
                if result:
                    js_urls.add(result)

        return js_urls

    def _extract_script_tags(self, html: str, base_url: str) -> Set[str]:
        urls: Set[str] = set()
        for match in re.finditer(r'<script[^>]+src=["\'](.*?)["\']', html, re.IGNORECASE):
            src = match.group(1).strip()
            if not src or src.startswith("data:"):
                continue
            full = src if src.startswith("http") else urljoin(base_url, src)
            if any(full.endswith(ext) for ext in _JS_EXTENSIONS) or ".js" in full:
                # Only same-origin or no scheme check
                if urlparse(full).netloc == urlparse(base_url).netloc or not urlparse(full).netloc:
                    urls.add(full)
        return urls

    # ------------------------------------------------------------------
    def _analyse_js_file(self, js_url: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        try:
            resp = self.session.get(js_url, timeout=15)
            if resp.status_code != 200:
                return findings
            content = resp.text
        except Exception as e:
            logger.warning(f"[JSAnalyzer] Could not fetch {js_url}: {e}")
            return findings

        file_size_kb = len(resp.content) / 1024

        # --- Base finding: JS file discovered ---
        findings.append({
            "type": "JS File Discovered",
            "severity": "Info",
            "url": js_url,
            "detail": f"Size: {file_size_kb:.1f} KB",
            "source": "js_analyzer",
        })

        # --- Extract API endpoints (3 yöntem) ---
        endpoints: Set[str] = set()
        # 1. API keyword path'leri
        for m in _RE_PATHS.finditer(content):
            endpoints.add(m.group(1).strip())
        # 2. Genel path pattern'ları
        for m in _RE_GENERIC_PATHS.finditer(content):
            p = m.group(1).strip()
            if len(p) > 4 and p not in endpoints:
                endpoints.add(p)
        # 3. fetch/axios/XHR URL'leri — en değerli kaynak
        for m in _RE_FETCH_URLS.finditer(content):
            ep = m.group(1).strip()
            if ep and len(ep) > 3:
                endpoints.add(ep)
        # 4. `${host}/rest/…?q=${x}` şablon dizgileri (SPA paketleri)
        for m in _RE_TEMPLATE_API.finditer(content):
            endpoints.add(_RE_TEMPLATE_EXPR.sub("1", m.group(1)))
        # 5. `./redirect?to=…` göreli, sorgulu bağlantılar
        for m in _RE_RELATIVE_QUERY.finditer(content):
            endpoints.add("/" + m.group(1))
        # 6. İstemci rotası + queryParams (SPA DOM kaynakları: /#/search?q=)
        endpoints.update(client_route_urls(content))
        # 7. Servis-alanı birleştirmeli API çağrıları (+ HTTP yöntemi)
        methods: Dict[str, Set[str]] = {}
        for method, path in service_api_calls(content):
            endpoints.add(path)
            methods.setdefault(path, set()).add(method)

        for ep in endpoints:
            findings.append({
                "type": "JS Endpoint Discovered",
                # KEŞİF verisi — tek başına bir zafiyet DEĞİL (saldırı yüzeyi bilgisi).
                # "Low" olarak işaretlemek yüzlerce keşif kaydını zafiyet sayısına
                # şişiriyordu; "JS File Discovered" zaten Info. Tutarlılık + doğruluk
                # için Info: raporda görünür ama vuln sayısına/CI gate'e girmez.
                "severity": "Info",
                "url": js_url,
                "parameter": ep,
                "detail": f"Endpoint extracted from JS: {ep}",
                "source": "js_analyzer",
                **({"methods": sorted(methods[ep])} if ep in methods else {}),
            })

        # --- Detect hardcoded secrets ---
        secret_count = 0
        for secret_type, pattern in _SECRET_PATTERNS:
            for m in pattern.finditer(content):
                value = m.group(1) if m.lastindex else m.group(0)
                # Shannon entropy kontrolü — düşük entropi = placeholder (false positive)
                if len(value) > 8:
                    unique = len(set(value))
                    if unique < 4:  # "AAAAAAAAAAAAAAAA" gibi placeholder -> atla
                        continue
                _cls = classify_client_secret(secret_type, value)
                if _cls is None:
                    continue  # yapısal olarak JWT değil → FP, raporlama
                redacted = redact_secret(value)
                _sev, _locked = _cls["severity"], _cls["locked"]
                _evidence: Dict[str, Any] = {
                    "redacted_value": redacted,
                    "location": js_url,
                    "match": f"Pattern '{secret_type}' matched in JS bundle",
                    **_cls["evidence"],
                }
                findings.append({
                    "type": secret_finding_type(secret_type),
                    "severity": _sev,
                    "url": js_url,
                    "parameter": secret_type,
                    "detail": f"Potential {secret_type} in JS. Value (redacted): {redacted}",
                    "proof": f"Pattern matched in {js_url}",
                    "evidence": _evidence,
                    "severity_locked": _locked,
                    "source": "js_analyzer",
                })
                secret_count += 1

        # --- JS kütüphane sürüm parmak izi (Faz 0 → CVE korelasyonu) ---
        findings.extend(self._detect_js_libraries(js_url, content))

        # --- Source Map analizi ---
        source_map_findings = self._analyse_source_map(js_url, content)
        findings.extend(source_map_findings)

        logger.info(
            f"[JSAnalyzer] {js_url} -> {len(endpoints)} endpoints, "
            f"{secret_count} secrets, {len(source_map_findings)} sourcemap"
        )
        return findings

    def _detect_js_libraries(self, js_url: str, content: str) -> List[Dict[str, Any]]:
        """
        Fingerprint client-side library *versions* (jQuery/Bootstrap/Angular/
        Vue/React/lodash/moment) and feed them into the unified inventory
        (``results["detected_products"]``) so the CVE engine can match e.g.
        jQuery 1.12.4 → known XSS/prototype-pollution CVEs. Detection only —
        severity Info; the CVE phase decides whether a version is vulnerable.
        """
        out: List[Dict[str, Any]] = []
        acc = (self.results.setdefault("detected_products", [])
               if isinstance(self.results, dict) else None)
        for rx, lib in _JS_LIB_SIGNATURES:
            m = rx.search(content or "")
            if not m:
                continue
            version = m.group(1)
            key = (lib.lower(), version)
            if key in self._seen_libs:
                continue
            self._seen_libs.add(key)
            prod = DetectedProduct(
                name=lib, category=CAT_JS_LIBRARY, version=version, source="js",
                confidence=0.8, evidence=f"{lib} {version} @ {js_url}"[:200])
            if isinstance(acc, list):
                acc.append(prod.to_dict())
            out.append({
                "type": "JS Library Detected",
                "severity": "Info",
                "url": js_url,
                "parameter": lib,
                "detail": f"{lib} {version} detected (CPE: {prod.cpe or 'n/a'})",
                "evidence": {"library": lib, "version": version,
                             "cpe": prod.cpe, "location": js_url},
                "source": "js_analyzer",
            })
        return out

    def _analyse_source_map(self, js_url: str, content: str) -> List[Dict[str, Any]]:
        """
        JS dosyasında kaynak haritası referansı varsa indirir ve
        açıkta kalan kaynak dosya yollarını raporlar.
        """
        findings: List[Dict[str, Any]] = []
        m = _RE_SOURCEMAP.search(content)
        if not m:
            return findings
        map_ref = m.group(1).strip()
        # Data URI source map (inline) — atla
        if map_ref.startswith("data:"):
            return findings
        # Tam URL veya relatif yol
        map_url = map_ref if map_ref.startswith("http") else urljoin(js_url, map_ref)
        try:
            r = self.session.get(map_url, timeout=10)
            if r.status_code != 200:
                return findings
            map_data = r.json()
            sources: List[str] = map_data.get("sources", [])
            # webpack:// veya webpack-internal:// kaynak dosya yolları filtrele
            interesting = [
                s for s in sources
                if s and not s.startswith("webpack://") and not "node_modules" in s
            ]
            if sources:
                severity = "High" if interesting else "Medium"
                findings.append({
                    "type": "JS Source Map Exposed",
                    "severity": severity,
                    "url": map_url,
                    "detail": (
                        f"Source map erişilebilir — {len(sources)} kaynak dosya açığa çıkıyor. "
                        f"Saldırgan orijinal kaynak koduna ulaşabilir."
                    ),
                    "evidence": {
                        "map_url": map_url,
                        "total_sources": len(sources),
                        "interesting_sources": interesting[:20],
                    },
                    "source": "js_analyzer",
                })
                logger.warning(f"[JSAnalyzer] Source map açığa çıkmış: {map_url} ({len(sources)} kaynak)")
        except Exception as e:
            logger.debug(f"[JSAnalyzer] Source map analiz hatası {map_url}: {e}")
        return findings


# ---------------------------------------------------------------------------
# Sensitive file classifier (used by flow_runner for FFUF results)
# ---------------------------------------------------------------------------

def classify_discovered_file(url: str, status_code: int = 200) -> Optional[Dict[str, Any]]:
    """
    Given a URL discovered by FFUF/Feroxbuster, classify it by extension
    and return a finding dict if it's sensitive, else None.

    [Fix-7] DURUM-FARKINDA: bir dosya yalnızca 2xx ile DÖNDÜĞÜNDE "exposed"dır.
    403/401/404/5xx → erişilemez, "Sensitive File Exposed" DEĞİL. circlecoffee'de
    265 ffuf yolu 403 (catch-all WAF) iken her biri ".bak/.config/.json…
    Sensitive File Exposed" diye etiketlenip raporu ~90 sahte "açık hassas dosya"
    ile dolduruyordu. Artık 2xx-dışı durumlar None döner → arayan onları düz
    "keşfedilen yol" (Info) olarak kaydeder, "açık" iddiası YOK.
    """
    try:
        _sc = int(status_code)
    except (TypeError, ValueError):
        _sc = 0
    # Yalnız gerçekten erişilebilir (2xx/206) yanıtlar "exposed" sayılır.
    if not (200 <= _sc < 300):
        return None
    path = urlparse(url).path
    for ext, sev in SENSITIVE_EXTENSIONS.items():
        if path.endswith(ext):
            return {
                "type": f"Sensitive File Exposed: {ext}",
                "severity": sev,
                "url": url,
                "detail": f"Sensitive file accessible at {url} (HTTP {status_code})",
                "source": "file_discovery",
            }
    return None


# ---------------------------------------------------------------------------
# Bridge function
# ---------------------------------------------------------------------------

def run(url: str, session=None, results: Dict = None, debug: bool = False, **kwargs) -> None:
    analyzer = JSAnalyzer(session=session, results=results or {}, debug=debug)
    findings = analyzer.run(url)
    for f in findings:
        add_result("js", f)
        # High severity secrets also go to offensive bucket
        if f.get("severity") in ("High", "Critical"):
            add_result("offensive", f)
