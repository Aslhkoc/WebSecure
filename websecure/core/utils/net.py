import ipaddress
import json
import logging
from http.server import BaseHTTPRequestHandler
import re as _re
from collections import Counter as _Counter
from urllib.parse import parse_qsl, urlparse, urlunparse
from typing import Dict, Any, List, Optional, Tuple

_logger = logging.getLogger(__name__)


def injection_point(url: Any) -> str:
    """Enjeksiyon noktası kimliği: şema+host+yol + parametre ADLARI (değerler hariç).

    ``/dl?file=../../etc/passwd`` ile ``/dl?file=/etc/passwd%00`` aynı noktadır —
    payload URL'ye gömülü gelen bulguların tekilleştirmesi bu kimlik üzerinden yapılır
    (BaseScanner slot sınırı + rapor-seviyesi tekilleştirme).
    """
    try:
        pu = urlparse(str(url))
        names = sorted({k for k, _ in parse_qsl(pu.query, keep_blank_values=True)})
        path = pu.path.rstrip("/")
        return f"{pu.scheme}://{pu.netloc}{path}?{'&'.join(names)}" if names else f"{pu.scheme}://{pu.netloc}{path}"
    except (TypeError, ValueError):
        return str(url)


class JSONRequestHandler(BaseHTTPRequestHandler):
    """Gömülü JSON HTTP sunucuları için ortak taban (REST API + Web panosu).

    Tek kaynak: sessiz/debug log, JSON yanıt (CORS), JSON gövde okuma, CORS
    preflight. Alt sınıf yalnız log_label / cors_allow_headers ve rotaları verir.
    """

    log_label = "HTTP"
    cors_allow_headers = "Content-Type"

    def log_message(self, fmt: str, *args: Any) -> None:  # stdlib varsayılanı stderr'e basar
        _logger.debug(f"[{self.log_label}] {self.address_string()} {fmt % args}")

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        """Gövde yoksa {}; geçerli JSON nesnesi ise dict; bozuksa None."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _send_cors_preflight(self, status: int = 204) -> None:
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", self.cors_allow_headers)
        self.end_headers()

try:
    import requests
except ImportError:
    requests = None

# ========================== Constants ==========================
# hardened_session kaldırıldı — websecure.core.http:hardened_session() kullanılır

def silence_insecure_request_warnings() -> None:
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except (ImportError, AttributeError) as _fix_e:
        _logger.debug(f"[core.utils.net] {type(_fix_e).__name__}: {_fix_e!r}")

# ========================== URL & Scheme ==========================




# ========================== POC Generators ==========================

def allowed_http_methods(cfg: Optional[dict] = None, unauthenticated: bool = False) -> List[str]:
    """İzin verilen HTTP metotları.

    Kimliksiz modda (``unauthenticated=True``) yalnızca GÜVENLİ/idempotent metotlar
    döner (GET/HEAD/OPTIONS) — kimlik doğrulanmadan durum değiştiren POST/PUT/DELETE
    çağrıları atlanır. ``cfg`` ile override edilebilir:
    ``cfg['http']['idempotent_methods']`` / ``cfg['http']['allowed_methods']``.
    """
    idempotent = ["GET", "HEAD", "OPTIONS"]
    full = ["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE", "CONNECT"]
    if isinstance(cfg, dict):
        http_cfg = cfg.get("http") or {}
        if unauthenticated and isinstance(http_cfg.get("idempotent_methods"), list):
            return [str(m).upper() for m in http_cfg["idempotent_methods"]]
        if not unauthenticated and isinstance(http_cfg.get("allowed_methods"), list):
            return [str(m).upper() for m in http_cfg["allowed_methods"]]
    return idempotent if unauthenticated else full

def build_raw_http_request(method: str, url: str, headers: Dict[str, str], body: Optional[str] = None) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
        
    req = [f"{method} {path} HTTP/1.1"]
    req.append(f"Host: {parsed.netloc}")
    
    for k, v in headers.items():
        req.append(f"{k}: {v}")
        
    req.append("")
    if body:
        req.append(body)
        
    return "\r\n".join(req)

def build_response_head(status_code: int, headers: Dict[str, str], http_version: str = "HTTP/1.1", reason: str = "") -> str:
    res = [f"{http_version} {status_code} {reason}".rstrip()]
    for k, v in (headers or {}).items():
        res.append(f"{k}: {v}")
    return "\r\n".join(res) + "\r\n"

def normalize_url(url: str) -> str:
    p = urlparse(url)
    return urlunparse(p)


# Path segment that is a framework route TEMPLATE placeholder rather than a real
# path — Next.js/React Router dynamic segments: /[pagePath]/, /[id]/, /[...slug]/,
# Angular/Express :param style /:id/. These are never fetchable endpoints.
_TEMPLATE_SEG_RE = _re.compile(r'/(?:\[[^/\]]*\]|:[A-Za-z_][\w-]*)(?=/|$)')
# Yolda kalmış istemci şablon ifadesi: Angular/Vue {{href}}, JS `${x}` (ham ya da
# %-kodlu). Gerçek bir sunucu yolu bunları içermez; juice-shop'ta /{{href}} bir uç
# nokta sanılıp taranıyordu (O7b).
_TEMPLATE_EXPR_RE = _re.compile(r'\{\{|\}\}|\$\{|%7b%7b|%7d%7d|%24%7b', _re.I)


def is_junk_url(url: str) -> bool:
    """
    True if a discovered URL is almost certainly a CRAWLER ARTIFACT, not a real
    endpoint — so callers drop it before it pollutes the endpoint pool and wastes
    requests (especially costly over Tor). High-precision: only flags shapes that
    do not occur in legitimate URLs.

    Catches (seen in the wild on Next.js / GitBook SPAs, e.g. docs.kick.com):
      • route templates:   /[pagePath]/static/...  /:id/...
      • backslash junk:     ...2k\\\\  or %5c%5c%5c  (broken JS string escapes)
      • recursive urljoin:  …/static/chunks/static/chunks/app/static/chunks/…
                            (a segment repeated 3+ times, or a deep path whose
                             segments are mostly duplicates)
      • absurd depth/length (runaway recursion)
    """
    if not url or not isinstance(url, str):
        return True
    if len(url) > 2048:
        return True
    # Backslash never appears in a well-formed URL path (raw or %5c-encoded).
    if "\\" in url or "%5c" in url.lower():
        return True
    try:
        path = urlparse(url).path or ""
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.is_junk_url", _swallowed)
        return True
    if _TEMPLATE_SEG_RE.search(path) or _TEMPLATE_EXPR_RE.search(path):
        return True
    segs = [s for s in path.split("/") if s]
    if len(segs) > 25:
        return True
    if segs:
        counts = _Counter(segs)
        # A single path segment repeated 3+ times → recursion artifact
        # (real URLs effectively never repeat the same segment thrice).
        if any(c >= 3 for c in counts.values()):
            return True
        # Deep path that is mostly duplicate segments → urljoin recursion
        # (…/static/chunks/app/static/chunks/… : "static"×2, "chunks"×2).
        if len(segs) >= 5 and (len(segs) - len(counts)) >= 2:
            return True
    return False

# Real-time / streaming transport handshake paths (socket.io, Engine.IO, SockJS,
# webpack hot-module-reload). High-precision: these substrings do not occur in
# normal REST paths.
_STREAMING_PATH_RE = _re.compile(
    r'(?:^|/)(?:socket\.io|engine\.io|sockjs(?:-node)?|__webpack_hmr|webpack-hmr)(?:/|$)',
    _re.IGNORECASE,
)


def is_streaming_endpoint(url: str) -> bool:
    """
    True if *url* is a REAL-TIME / STREAMING transport endpoint (socket.io,
    Engine.IO, SockJS, webpack-HMR, or an Engine.IO long-poll handshake) — to be
    EXCLUDED from active injection/XSS fuzzing.

    Why: these endpoints hold the connection OPEN (long-poll / event-stream), so an
    injection probe just blocks for the full read timeout (~45s over Tor) and can
    NEVER reflect a payload — pure wasted effort with zero yield. They are NOT junk
    (they are real endpoints): the WebSocket fuzzer (scanners/ws_fuzz.py) discovers
    and tests them on its own, so dropping them here loses no coverage — it only
    keeps them out of the pointless injection path.

    High-precision: only definitive socket.io/Engine.IO/SockJS/HMR signatures match,
    so legitimate REST endpoints (e.g. /api/events, /stream) are never dropped.
    """
    if not url or not isinstance(url, str):
        return False
    try:
        p = urlparse(url)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.is_streaming_endpoint", _swallowed)
        return False
    path = (p.path or "").lower()
    query = (p.query or "").lower()
    if _STREAMING_PATH_RE.search(path):
        return True
    # Engine.IO / socket.io transport handshake query params (definitive).
    if "eio=" in query or "transport=polling" in query or "transport=websocket" in query:
        return True
    return False


# ========================== Missing Helpers for Crawler ==========================
def canonicalize_url(url: str) -> str:
    return normalize_url(url)

def same_origin(url_a: str, url_b: str) -> bool:
    try:
        if not url_a or not url_b: return False
        pa = urlparse(url_a)
        pb = urlparse(url_b)
        # Port handling: if None, infer from scheme
        pa_port = pa.port or (443 if pa.scheme == "https" else 80)
        pb_port = pb.port or (443 if pb.scheme == "https" else 80)
        return (pa.scheme, pa.hostname, pa_port) == (pb.scheme, pb.hostname, pb_port)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.same_origin", _swallowed)
        return False

# Bilinen çok-parçalı second-level domain'ler (eTLD+1 sezgiseli için).
# PSL'in tam kopyası değil; analytics/ads gibi third-party gürültüsünü
# elemeye ve meşru alt-domain'leri (api.site.co.il) korumaya yeter.
_MULTI_PART_SLD = frozenset({
    "co", "com", "org", "net", "gov", "edu", "ac", "mil", "gob",
    "or", "ne", "go", "in", "biz", "info",
})


def registrable_domain(host: str) -> str:
    """
    Bir host adından kayıt-edilebilir alan adını (eTLD+1) sezgisel olarak çıkarır.
    'www.ynet.co.il' -> 'ynet.co.il', 'analytics.google.com' -> 'google.com'.
    PSL kullanmaz; çok-parçalı ccTLD'ler için _MULTI_PART_SLD sezgisini kullanır.
    """
    host = (host or "").lower().strip().strip(".")
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    # 'example.co.il' / 'example.com.tr' gibi: son etiket 2 harf (ccTLD) ve
    # ondan önceki etiket bilinen bir SLD ise son 3 etiketi al.
    if len(labels[-1]) == 2 and labels[-2] in _MULTI_PART_SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# Genel DNS'te sahibi olamayan (RFC 2606/6761/8375 + yaygın iç ağ) son ekler.
NON_PUBLIC_SUFFIXES = (
    ".localhost", ".local", ".localdomain", ".internal", ".lan", ".home.arpa",
    ".test", ".example", ".invalid",
)


def is_public_dns_name(host: str) -> bool:
    """Host, genel DNS'te kayıtlı olabilecek bir alan adı mı?

    IP literal, localhost, tek-etiketli ve ayrılmış-TLD host'lar için addan
    türetilen keşif (subdomain enum, crt.sh, takeover, kova adı tahmini,
    SPF/DMARC/DKIM) anlamsızdır ve boşuna çalışır ya da FP üretir:
    ``127.0.0.1`` → ``127.s3.amazonaws.com`` başkasına ait kovayı hedefe bağlar.
    Tüm ad-türevli keşif adımlarının TEK kapısı.
    """
    h = (host or "").strip().strip("[]").rstrip(".").lower()
    if "." not in h:
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return not h.endswith(NON_PUBLIC_SUFFIXES)


def same_site(url_a: str, url_b: str) -> bool:
    """
    İki URL'in aynı kayıt-edilebilir alan adına (site) ait olup olmadığını döner.
    Crawl/fuzz kapsamını hedef siteye sınırlamak için kullanılır; üçüncü-parti
    analytics/ads/tracking host'larını (analytics.google.com, doubleclick vb.)
    keşif havuzunun dışında tutar. same_origin'den daha gevşektir: alt-domain'lere
    (api.site.com) izin verir.
    """
    try:
        ha = urlparse(url_a).hostname or ""
        hb = urlparse(url_b).hostname or ""
        if not ha or not hb:
            return False
        rd_a = registrable_domain(ha)
        return bool(rd_a) and rd_a == registrable_domain(hb)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.same_site", _swallowed)
        return False


# Siteye ÖZEL backend host'ları: barındırma/BaaS platformlarında her müşteriye ayrılan
# proje/uygulama alt alanı (abc.supabase.co, myapp.firebaseio.com, <id>.execute-api...).
# Hedef sitenin formu verisini buraya gönderiyorsa bu, site sahibinin kendi projesidir
# ve hedef için alınan test izni onu kapsar. ORTAK üçüncü-taraf API'ler (api.stripe.com,
# *.googleapis.com, recaptcha, cloud.appwrite.io, hooks.slack.com...) BURADA YOK — onlar
# başkasının altyapısıdır ve hiçbir zaman otomatik kapsama girmez.
_TENANT_BACKEND_PATTERNS = tuple(_re.compile(p) for p in (
    r"^[a-z0-9]{20}\.supabase\.co$",                          # Supabase proje ref'i
    r"^[a-z0-9-]+\.firebaseio\.com$",                         # Firebase RTDB
    r"^[a-z0-9-]+\.[a-z0-9-]+\.firebasedatabase\.app$",       # Firebase RTDB (bölgesel)
    r"^[a-z0-9-]+\.(?:firebaseapp\.com|web\.app)$",           # Firebase Hosting
    r"^[a-z0-9]+-[a-z0-9-]+\.cloudfunctions\.net$",            # GCP Cloud Functions
    r"^[a-z0-9-]+\.a\.run\.app$",                              # GCP Cloud Run
    r"^[a-z0-9]+\.(?:execute-api|appsync-api)\.[a-z0-9-]+\.amazonaws\.com$",  # AWS API GW/AppSync
    r"^[a-z0-9]+\.lambda-url\.[a-z0-9-]+\.on\.aws$",           # AWS Lambda URL
    r"^[a-z0-9-]+\.(?:herokuapp\.com|vercel\.app|netlify\.app|onrender\.com|fly\.dev"
    r"|pages\.dev|azurewebsites\.net|up\.railway\.app|hasura\.app|convex\.cloud)$",
    r"^[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$",                  # Cloudflare Workers
))


def is_tenant_backend_host(url: str) -> bool:
    """URL'in host'u bir platformda siteye ÖZEL ayrılmış backend alt alanı mı?

    Yalnız "hedefin formu verisini buraya gönderiyor" bağlamında kullanılır: o
    zaman host site sahibinin kendi projesidir. Ortak üçüncü-taraf API'ler asla
    eşleşmez (bkz. ``_TENANT_BACKEND_PATTERNS``)."""
    try:
        host = (urlparse(url).hostname or "").rstrip(".").lower()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.is_tenant_backend_host", _swallowed)
        return False
    return bool(host) and any(p.match(host) for p in _TENANT_BACKEND_PATTERNS)


def host_matches(url: str, patterns) -> bool:
    """URL'in host'u kullanıcının yetki verdiği kalıplardan birine uyuyor mu?

    Kalıp tam host adıdır (``api.ornek.com``) ya da ``*.sonek`` (yalnız alt
    alan adları; sonekin kendisi değil). Platformda siteye özel backend'ler
    (``is_tenant_backend_host``) zaten otomatik tanınır; bu liste, otomatik
    tanınmayan ama yazılı yetki verilen kendi host'lar içindir."""
    try:
        host = (urlparse(url).hostname or "").rstrip(".").lower()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.host_matches", _swallowed)
        return False
    if not host:
        return False
    for pat in patterns or ():
        p = str(pat or "").strip().rstrip(".").lower()
        if not p:
            continue
        if p.startswith("*."):
            if host.endswith(p[1:]):
                return True
        elif host == p:
            return True
    return False


_STATIC_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".map", ".woff", ".woff2", ".ttf", ".eot",
    ".otf", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico",
    ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".wasm", ".zip", ".tar", ".gz",
)
_STATIC_PATH_MARKERS = (
    "/_next/static/", "/static/chunks/", "/static/media/", "/static/js/",
    "/static/css/", "/assets/", "/dist/", "/build/static/",
)


def is_static_asset(url: str) -> bool:
    """Statik varlık mı (enjeksiyon/DOM hedefi DEĞİL)? TEK kaynak.

    .js/.css/medya dosyaları ve paketleyici çıktı dizinleri (Next.js chunk'ları,
    /assets/, /dist/) uygulama kodu çalıştırmaz: onlara payload göndermek hem boşa
    istek (circlecoffee: chunk .js'lere 127 XML POST'u) hem sahte DOM XSS üretir.
    """
    try:
        path = (urlparse(str(url or "")).path or "").lower()
    except ValueError:
        return False
    return path.endswith(_STATIC_EXTS) or any(m in path for m in _STATIC_PATH_MARKERS)


# Çerçeve/CDN görüntü optimize edicileri: parametreleri (url/w/q, href) uygulama
# kodu değil çerçeve okur ve doğrular; tek anlamlı saldırı sınıfı SSRF'tir.
_MEDIA_PROXY_PATHS = ("/_next/image", "/_vercel/image", "/_image")
_MEDIA_PROXY_PREFIXES = ("/_ipx/", "/cdn-cgi/image/")


def is_framework_media_proxy(url: str) -> bool:
    """Çerçeve görüntü proxy'si mi (Next.js/Vercel/Astro/Nuxt IPX/Cloudflare)?

    SQLi/NoSQLi/CMDi/LFI/XSS/açık yönlendirme yükleri bu uçlarda hiçbir uygulama
    koduna ulaşmaz (circlecoffee 2026-12-13: isteklerin %28'i — ~5.400 — `/_next/
    image?url=`'e gitti). SSRF ve OAST yolları bu uçları korur."""
    try:
        path = (urlparse(str(url or "")).path or "").lower().rstrip("/")
    except ValueError:
        return False
    return path in _MEDIA_PROXY_PATHS or any(
        (path + "/").startswith(p) for p in _MEDIA_PROXY_PREFIXES)


# Uygulamanın okumadığı, çerçevenin önbellek anahtarı olarak eklediği sorgu
# parametreleri. Next.js App Router her RSC ön-yüklemesine `_rsc=<hash>` ekler;
# sunucu yanıtı `RSC: 1` başlığına göre seçer, parametre değeri hiçbir koda ulaşmaz.
_INERT_QUERY_PARAMS = frozenset({"_rsc"})


def strip_inert_params(url: str) -> str:
    """URL'den uygulamaya ulaşmayan çerçeve parametrelerini çıkar.

    Bu parametreler enjeksiyon noktası değildir: circlecoffee taramasında 12.467
    isteğin 5.823'ü (sqli/nosqli/lfi/cmdi/xss…) `_rsc`'ye payload gönderdi ve aynı
    sayfa farklı `_rsc` değerleriyle havuzda çoğalıyordu.
    """
    try:
        p = urlparse(url)
    except ValueError:
        return url
    if not p.query:
        return url
    pairs = parse_qsl(p.query, keep_blank_values=True)
    kept = [(k, v) for k, v in pairs if k not in _INERT_QUERY_PARAMS]
    if len(kept) == len(pairs):
        return url
    from urllib.parse import urlencode
    return urlunparse(p._replace(query=urlencode(kept)))


def validate_url(url: str) -> Tuple[bool, Optional[str], Optional[str]]:
    try:
        p = urlparse(url)
        if p.scheme and p.netloc:
            return True, url, p.scheme
        return False, None, None
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.validate_url", _swallowed)
        return False, None, None


# ---------------------------------------------------------------------------
# DNS-over-HTTPS (tek kaynak) + Tor'da sızdırmayan DNS
# ---------------------------------------------------------------------------
# Taramanın kendi oturumu (ya da süreç-geneli Tor yamasının altındaki requests)
# kullanılır → Tor modunda DNS de Tor'dan geçer. dig/nslookup alt süreci, dnspython
# ve socket.gethostbyname Tor yamasını atlayıp adı internet sağlayıcısına
# sızdırırdı. Platformdan/dil ayarından bağımsızdır ve NXDOMAIN'i "sorgu
# başarısız"dan ayırabilir.
_DOH_RESOLVERS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
_DNS_NOERROR, _DNS_NXDOMAIN = 0, 3
_DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "TXT": 16, "AAAA": 28}
_TXT_CHUNK_RX = _re.compile(r'"((?:[^"\\]|\\.)*)"')


def doh_records(session: Any, name: str, rtype: str) -> Optional[List[str]]:
    """``name`` için ``rtype`` (A / AAAA / NS / CNAME / TXT) kayıt verileri.

    ``[]``  → kesin "kayıt yok" (NOERROR boş yanıt / NXDOMAIN).
    ``None`` → belirsiz (ağ/çözücü hatası); çağıran bu durumda bulgu ÜRETMEMELİ —
    aksi halde ağ kesintisi "Missing SPF" gibi sahte bulguya dönüşür.
    ``session`` None ise ``requests`` modülü (Tor yaması altında yine Tor'dan).
    """
    type_code = _DNS_TYPES[rtype]
    data = _doh_query(session, name, rtype)
    if data is None:
        return None
    if data.get("Status") == _DNS_NXDOMAIN:
        return []
    values = [str(a.get("data", "")) for a in (data.get("Answer") or [])
              if isinstance(a, dict) and a.get("type") == type_code]
    if rtype == "TXT":   # uzun TXT birden çok tırnaklı parçaya bölünür: "v=spf1 ..." " -all"
        return ["".join(_TXT_CHUNK_RX.findall(v)) or v for v in values]
    return [v.rstrip(".") for v in values]


def _doh_query(session: Any, name: str, rtype: str) -> Optional[Dict[str, Any]]:
    """İlk KESİN DoH yanıtı (NOERROR ya da NXDOMAIN JSON'u); hepsi belirsizse None."""
    if session is None:
        try:
            import requests as session  # type: ignore[no-redef]
        except ImportError:
            return None
    for resolver in _DOH_RESOLVERS:
        try:
            r = session.get(resolver, params={"name": name, "type": rtype},
                            headers={"Accept": "application/dns-json"}, timeout=8)
            data = json.loads(r.text) if r.status_code == 200 else None
        except Exception as exc:
            _logger.debug(f"[DoH] {resolver} ({rtype} {name}): {type(exc).__name__}")
            continue
        if isinstance(data, dict) and data.get("Status") in (_DNS_NOERROR, _DNS_NXDOMAIN):
            return data
    return None


def doh_nxdomain(session: Any, name: str) -> Optional[bool]:
    """Ad DNS'te HİÇ yok mu (NXDOMAIN)? True = yok, False = var (kayıt olmasa da),
    None = belirsiz. "Kayıt yok" (NOERROR boş) ile "alan yok" ayrımı burada önemli:
    süresi dolmuş alan adı = NXDOMAIN."""
    data = _doh_query(session, name, "NS")
    return None if data is None else data.get("Status") == _DNS_NXDOMAIN


def tor_dns_active() -> bool:
    """Süreç-geneli Tor yönlendirmesi açık mı (açıksa yerel DNS/alt süreç DNS'i YASAK)."""
    try:
        from websecure.core.egress import is_global_tor_socket_active
        return is_global_tor_socket_active()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.utils.net.tor_dns_active", _swallowed)
        return False
