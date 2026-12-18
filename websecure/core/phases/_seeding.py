"""Parametreli endpoint tohumlama (teknoloji şablonları) ve saldırı-yüzeyi önceliklendirme/dedup.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import re
from typing import Dict
from typing import List
from typing import Optional
from urllib.parse import parse_qsl
from urllib.parse import urlparse
from websecure.core.reporting import add_result
from websecure.core.phases._common import (
    _ctx_endpoints,
    _ctx_forms,
    _logger,
    _merge_endpoints,
    _results_dict,
)


# ---------------------------------------------------------------------------
# Universal Endpoint Seeder
# Covers ALL major web frameworks, CMS systems, REST/GraphQL APIs worldwide.
# Technology-specific paths are selected dynamically based on detected stack.
# ---------------------------------------------------------------------------

# -- Generic (works on any web app) ------------------------------------------
_GENERIC_PARAM_TEMPLATES: List[str] = [
    # Root-level search / query params — ubiquitous SQLi/XSS surface
    "/?q={val}",
    "/?s={val}",
    "/?search={val}",
    "/?query={val}",
    "/?keyword={val}",
    "/?term={val}",
    "/?text={val}",
    # ID-based object access — ubiquitous IDOR/SQLi surface
    "/?id=1",
    "/?id=2",
    "/?pid=1",
    "/?uid=1",
    "/?user_id=1",
    "/?product_id=1",
    "/?item_id=1",
    "/?record_id=1",
    "/?object_id=1",
    # Pagination / ordering — SQLi surface
    "/?page=1",
    "/?page=1&per_page=10",
    "/?offset=0&limit=10",
    "/?sort=id&order=asc",
    "/?start=0&count=10",
    # Category / filter — SQLi/XSS surface
    "/?category=1",
    "/?cat=1",
    "/?type=1",
    "/?filter={val}",
    "/?tag={val}",
    # Redirect / return URL — Open Redirect surface
    "/login?redirect=/",
    "/login?next=/",
    "/login?return=/",
    "/login?return_to=/",
    "/logout?redirect=/",
    "/logout?next=/",
    "/signin?redirect=/",
    "/auth/login?next=/",
    "/redirect?url=/",
    "/go?url=/",
    "/out?url=/",
    "/link?url=/",
    "/jump?url=/",
    "/?url=/",
    "/?next=/",
    # File / resource — Path traversal / LFI surface
    "/download?file=test",
    "/download?filename=test.txt",
    "/file?name=test.txt",
    "/file?path=test",
    "/image?src=test.jpg",
    "/img?url=test.jpg",
    "/view?page=index",
    "/include?file=index",
    "/load?template=main",
    "/render?view=index",
    # Language / locale — sometimes XSS
    "/?lang=en",
    "/?locale=en",
    "/?language=en",
    # Callback / JSONP — XSS surface
    "/?callback={val}",
    "/?jsonp={val}",
    # Debug / format toggles
    "/?debug=1",
    "/?format=json",
    "/?output=json",
    "/?_format=json",
]

# -- REST API (version-agnostic) ----------------------------------------------
_REST_API_TEMPLATES: List[str] = [
    # Core CRUD resources — IDOR/SQLi/Mass Assignment surface
    "/api/users?id=1",
    "/api/users/1",
    "/api/user?id=1",
    "/api/products?id=1",
    "/api/products/1",
    "/api/product?id=1",
    "/api/items?id=1",
    "/api/items/1",
    "/api/orders?id=1",
    "/api/orders/1",
    "/api/posts?id=1",
    "/api/posts/1",
    "/api/comments?id=1",
    "/api/categories?id=1",
    "/api/search?q={val}",
    "/api/search?query={val}",
    # Versioned APIs
    "/api/v1/users?id=1",
    "/api/v1/users/1",
    "/api/v1/products?id=1",
    "/api/v1/search?q={val}",
    "/api/v2/users?id=1",
    "/api/v2/users/1",
    "/api/v2/products?id=1",
    "/api/v2/search?q={val}",
    "/api/v3/users?id=1",
    # Auth endpoints
    "/api/login",
    "/api/auth/login",
    "/api/auth/token",
    "/api/register",
    "/api/me",
    "/api/profile?id=1",
    # Admin / management
    "/api/admin/users?id=1",
    "/api/admin/dashboard",
    # Schema discovery
    "/api/swagger.json",
    "/api/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/api/docs",
]

# -- GraphQL ------------------------------------------------------------------
_GRAPHQL_TEMPLATES: List[str] = [
    "/graphql?query={val}",
    "/graphql/v1?query={val}",
    "/api/graphql?query={val}",
    "/gql?query={val}",
    "/query?query={val}",
]

# -- WordPress ----------------------------------------------------------------
_WORDPRESS_TEMPLATES: List[str] = [
    "/?p=1",
    "/?page_id=1",
    "/?cat=1",
    "/?tag={val}",
    "/?s={val}",
    "/?author=1",
    "/?attachment_id=1",
    "/wp-json/wp/v2/posts?id=1",
    "/wp-json/wp/v2/users",
    "/wp-json/wp/v2/pages?id=1",
    "/wp-json/wp/v2/media?id=1",
    "/?feed=rss2",
    "/xmlrpc.php",
    "/wp-login.php?redirect_to=/",
    "/wp-admin/admin-ajax.php?action=test",
]

# -- Laravel / PHP frameworks --------------------------------------------------
_LARAVEL_TEMPLATES: List[str] = [
    "/api/user?id=1",
    "/api/posts?id=1",
    "/api/products?id=1",
    "/api/orders?id=1",
    "/storage/app/public/test",
    "/telescope/requests",
    "/horizon/dashboard",
    "/nova/api/users?page=1",
]

# -- Django / Python frameworks ------------------------------------------------
_DJANGO_TEMPLATES: List[str] = [
    "/api/?format=json",
    "/api/users/?format=json",
    "/api/users/1/?format=json",
    "/api/products/?format=json",
    "/api/posts/?format=json",
    "/admin/",
    "/__debug__/",
    "/silk/requests/",
]

# -- Ruby on Rails -------------------------------------------------------------
_RAILS_TEMPLATES: List[str] = [
    "/users/1",
    "/users/1.json",
    "/products/1",
    "/products/1.json",
    "/posts/1",
    "/posts/1.json",
    "/orders/1",
    "/articles/1",
    "/comments/1",
    "/search?q={val}",
    "/rails/info/properties",
]

# -- ASP.NET / .NET Core -------------------------------------------------------
_ASPNET_TEMPLATES: List[str] = [
    "/api/values?id=1",
    "/api/product/1",
    "/api/user/1",
    "/api/order/1",
    "/swagger/index.html",
    "/healthz",
    "/health",
    "/.well-known/health",
    "/elmah.axd",
    "/trace.axd",
]

# -- Spring Boot / Java --------------------------------------------------------
_SPRING_TEMPLATES: List[str] = [
    "/api/v1/users?id=1",
    "/api/v1/products?id=1",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/mappings",
    "/actuator/beans",
    "/actuator/metrics",
    "/v2/api-docs",
    "/v3/api-docs",
    "/swagger-ui.html",
    "/swagger-ui/index.html",
]

# -- Node.js / Express ---------------------------------------------------------
_NODE_TEMPLATES: List[str] = [
    "/api/users?id=1",
    "/api/posts?id=1",
    "/api/products?id=1",
    "/graphql",
    "/socket.io/",
    "/.well-known/security.txt",
]

# -- Generic CMS / eCommerce ---------------------------------------------------
_CMS_TEMPLATES: List[str] = [
    # Magento
    "/index.php/catalog/product/view/id/1",
    "/rest/V1/products/1",
    # Drupal
    "/node/1",
    "/node/1?_format=json",
    "/user/1",
    "/jsonapi/node/article?filter[id]=1",
    # Joomla
    "/index.php?option=com_content&view=article&id=1",
    "/index.php?option=com_users&view=login&return={val}",
    # PrestaShop
    "/index.php?id_product=1&controller=product",
    "/api/products/1?ws_key=",
    # OpenCart
    "/index.php?route=product/product&product_id=1",
    "/index.php?route=account/login&redirect={val}",
    # Shopify apps
    "/products/test?variant=1",
    "/collections/all?sort_by=best-selling",
    # WooCommerce
    "/?product=test",
    "/?add-to-cart=1",
]

# Technology -> additional template list mapping
_TECH_TEMPLATE_MAP: Dict[str, List[str]] = {
    "wordpress":   _WORDPRESS_TEMPLATES,
    "drupal":      _CMS_TEMPLATES,
    "joomla":      _CMS_TEMPLATES,
    "laravel":     _LARAVEL_TEMPLATES,
    "php":         _LARAVEL_TEMPLATES,
    "django":      _DJANGO_TEMPLATES,
    "python":      _DJANGO_TEMPLATES,
    "rails":       _RAILS_TEMPLATES,
    "ruby":        _RAILS_TEMPLATES,
    "aspnet":      _ASPNET_TEMPLATES,
    "dotnet":      _ASPNET_TEMPLATES,
    "spring":      _SPRING_TEMPLATES,
    "java":        _SPRING_TEMPLATES,
    "node":        _NODE_TEMPLATES,
    "express":     _NODE_TEMPLATES,
    "graphql":     _GRAPHQL_TEMPLATES,
    "rest_api":    _REST_API_TEMPLATES,
    "magento":     _CMS_TEMPLATES,
    "prestashop":  _CMS_TEMPLATES,
    "opencart":    _CMS_TEMPLATES,
    "shopify":     _CMS_TEMPLATES,
}

_PARAM_CANARY = "wstest"


def _seed_parameterized_endpoints(ctx) -> None:
    """
    Universal endpoint seeder — works on any web application worldwide.

    Strategy:
    1. Always probe the generic parameter templates (search, id, redirect, file, etc.)
    2. Detect technology stack from ctx.technologies and add tech-specific paths
    3. Always add REST API paths (most modern apps have /api/...)
    4. Probe with HEAD then GET to minimize bandwidth
    5. Add all non-404 responses to ctx.results["endpoints"]

    This ensures XSS, SQLi, CMDI, Open Redirect, IDOR, Path Traversal scanners
    all receive real parameterized URLs to test — not just the base URL.
    """
    base_url = (getattr(ctx, "base_url", None)
                or getattr(ctx, "url", None)
                or getattr(ctx, "target", None) or "")
    if not base_url:
        return

    current_res = _results_dict(ctx)
    existing_eps = current_res.get("endpoints", [])
    param_eps = [u for u in existing_eps if "?" in u]

    # Only seed if we have fewer than 15 parameterized URLs
    if len(param_eps) >= 15:
        _logger.info(f"[seed] {len(param_eps)} parameterized endpoints already present — skip")
        return

    sess = getattr(ctx, "session", None)
    if sess is None:
        try:
            import requests as _r
            sess = _r.Session()
            sess.verify = False
            sess.headers["User-Agent"] = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
            )
        except ImportError:
            return

    from urllib.parse import urlparse as _up
    parsed = _up(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # Build template list: generic + tech-specific + REST API (always)
    techs = set(t.lower() for t in (getattr(ctx, "technologies", []) or []))
    templates: List[str] = list(_GENERIC_PARAM_TEMPLATES) + list(_REST_API_TEMPLATES)

    for tech, extra in _TECH_TEMPLATE_MAP.items():
        if tech in techs:
            _logger.info(f"[seed] Tech '{tech}' detected — adding {len(extra)} specific templates")
            templates.extend(extra)

    # Deduplicate templates
    templates = list(dict.fromkeys(templates))
    _logger.info(f"[seed] Probing {len(templates)} endpoint templates on {origin} ...")

    from concurrent.futures import ThreadPoolExecutor as _TPE, as_completed as _asc
    try:
        import urllib3 as _u3
        _u3.disable_warnings()
    except ImportError as exc:
        _logger.debug(f"[phases] urllib3 not available, warnings not suppressed: {exc!r}")

    _SKIP_CODES = {404, 405, 410, 501, 502, 503, 504}

    # CATCH-ALL FARKINDALIĞI (2026-12-06): parametreyi yok sayan bir yol (ör. kök
    # sayfa her sorguya aynı 200'ü döner) eskiden TÜM şablonları "var" sayıyordu →
    # tek bir yola ~37 sentetik /?q=,/?id=,… URL'si; bunlar sqli/lfi/ssti/ssrf'in
    # hedef bütçesini doldurup faz watchdog'larını aşırıyordu. Aynı yoldaki
    # şablonlar, o yola RASTGELE adlı bir parametreyle atılan KONTROL isteğiyle
    # karşılaştırılır: yanıt (durum + canary'siz gövde boyu) kontrolle AYNIYSA
    # parametrenin varlığına dair kanıt yoktur → yol başına en fazla
    # _SEED_UNCONFIRMED_PER_PATH tanesi (şablon sırasıyla, deterministik) tutulur.
    # Yanıtı farklı olanlar (gerçek parametre izi) sınırsız eklenir.
    _SEED_UNCONFIRMED_PER_PATH = 3

    def _fingerprint(resp) -> tuple:
        try:
            body = (resp.text or "").replace(_PARAM_CANARY, "")
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._seeding._fingerprint", _swallowed)
            body = ""
        return (int(getattr(resp, "status_code", 0) or 0), len(body))

    def _tpl_path(template: str) -> Optional[str]:
        return template.split("?", 1)[0] if "?" in template else None

    import secrets as _secrets
    from collections import Counter as _Counter
    _controls: Dict[str, tuple] = {}
    for _pth, _cnt in _Counter(_tpl_path(t) for t in templates).items():
        if not _pth or _cnt < 2:
            continue
        _ctl_url = f"{origin}{_pth}?wsctl{_secrets.token_hex(3)}={_PARAM_CANARY}"
        try:
            _controls[_pth] = _fingerprint(sess.get(_ctl_url, timeout=4, allow_redirects=True))
        except Exception as exc:
            _logger.debug(f"[seed] control probe failed for {_ctl_url}: {exc!r}")

    # YOL VARLIĞI (O7b, 2026-12-09): durum kodu tek başına kanıt DEĞİL. SPA her yola
    # kabuk sayfayı (200), Juice Shop /api/* ve /rest/* altına 500 "Unexpected path"
    # döner → eskiden tahmini /login, /signin, /download, /api/orders… "var" sayılıp
    # binlerce benzersiz yükle bombalanıyordu (boşa istek + hedefin belleği tükendi).
    # Projenin zorunlu varlık kapısı SoftNotFoundBaseline (dizin farkında) burada da.
    from websecure.core.fp_reducer import SoftNotFoundBaseline as _SNF
    _baseline = _SNF.for_target(sess, origin + "/")

    def _probe(template: str):
        """(full_url, unconfirmed) ya da None. unconfirmed=True → yanıt, rastgele
        parametreli kontrol isteğiyle aynı (catch-all; parametre kanıtı yok)."""
        path = (template
                .replace("{val}", _PARAM_CANARY)
                .replace("{id}", "1"))
        full_url = origin + path
        ctl = _controls.get(_tpl_path(template) or "")
        try:
            if ctl is not None or _baseline.may_mask(full_url):
                # Karşılaştırma gövde ister → doğrudan GET.
                r = sess.get(full_url, timeout=4, allow_redirects=True)
                if r.status_code in _SKIP_CODES or not _baseline.is_genuine_hit(r):
                    return None
                return full_url, (ctl is not None and _fingerprint(r) == ctl)
            # HEAD first (faster), fallback to GET
            try:
                r = sess.head(full_url, timeout=4, allow_redirects=True)
            except Exception as exc:
                _logger.debug(f"[seed] HEAD failed for {full_url}, falling back to GET: {exc!r}")
                r = sess.get(full_url, timeout=4, allow_redirects=True)
            if r.status_code not in _SKIP_CODES:
                return full_url, False
        except Exception as exc:
            _logger.debug(f"[seed] Probe failed for {full_url}: {exc!r}")
        return None

    new_eps: List[str] = []
    existing_set = set(existing_eps)
    _hits: Dict[int, tuple] = {}   # şablon sırası → (url, unconfirmed)

    with _TPE(max_workers=15) as pool:
        futs = {pool.submit(_probe, t): i for i, t in enumerate(templates)}
        try:
            for f in _asc(futs, timeout=45):
                result = f.result()
                if result:
                    _hits[futs[f]] = result
        except Exception as exc:
            _logger.debug(f"[seed] Probe phase timed out — partial results collected: {exc!r}")

    # Şablon sırasıyla (deterministik) topla; catch-all yolları kotala.
    _unconfirmed_per_path: Dict[str, int] = {}
    _dropped_catchall = 0
    for _i in sorted(_hits):
        _url, _unconfirmed = _hits[_i]
        if _url in existing_set or _url in new_eps:
            continue
        if _unconfirmed:
            _pk = _tpl_path(templates[_i]) or ""
            if _unconfirmed_per_path.get(_pk, 0) >= _SEED_UNCONFIRMED_PER_PATH:
                _dropped_catchall += 1
                continue
            _unconfirmed_per_path[_pk] = _unconfirmed_per_path.get(_pk, 0) + 1
        new_eps.append(_url)
    if _dropped_catchall:
        _logger.info("[seed] %d şablon elendi: yol parametreyi yok sayıyor (catch-all, "
                     "yanıt rastgele-parametreli kontrolle aynı)", _dropped_catchall)

    if new_eps:
        _logger.info(f"[seed] Added {len(new_eps)} endpoint(s) to offensive scan list")
        # Kilitli, sıra-koruyan ekleme: eskiden probe ÖNCESİ alınan anlık görüntü
        # (existing_set) 45sn sonra geri yazılıyordu → arada eşzamanlı fazların
        # eklediği uçlar SİLİNİYORDU (lost update).
        _merge_endpoints(current_res, new_eps)
        add_result("meta", {
            "stage": "endpoint_seeding",
            "new_endpoints": len(new_eps),
            "tech_templates_used": sorted(techs & set(_TECH_TEMPLATE_MAP)),
            "sample": new_eps[:8],
        })
    else:
        _logger.info("[seed] No additional endpoints found via probing")


def _ep_signature(u: str) -> tuple:
    """Saldırı-yüzeyi imzası: (host, sayısal-segmentleri normalize edilmiş path,
    param-İSİM seti). WordPress/WooCommerce'te `?add_to_wishlist=<id>&_wpnonce=<n>`
    linki her ürün/kategori/sayfalama varyantında tekrarlanır; farklı id/nonce
    farklı string olduğundan birebir set() dedup AYNI handler'ı binlerce ayrı hedef
    sayar (neuneon: 6207 wishlist URL'i, 2385 hedef, ~5 saat). İmza enjeksiyon
    fuzzing açısından eşdeğer uçları birleştirir: param DEĞERİ değil param İSMİ test
    edilir, sayısal path segmentleri (/product/123) normalize edilir."""
    try:
        pr = urlparse(u)
    except ValueError:
        return (u, (), ())
    segs = tuple("#" if s.isdigit() else s for s in (pr.path or "/").split("/"))
    names = tuple(sorted(n for n, _ in parse_qsl(pr.query, keep_blank_values=True)))
    # Hash yönlendirmeli SPA'nın istemci rotası (#/search?q=) AYRI bir yüzeydir;
    # sıradan çapa (#top) değildir. Eskiden fragment yok sayılıyordu → tüm /#/rotalar
    # ana sayfa "/" ile aynı imzayı alıp ELENİYORDU (O7b: Juice /#/search DOM XSS'i
    # tam taramada hiç denenmedi). Çapalar imzaya girmez (aynı sayfa).
    frag = pr.fragment or ""
    if frag.startswith("/"):
        route, _, fq = frag.partition("?")
        segs = segs + ("#",) + tuple("#" if s.isdigit() else s for s in route.split("/"))
        names = names + tuple(sorted("#" + n for n, _ in parse_qsl(fq, keep_blank_values=True)))
    return (pr.netloc, segs, names)


def _prioritize_urls(urls: List[str], *, keep_media_proxy: bool = False) -> List[str]:
    """
    Sorts URLs by 'interest' level for offensive scanning.
    High Priority: Login, Admin, Payment, Parameters
    Low Priority: Deep nesting, Static-looking, Logout

    Enjeksiyon fazlarının ortak sıralayıcısıdır: çerçeve görüntü proxy'leri
    (/_next/image?url= …) varsayılan olarak elenir — yükler uygulamaya ulaşmaz.
    SSRF/OOB yolu ``keep_media_proxy=True`` ile korur.
    """
    if not urls: return []
    if not keep_media_proxy:
        from websecure.core.utils.net import is_framework_media_proxy
        urls = [u for u in urls if not (isinstance(u, str) and is_framework_media_proxy(u))]

    def _score(u: str) -> int:
        s = 0
        ul = u.lower()
        try:
            _p = urlparse(ul)
            path, query = _p.path or "/", _p.query
        except ValueError:
            path, query = ul, ""
        if "?" in ul: s += 20
        if any(k in ul for k in ("login", "signin", "auth", "admin", "account", "register", "signup")): s += 50
        if any(k in ul for k in ("pay", "checkout", "cart", "buy", "order")): s += 40
        if "password" in ul or "reset" in ul: s += 30

        # Penalize deep nesting (often irrelevant content) — yalnız YOLDAKİ '/'
        # sayılır (eskiden şema '//' ve sorgudaki '/' de sayılıyordu: ?url=/home
        # gibi gerçek bir uç kök şablonların ARKASINA düşüyordu).
        s -= (path.count("/") * 2)

        # Kök-yol sorguları (/?q=, /?id=…) çoğunlukla seeder/param-miner'ın
        # SENTETİK şablonlarıdır; keşfedilmiş gerçek parametreli uçların önüne
        # geçip [:40] bütçesini doldurmasın (gerçek uçlar ÖNCE test edilir).
        if query and path in ("", "/"):
            s -= 25

        # Avoid destructive/logout
        if "logout" in ul or "signout" in ul: s -= 500

        return s

    # DETERMİNİSTİK + SALDIRI-YÜZEYİ DEDUP: birebir-string set() yetmez —
    # WordPress/WooCommerce'te `?add_to_wishlist=<id>&_wpnonce=<n>` linki her
    # ürün/kategori/sayfalama varyantında tekrarlanır → AYNI handler binlerce ayrı
    # hedef sayılır (neuneon: 6207 URL → 2385 hedef, ~5 saat). _ep_signature aynı
    # (host, sayısal-normalize path, param-İSİM) imzasını birleştirir: param DEĞERİ
    # değil param İSMİ fuzz'lanır. Her imzadan GELİŞ sırasındaki ilk temsilci tutulur
    # (PYTHONHASHSEED'den bağımsız deterministik); eşit puanda URL ile kararlı sırala.
    _seen_sig: set = set()
    uniq: List[str] = []
    for u in urls:
        if not (isinstance(u, str) and u):
            continue
        sig = _ep_signature(u)
        if sig in _seen_sig:
            continue
        _seen_sig.add(sig)
        uniq.append(u)
    return sorted(uniq, key=lambda u: (-_score(u), u))


def _is_root_query_url(u: str) -> bool:
    """Kök yolda sorgu taşıyan URL (/?q=…) — çoğunlukla seeder/param-miner şablonu."""
    try:
        _p = urlparse(u)
    except ValueError:
        return False
    return bool(_p.query) and (_p.path or "/") in ("", "/")


def _param_targets(ctx, limit: int = 40, max_root: int = 8, *,
                   keep_media_proxy: bool = False) -> List[str]:
    """Ağır enjeksiyon fazları (sqli/lfi) için parametreli hedef listesi.

    Öncelik sırası deterministiktir (_prioritize_urls): keşfedilmiş GERÇEK
    parametreli uçlar önce, kök-yol şablonları (/?q=, /?id=, …) sonra ve en
    fazla `max_root` tane. Eskiden ~33 sentetik kök URL [:40] bütçesini
    doldurup URL başına ~20-30sn'lik taramalarla faz watchdog'unu aşıyordu."""
    out: List[str] = []
    n_root = 0
    for u in _prioritize_urls(_ctx_endpoints(ctx), keep_media_proxy=keep_media_proxy):
        if "?" not in u:
            continue
        if _is_root_query_url(u):
            if n_root >= max_root:
                continue
            n_root += 1
        out.append(u)
        if len(out) >= limit:
            break
    return out


def _detect_csrf_token_name(results: dict) -> str | None:
    """
    Keşfedilen formlardan CSRF token alan adını çıkar.

    sqlmap'e --csrf-token=<ad> verebilmek için kullanılır; aksi halde token
    korumalı formlarda her istek reddedilir ve sessiz false-negative oluşur.
    """
    if not isinstance(results, dict):
        return None
    _pat = re.compile(r"csrf|xsrf|_token|authenticity_token|nonce|verif", re.I)
    for form in _ctx_forms(results):
        for inp in (form.get("inputs") or form.get("fields") or []):
            name = inp.get("name") if isinstance(inp, dict) else None
            if name and _pat.search(str(name)):
                return str(name)
    return None
