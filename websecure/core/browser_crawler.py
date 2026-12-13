"""
websecure.core.browser_crawler
-------------------------------
Tier-2 crawler using Playwright for JavaScript-heavy SPAs.
Used when the HTTP-only crawler finds few endpoints relative to <script> tags.
"""
from __future__ import annotations
import asyncio
import json
import logging
import random as _random
import re
import time as _time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

_logger = logging.getLogger(__name__)


# Yakalanan SPA isteğini tekrar ederken taşınması gereken başlıklar. BaaS uçları
# (Supabase/Firebase/Parse) `apikey`/`authorization` olmadan her isteği 401 ile
# reddeder → payload alana hiç ulaşmaz. Çerez/UA/içerik-tipi gibi oturuma ya da
# taşımaya ait başlıklar ALINMAZ (tarama oturumu kendisininkini kullanır).
_REPLAY_HEADERS = frozenset({
    "apikey", "authorization", "x-api-key", "x-client-info", "x-requested-with",
    "x-csrf-token", "x-xsrf-token", "x-supabase-api-version",
    "x-firebase-gmpid", "x-parse-application-id",
})


def _first_json_submission(records: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Yakalanan XHR/fetch kayıtlarından form gönderimine karşılık gelen İLK
    yazma isteği (POST/PUT/PATCH, JSON nesne gövdesi) → tarayıcıların tükettiği
    form biçimi. socket.io/akış uçları ve boş/JSON-olmayan gövdeler atlanır."""
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        method = str(rec.get("method") or "GET").upper()
        url = str(rec.get("url") or "")
        if method not in ("POST", "PUT", "PATCH") or not url or "socket.io" in url:
            continue
        try:
            data = json.loads(rec.get("body") or "")
        except (TypeError, ValueError):
            continue
        if not isinstance(data, dict) or not data:
            continue
        headers = {str(k).lower(): str(v) for k, v in (rec.get("headers") or {}).items()
                   if str(k).lower() in _REPLAY_HEADERS}
        return {
            "action": url,
            "method": method,
            "enctype": "application/json",
            "source": "spa_submit_capture",
            "headers": headers,
            "inputs": [
                {"name": k, "type": "text",
                 "value": v if isinstance(v, str) else json.dumps(v),
                 **({} if isinstance(v, str) else {"raw_json": True})}
                for k, v in data.items() if isinstance(k, str) and k
            ],
        }
    return None


def _submission_scope(action: str, page_url: str, extra_hosts,
                      auto_tenant: bool = True) -> str:
    """Yakalanan form gönderiminin kapsam kararı.

    ``in_scope``: hedefle aynı site (api.hedef.com dahil). ``authorized``: hedef
    dışı ama kullanıcı ``scope.extra_hosts`` ile açıkça yetki verdi.
    ``tenant_backend``: hedefin formu verisini bir platformda siteye ÖZEL ayrılmış
    backend'e (ör. kendi Supabase projesi) gönderiyor — site sahibinin projesi,
    elle ayar gerekmeden test edilir (``scope.auto_tenant_backends: false`` kapatır).
    ``external``: ortak üçüncü taraf (Stripe, Google...) — saldırı hedefi OLMAZ,
    yalnız "test edilmedi" notu düşülür."""
    if _in_scope(action, page_url):
        return "in_scope"
    if _host_matches(action, extra_hosts):
        return "authorized"
    if auto_tenant and _is_tenant_backend_host(action):
        return "tenant_backend"
    return "external"


def _infer_form_methods(forms, page_url: str) -> None:
    """
    Fix browser-extracted form methods in place. The DOM ``f.method`` is GET when a
    form has no explicit ``method`` attribute — which is the norm for SPA auth /
    registration / payment forms that submit via onSubmit→fetch. Left as GET, the
    injection scanners would fuzz these fields in the URL query instead of the
    request body, so name/email/password/card never get the payload. Re-infer POST
    for sensitive forms (shared logic with the static extractor).
    """
    try:
        from websecure.core.analysis import infer_form_method as _ifm
    except Exception:
        return
    for f in (forms or []):
        if not isinstance(f, dict):
            continue
        try:
            f["method"] = _ifm(f.get("action") or page_url, f.get("inputs"), f.get("method"))
        except Exception:
            pass


try:
    from websecure.core.utils.net import same_site as _same_site
except Exception:  # pragma: no cover - import güvenliği
    _same_site = None

from websecure.core.utils.net import host_matches as _host_matches
from websecure.core.utils.net import is_tenant_backend_host as _is_tenant_backend_host

try:
    from websecure.core.utils.net import is_junk_url as _is_junk_url
except Exception:  # pragma: no cover - import güvenliği
    def _is_junk_url(_u: str) -> bool:  # type: ignore
        return False

# Sır pattern havuzu tek kaynağı: scanners.js_analyzer._SECRET_PATTERNS (32 derlenmiş
# pattern). Aşağıdaki sınıf-içi _SECRET_PATTERNS yalnız bu import başarısız olursa (ör.
# scanners paketi yoksa) devreye giren yerel fallback'tir. [[plan_dedup_konsolidasyon]]
try:
    from websecure.scanners.js_analyzer import _SECRET_PATTERNS as _JS_SECRET_PATTERNS
except Exception:  # pragma: no cover - tek kaynak yoksa yerel fallback'e düşer
    _JS_SECRET_PATTERNS = None


def _in_scope(url: str, base_url: str) -> bool:
    """
    url'in hedef site kapsamında olup olmadığını döner (same-site / eTLD+1).
    same_site import edilemezse exact-netloc'a düşer (güvenli taraf: daha dar).
    """
    if not url:
        return False
    if _same_site is not None:
        return _same_site(url, base_url)
    try:
        return urlparse(url).netloc == urlparse(base_url).netloc
    except Exception:
        return False


async def _install_scope_guard(page, base_url: str) -> None:
    """Ana çerçevenin kapsam DIŞINA gezinmesini tarayıcı seviyesinde engeller.

    O7b tur-2: juice /redirect?to=https://github.com/... sayfası açılınca tarayıcı
    GitHub'a (kapsam dışı, gerçek üçüncü taraf) gidiyor, o sayfanın formları ve SPA
    rotaları hedef kökene uygulanıp /signup?ref_cta=…, /juice-shop/juice-shop/commits…
    gibi yüzlerce çöp uç doğuyordu → saldırı fazları süre tavanına takıldı.
    Alt kaynaklar (CDN script/font) ve iframe'ler etkilenmez; yalnız ana çerçeve
    gezintisi iptal edilir (goto hata verir → sayfa atlanır).

    Playwright sunucu yönlendirmesinin (302) hedefini route'a SOKMAZ → kapsam içi
    gezinme isteği yönlendirme izlenmeden çekilir; Location kapsam dışıysa boş 204
    ile kesilir (dış siteye tek istek bile gitmez)."""
    async def _guard(route, request):
        try:
            if request.is_navigation_request() and request.frame == page.main_frame:
                if not _in_scope(request.url, base_url):
                    _logger.info("[BrowserCrawler] Kapsam dışı gezinme engellendi: %s", request.url[:160])
                    await route.abort("blockedbyclient")
                    return
                resp = await route.fetch(max_redirects=0)
                loc = (resp.headers or {}).get("location", "")
                if 300 <= resp.status < 400 and loc and not _in_scope(urljoin(request.url, loc), base_url):
                    _logger.info("[BrowserCrawler] Kapsam dışı yönlendirme kesildi: %s → %s",
                                 request.url[:120], loc[:120])
                    await route.fulfill(status=204, body="")
                    return
                await route.fulfill(response=resp)
                return
        except Exception as exc:
            _logger.debug("[BrowserCrawler] scope guard: %r", exc)
        try:
            await route.continue_()
        except Exception as exc:
            _logger.debug("[BrowserCrawler] scope guard continue: %r", exc)

    try:
        await page.route("**/*", _guard)
    except Exception as exc:
        _logger.debug("[BrowserCrawler] scope guard kurulamadı: %r", exc)


try:
    from playwright.async_api import async_playwright, Page, Browser, BrowserContext
    _PLAYWRIGHT_AVAILABLE = True
except ImportError:
    _PLAYWRIGHT_AVAILABLE = False
    _logger.warning("[BrowserCrawler] Playwright not installed. Run: playwright install chromium")


@dataclass
class BrowserCrawlConfig:
    """Tarayıcı keşfi ayarları. Chromium HER ZAMAN arka planda (headless) çalışır —
    görünür pencere seçeneği yoktur (tarama ekranda açılmaz, sistemi yormaz)."""
    max_pages: int = 50
    timeout_ms: int = 15000
    wait_after_load_ms: int = 1500
    # Tüm browser-crawl için duvar-saati üst sınırı (sn). 0 => varsayılan mantık
    # (_effective_budget_seconds): normalde 300sn, no_timeout açıkken 900sn.
    # Browser crawler doğası gereği SINIRSIZ bir keşiftir (link/JS bundle buldukça
    # devam eder); Tor üzerinde tek bir sayfa-içi fetch veya 50-sayfalık SPA crawl'ı
    # onlarca dakika sürebilir. no_timeout faz-watchdog'unu kaldırdığından, crawl'ın
    # kendisi BİTMEYİ garanti etmeli — yoksa tüm tarama burada sonsuza dek donar.
    max_total_seconds: int = 0
    proxy_url: Optional[str] = None
    auth_cookies: List[Dict] = field(default_factory=list)
    auth_storage_state: Optional[str] = None  # path to playwright storage state JSON
    # Hedef dışı ama kullanıcının açıkça yetki verdiği host'lar (config
    # scope.extra_hosts). SPA formu verisini buraya gönderiyorsa (ör. sitenin
    # Supabase projesi) yakalanan istek saldırı hedefi olur; değilse yalnız not.
    extra_scope_hosts: List[str] = field(default_factory=list)
    # Formun gittiği siteye ÖZEL platform backend'i (kendi Supabase/Firebase projesi
    # vb.) otomatik kapsama girsin mi (config scope.auto_tenant_backends, vars. açık).
    auto_tenant_backends: bool = True
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"


@dataclass
class BrowserCrawlResult:
    endpoints: List[str] = field(default_factory=list)
    api_endpoints: List[str] = field(default_factory=list)
    forms_meta: List[Dict] = field(default_factory=list)
    js_files: List[str] = field(default_factory=list)
    ws_endpoints: List[str] = field(default_factory=list)
    tech_stack: List[str] = field(default_factory=list)
    secrets_found: List[Dict] = field(default_factory=list)
    console_errors: List[str] = field(default_factory=list)
    screenshots: Dict[str, bytes] = field(default_factory=dict)
    # Adım-2 eklentileri: SPA route discovery + full request interception
    spa_routes: List[str] = field(default_factory=list)
    intercepted_requests: List[Dict[str, Any]] = field(default_factory=list)
    # SPA formunun verisini hedef DIŞI bir host'a gönderdiği, yetki olmadığı için
    # test EDİLMEYEN gönderimler: {"page","action","method","fields"}.
    external_submissions: List[Dict[str, Any]] = field(default_factory=list)


_VIEWPORTS = [
    {"width": 1920, "height": 1080},
    {"width": 1680, "height": 1050},
    {"width": 1440, "height": 900},
    {"width": 1366, "height": 768},
    {"width": 1280, "height": 800},
    {"width": 1024, "height": 768},
]

_TIMEZONES = [
    "America/New_York", "America/Chicago", "America/Los_Angeles",
    "Europe/London", "Europe/Berlin", "Europe/Paris",
    "Asia/Tokyo", "Asia/Singapore",
]

_ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.8,en-US;q=0.7",
    "en-US,en;q=0.9,fr;q=0.7",
    "de-DE,de;q=0.9,en;q=0.8",
    "fr-FR,fr;q=0.9,en;q=0.8",
]

# TEK KAYNAK: core.identity_profiles — ama Playwright motoru Chromium olduğundan
# yalnız Chrome/Edge masaüstü UA'ları (Firefox/Safari UA = motor uyuşmazlığı).
from websecure.core.identity_profiles import USER_AGENTS as _ALL_UAS
_USER_AGENTS = [
    u for u in _ALL_UAS
    if "Chrome/" in u and "Firefox" not in u and "Mobile" not in u
] or _ALL_UAS


def _random_browser_fingerprint() -> Dict[str, Any]:
    """Rastgele Playwright new_context kwargs döndürür (parmak izi rotasyonu)."""
    lang = _random.choice(_ACCEPT_LANGUAGES)
    locale = lang.split(",")[0].replace("-", "_")
    return {
        "user_agent": _random.choice(_USER_AGENTS),
        "viewport": _random.choice(_VIEWPORTS),
        "timezone_id": _random.choice(_TIMEZONES),
        "locale": locale,
        "extra_http_headers": {"Accept-Language": lang},
    }


class BrowserCrawler:
    """
    Playwright-powered crawler for JS-heavy web applications.
    Intercepts all network requests, detects framework, extracts forms.
    Adım-2: SPA route extraction from JS bundles + deep XHR/fetch interception.
    """

    # SPA route patterns: React Router / Vue Router / Angular Router / Next.js
    _SPA_ROUTE_PATTERNS: List[re.Pattern] = [
        re.compile(r'''path\s*:\s*['"`]([/][^'"`\s]{2,100})['"`]'''),
        re.compile(r'''to\s*:\s*['"`]([/][a-z0-9/_:.*-]{2,80})['"`]''', re.I),
        re.compile(
            r'''(?:navigate|router\.push|router\.replace|history\.push|history\.replace)\s*\(\s*['"`]([/][^'"`\s]{2,80})['"`]''',
            re.I,
        ),
        re.compile(r'''['"`]([/][a-z][a-z0-9/_:-]{3,60})['"`]''', re.I),
    ]

    _FRAMEWORK_SIGNATURES = {
        "React": [r"react\.development\.js", r"react-dom", r"__REACT_DEVTOOLS_GLOBAL_HOOK__"],
        "Angular": [r"ng-version", r"angular\.min\.js", r"@angular/core"],
        "Vue": [r"vue\.js", r"vue\.min\.js", r"window\.Vue"],
        "Next.js": [r"_next/static", r"__NEXT_DATA__"],
        "Nuxt.js": [r"_nuxt/", r"__NUXT__"],
        "Svelte": [r"svelte/internal"],
    }

    # FALLBACK ONLY — canlı tarama js_analyzer._SECRET_PATTERNS (tek kaynak, 32 pattern)
    # kullanır; bu küçük set yalnız o modül import edilemezse devreye girer.
    _SECRET_PATTERNS = {
        "API Key": r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9\-_]{20,})["\']',
        "JWT Token": r'eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+',
        "AWS Key": r'AKIA[0-9A-Z]{16}',
        "Private Key": r'-----BEGIN (?:RSA )?PRIVATE KEY-----',
        "Bearer Token": r'[Bb]earer\s+([A-Za-z0-9\-_\.]{20,})',
    }

    def __init__(self, config: Optional[BrowserCrawlConfig] = None):
        self.config = config or BrowserCrawlConfig()
        self._visited: Set[str] = set()
        self._result = BrowserCrawlResult()
        self._api_requests: List[str] = []
        self._intercepted_requests: List[Dict[str, Any]] = []
        # Form-gönderim yakalaması için TÜM host'lardaki yazma istekleri (keşif
        # havuzuna girmez; kapsam kararı _capture_spa_submissions'ta verilir).
        self._submission_requests: List[Dict[str, Any]] = []

    def overall_budget_seconds(self) -> float:
        """
        Tüm browser-crawl için duvar-saati üst sınırı (sn). Browser crawler bir
        keşif yardımcısıdır (doğrudan zafiyet bulmaz) ama sınırsız bir crawl'dır;
        no_timeout faz-watchdog'unu kaldırdığından bu sınır crawl'ın BİTMESİNİ
        garanti eder. no_timeout açıkken sınır cömertçe büyütülür ama SONLU kalır
        — böylece tarama burada asla sonsuza dek donmaz (faz atlanmaz, bulunanlar
        döndürülür).
        """
        base = float(getattr(self.config, "max_total_seconds", 0) or 0)
        if base > 0:
            return base  # açık kullanıcı tercihi — aynen onurlandır
        base = 300.0
        try:
            from websecure.core.http import no_timeout_enabled as _nt
            if _nt():
                base = 900.0
        except Exception:
            pass
        return base


    async def crawl(self, base_url: str) -> BrowserCrawlResult:
        """Main async crawl entry point."""
        if not _PLAYWRIGHT_AVAILABLE:
            return BrowserCrawlResult(endpoints=[base_url])

        base_domain = urlparse(base_url).netloc
        to_visit = [base_url]
        self._visited = set()
        self._result = BrowserCrawlResult()
        self._api_requests = []
        self._intercepted_requests = []
        self._submission_requests = []

        launch_opts = self._build_launch_options()

        # Duvar-saati bütçesi: crawl'ın BİTMESİNİ garanti eder (no_timeout açıkken
        # bile). Sınırsız bir keşif + Tor yavaşlığı = aksi halde sonsuz donma.
        budget = self.overall_budget_seconds()
        deadline = (_time.monotonic() + budget) if budget > 0 else None

        def _over_budget() -> bool:
            return deadline is not None and _time.monotonic() > deadline

        async with async_playwright() as pw:
            browser = await self._launch_browser(launch_opts, pw)
            if browser is None:  # Chromium başlatılamadı (nedeni _launch_browser'da loglandı)
                return self._result
            self._browser = browser
            self._base_url = base_url
            self._block_retries_left = self._BLOCK_RETRY_BUDGET
            page = await self._new_page()
            page = await self._crawl_pages(page, to_visit, base_domain, budget, _over_budget)
            await self._discover_spa_routes(page, base_url, base_domain, _over_budget)
            await browser.close()

        self._finalize_result()
        return self._result

    async def _new_page(self):
        """Yeni bağlam + sayfa; dinleyiciler ve kapsam kalkanı takılı."""
        page = await self._open_page(self._browser)
        self._attach_listeners(page, self._base_url)
        await _install_scope_guard(page, self._base_url)
        return page

    # Belge yanıtı engel sayfası (WAF ban / hız sınırı) → içerik gerçek değil.
    _BLOCK_STATUSES = frozenset({403, 429, 503})
    # Kök sayfa dışındaki engellenen sayfalar için tarama boyu toplam yeniden deneme
    # hakkı (gerçek yetki-403'lü sayfalar bütçeyi tüketmesin).
    _BLOCK_RETRY_BUDGET = 4
    _BLOCK_RETRY_WAITS_S = (15.0, 30.0, 45.0)

    async def _goto(self, page, url: str, nav_timeout: int):
        """(yanıt, başarılı) — networkidle, olmazsa domcontentloaded."""
        try:
            return await page.goto(url, timeout=nav_timeout, wait_until="networkidle"), True
        except Exception:
            # networkidle can timeout on SPAs — fall back to domcontentloaded
            try:
                return await page.goto(url, timeout=nav_timeout,
                                       wait_until="domcontentloaded"), True
            except Exception as nav_err:
                _logger.debug(f"[BrowserCrawler] Navigation failed for {url}: {nav_err}")
                return None, False

    async def _navigate(self, page, url: str, nav_timeout: int, _over_budget):
        """Sayfaya git; belge engel statüsüyle dönerse kimlik yenileyip YENİ bağlamla
        (eski bağlantı havuzu = yasaklı çıkış devresi kapanır) bekleyerek yeniden dene.

        Döner: (sayfa, yüklendi_mi). Sayfa yeniden açılmış olabilir.

        Eskiden belge statüsüne hiç bakılmıyordu: Aşama-1'de paralel içerik keşfi
        Tor çıkışını WAF'a yakalatınca kök sayfa 403 engel sayfası olarak "yüklendi",
        bağlantı/form yok → 42 sn'de boş "ok"; SPA formları ve sitenin Supabase arka
        ucu hiç keşfedilmedi (circlecoffee 2026-12-13)."""
        is_root = url.rstrip("/") == self._base_url.rstrip("/")
        for attempt in range(len(self._BLOCK_RETRY_WAITS_S) + 1):
            if attempt:
                if _over_budget() or (not is_root and self._block_retries_left <= 0):
                    break
                if not is_root:
                    self._block_retries_left -= 1
                wait_s = self._BLOCK_RETRY_WAITS_S[attempt - 1]
                if self.config.proxy_url:
                    try:
                        from websecure.core.waf_bypass import rotate_tor_identity
                        rotate_tor_identity()
                    except Exception as _re:
                        _logger.debug(f"[BrowserCrawler] Tor rotasyonu atlandı: {_re!r}")
                try:
                    await page.context.close()
                except Exception as _ce:
                    _logger.debug(f"[BrowserCrawler] bağlam kapatma: {_ce!r}")
                await asyncio.sleep(wait_s)
                page = await self._new_page()
            resp, ok = await self._goto(page, url, nav_timeout)
            if not ok:
                return page, False
            status = int(getattr(resp, "status", 0) or 0) if resp is not None else 0
            if status not in self._BLOCK_STATUSES:
                return page, True
            _logger.info("[BrowserCrawler] %s engel yanıtı %d (deneme %d) — yeniden denenecek",
                         url[:120], status, attempt + 1)
        _logger.warning("[BrowserCrawler] %s engelli kaldı (WAF/hız sınırı) — sayfa atlandı",
                        url[:120])
        return page, False

    def _build_launch_options(self):
        """Chromium baslatma secenekleri: daima headless, proxy (socks5h->socks5) + WebRTC sizinti kapatma."""
        launch_opts: Dict[str, Any] = {"headless": True}
        if self.config.proxy_url:
            # Chrome `socks5h://` anlamaz → `socks5://` (SOCKS5'te DNS uzaktan çözülür).
            _p = (self.config.proxy_url.replace("socks5h://", "socks5://")
                                       .replace("socks4a://", "socks4://"))
            launch_opts["proxy"] = {"server": _p}
            # WebRTC gerçek-IP sızıntısını kapat — tarayıcı Tor üzerindeyken IP gizli kalsın
            launch_opts.setdefault("args", []).extend([
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--disable-features=WebRtcHideLocalIpsWithMdns",
                "--proxy-bypass-list=<-loopback>",
            ])
            _logger.info(f"[BrowserCrawler] Proxy/Tor üzerinden (IP gizli): {_p}")
        return launch_opts

    def _finalize_result(self):
        """API istekleri ve yakalanan XHR kayitlarini sonuca birlestirir, endpointleri tekillestirir, ozet loglar."""
        # Merge api_requests into result
        for ar in self._api_requests:
            if ar not in self._result.api_endpoints:
                self._result.api_endpoints.append(ar)

        # Merge intercepted request records
        self._result.intercepted_requests = list(self._intercepted_requests)

        self._result.endpoints = list(set(self._result.endpoints))
        _logger.info(
            f"[BrowserCrawler] Done: {len(self._result.endpoints)} pages, "
            f"{len(self._result.api_endpoints)} API endpoints, "
            f"{len(self._result.js_files)} JS files, "
            f"{len(self._result.spa_routes)} SPA routes, "
            f"{len(self._result.intercepted_requests)} intercepted XHR/fetch"
        )

    async def _launch_browser(self, launch_opts, pw):
        """Chromium'u sinirli surede baslatir. Baslatilamazsa None doner (cagiran crawl() o zaman bos sonucu dondurur)."""
        # launch yerel bir işlemdir ama Chromium kurulu değilse/bozuksa asılı
        # kalabilir — sınırlı bekle ki burada sonsuza dek takılmasın.
        try:
            browser: Browser = await asyncio.wait_for(
                pw.chromium.launch(**launch_opts), timeout=90
            )
        except Exception as e:
            _logger.error(f"[BrowserCrawler] Chromium başlatılamadı/zaman aşımı: {e}")
            return None
        return browser

    async def _open_page(self, browser):
        """Parmak-izi rastgele baglam (TLS hatalari yok sayilir, oturum/cookie enjeksiyonu, canvas/WebGL gurultusu) + yeni sayfa."""
        ctx_opts: Dict[str, Any] = _random_browser_fingerprint()
        # Güvenlik tarayıcısı: TLS sertifika hatalarını yok say (test/iç hedeflerde
        # süresi dolmuş/self-signed cert yaygın; aksi halde sayfa hiç yüklenmez).
        ctx_opts.setdefault("ignore_https_errors", True)
        if self.config.auth_storage_state:
            ctx_opts["storage_state"] = self.config.auth_storage_state

        context: BrowserContext = await browser.new_context(**ctx_opts)

        # Canvas / WebGL fingerprint randomization — evade bot-detection systems
        await context.add_init_script("""
                (function() {
                    // Canvas: add per-pixel noise so toDataURL output is unique per session
                    const _origGetContext = HTMLCanvasElement.prototype.getContext;
                    HTMLCanvasElement.prototype.getContext = function(type, attrs) {
                        const ctx = _origGetContext.apply(this, arguments);
                        if (ctx && type === '2d') {
                            const _origGetImageData = ctx.getImageData.bind(ctx);
                            ctx.getImageData = function(x, y, w, h) {
                                const d = _origGetImageData(x, y, w, h);
                                for (let i = 0; i < d.data.length; i += 4) {
                                    d.data[i]   = (d.data[i]   + (Math.random() * 4 | 0) - 2) & 0xff;
                                    d.data[i+1] = (d.data[i+1] + (Math.random() * 4 | 0) - 2) & 0xff;
                                    d.data[i+2] = (d.data[i+2] + (Math.random() * 4 | 0) - 2) & 0xff;
                                }
                                return d;
                            };
                        }
                        return ctx;
                    };
                    // WebGL: spoof UNMASKED_VENDOR / UNMASKED_RENDERER
                    const _vendors  = ['Intel Inc.', 'NVIDIA Corporation', 'AMD'];
                    const _renderers = ['Intel Iris OpenGL Engine', 'NVIDIA GeForce GTX 1060/PCIe/SSE2', 'AMD Radeon Pro 5500M OpenGL Engine'];
                    const _idx = Math.floor(Math.random() * _vendors.length);
                    function _patchWebGL(proto) {
                        const _orig = proto.getParameter;
                        proto.getParameter = function(p) {
                            if (p === 37445) return _vendors[_idx];   // UNMASKED_VENDOR_WEBGL
                            if (p === 37446) return _renderers[_idx]; // UNMASKED_RENDERER_WEBGL
                            return _orig.apply(this, arguments);
                        };
                    }
                    if (window.WebGLRenderingContext)  _patchWebGL(WebGLRenderingContext.prototype);
                    if (window.WebGL2RenderingContext) _patchWebGL(WebGL2RenderingContext.prototype);
                })();
            """)

        # Inject auth cookies if provided
        if self.config.auth_cookies:
            await context.add_cookies(self.config.auth_cookies)

        page: Page = await context.new_page()
        return page

    def _attach_listeners(self, page, base_url):
        """XHR/fetch istek yakalayici (kapsam ici API kaydi) ve konsol dinleyicisini sayfaya baglar."""
        # Enhanced network interceptor: captures method, headers, and POST body
        async def _on_request(request):
            url = request.url
            resource_type = request.resource_type
            method = request.method

            # Scope gate: üçüncü-parti host'ları (analytics.google.com,
            # doubleclick, hotjar vb.) keşif havuzuna ALMA. Aksi halde GA4
            # 'g/collect' beacon'ları gibi binlerce alakasız URL fuzz fazına
            # sızıp taramayı saatlerce uzatır. same_site alt-domain'lere izin
            # verir (api.site.com), yalnız farklı siteyi eler.
            # İSTİSNA: form gönderimi yakalaması. SPA formları veriyi çoğu zaman
            # başka bir host'a yollar (Supabase/Firebase projesi, ayrı API alanı);
            # bu yazma istekleri kapsamdan bağımsız ayrı listeye alınır — saldırı
            # hedefi olup olmayacağına _submission_scope karar verir.
            if resource_type in ("xhr", "fetch") and method in ("POST", "PUT", "PATCH") \
                    and len(self._submission_requests) < self._MAX_SUBMISSION_RECORDS:
                try:
                    _sub_body = request.post_data
                except Exception:
                    _sub_body = None
                self._submission_requests.append({
                    "url": url, "method": method,
                    "headers": dict(request.headers) if request.headers else {},
                    "body": (_sub_body or "")[:4096],
                })
            if not _in_scope(url, base_url):
                return

            if resource_type in ("xhr", "fetch"):
                req_record: Dict[str, Any] = {
                    "url": url,
                    "method": method,
                    "resource_type": resource_type,
                    "headers": dict(request.headers) if request.headers else {},
                }
                try:
                    body = request.post_data
                    if body:
                        req_record["body"] = body[:4096]
                except Exception as _fix_e:
                    _logger.debug(f"[core.browser_crawler] {type(_fix_e).__name__}: {_fix_e!r}")
                self._intercepted_requests.append(req_record)
                if url not in self._api_requests:
                    self._api_requests.append(url)

            if resource_type == "script" and ".js" in url:
                if url not in self._result.js_files:
                    self._result.js_files.append(url)

            if resource_type == "websocket":
                if url not in self._result.ws_endpoints:
                    self._result.ws_endpoints.append(url)

        page.on("request", _on_request)

        # Capture console errors (potential DOM XSS indicators)
        def _on_console(msg):
            if msg.type in ("error", "warning"):
                self._result.console_errors.append(f"[{msg.type}] {msg.text}")

        page.on("console", _on_console)

    async def _crawl_pages(self, page, to_visit, base_domain, budget, _over_budget):
        """BFS sayfa gezintisi: butce/max_pages sinirli; link/form/JS toplama ve form-metot cikarimi."""
        # Tor/proxy üzerinde 15sn navigation timeout fazla dardır (Tor HTTP
        # tabanı 20-45sn) → hem networkidle hem domcontentloaded patlar, sayfa
        # hiç yüklenmez (keşif boş döner). Proxy varsa tavanı yükselt.
        nav_timeout = (
            max(self.config.timeout_ms, 30000)
            if self.config.proxy_url else self.config.timeout_ms
        )

        page_count = 0
        while to_visit and page_count < self.config.max_pages:
            if _over_budget():
                _logger.info(
                    "[BrowserCrawler] Süre bütçesi (%.0fs) doldu — %d sayfa sonrası "
                    "keşif durduruluyor; bulunanlar döndürülüyor (faz atlanmıyor).",
                    budget, page_count,
                )
                break
            url = to_visit.pop(0)
            if url in self._visited:
                continue
            self._visited.add(url)
            page_count += 1

            try:
                page, loaded = await self._navigate(page, url, nav_timeout, _over_budget)
                if not loaded:
                    continue
                await page.wait_for_timeout(self.config.wait_after_load_ms)

                # Scroll to trigger lazy loading
                await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                await page.wait_for_timeout(500)

                # Yavaş SPA (Angular/Vue/React) + Tor: form alanları JS render'ı
                # BİTMEDEN çıkarılırsa forms_meta BOŞ döner → input alanları
                # (login/register/ödeme: name/email/password/kart) HİÇ fuzz'lanmaz.
                # Proxy (Tor) altında form/input elementlerinin görünmesini kısa,
                # SINIRLI bekle: form varsa anında döner; hiç yoksa en fazla bu süre.
                if self.config.proxy_url:
                    try:
                        await page.wait_for_selector(
                            "form, input, textarea", timeout=6000, state="attached")
                        await page.wait_for_timeout(400)  # kardeş alanlar da render olsun
                    except Exception:
                        pass  # gerçekten form yoksa sorun değil, keşfe devam

                # Extract links
                links = await page.evaluate("""
                        () => Array.from(document.querySelectorAll('a[href]'))
                              .map(a => a.href)
                              .filter(h => h.startsWith('http'))
                    """)
                for link in links:
                    if urlparse(link).netloc == base_domain and link not in self._visited:
                        to_visit.append(link)
                        if link not in self._result.endpoints:
                            self._result.endpoints.append(link)

                # Extract forms
                forms_data = await page.evaluate("""
                        () => Array.from(document.querySelectorAll('form')).map(f => ({
                            action: f.action || window.location.href,
                            method: f.method || 'GET',
                            inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(i => ({
                                name: i.name,
                                type: i.type || 'text',
                                value: i.value || ''
                            }))
                        }))
                    """)
                if forms_data:
                    _infer_form_methods(forms_data, url)
                    self._result.forms_meta.append({"url": url, "forms": forms_data})
                    captured = await self._capture_spa_submissions(page, url, forms_data)
                    if captured:
                        self._result.forms_meta.append({"url": url + "#submit", "forms": captured})

                # SPA: shadow DOM traversal + React/Angular/Vue loose inputs
                try:
                    spa_forms = await page.evaluate("""
                            () => {
                                const forms = [];
                                function collectFromRoot(root) {
                                    // Shadow DOM forms
                                    Array.from(root.querySelectorAll('*')).forEach(el => {
                                        if (el.shadowRoot) {
                                            Array.from(el.shadowRoot.querySelectorAll('form')).forEach(f => {
                                                forms.push({
                                                    action: f.action || window.location.href,
                                                    method: (f.method || 'GET').toUpperCase(),
                                                    inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(i => ({
                                                        name: i.name || i.getAttribute('ng-model') || i.getAttribute('v-model') || i.id || '',
                                                        type: i.type || 'text',
                                                        value: i.value || ''
                                                    })).filter(i => i.name)
                                                });
                                            });
                                            collectFromRoot(el.shadowRoot);
                                        }
                                    });
                                }
                                collectFromRoot(document);
                                // Standalone inputs outside <form> (common in React/Angular apps)
                                const loose = Array.from(document.querySelectorAll(
                                    'input[name]:not(form input), input[ng-model]:not(form input), input[v-model]:not(form input)'
                                )).filter(el => el.offsetParent !== null && el.type !== 'hidden');
                                if (loose.length) {
                                    forms.push({
                                        action: window.location.href,
                                        method: 'POST',
                                        inputs: loose.map(i => ({
                                            name: i.name || i.getAttribute('ng-model') || i.getAttribute('v-model') || i.id,
                                            type: i.type || 'text',
                                            value: i.value || ''
                                        })).filter(i => i.name)
                                    });
                                }
                                return forms;
                            }
                        """)
                    if spa_forms:
                        _infer_form_methods(spa_forms, url)
                        self._result.forms_meta.append({"url": url + "#spa", "forms": spa_forms})
                except Exception as _fix_e:
                    _logger.debug(f"[core.browser_crawler] {type(_fix_e).__name__}: {_fix_e!r}")

                # Detect framework
                tech = await self._detect_framework(page, url)
                for t in tech:
                    if t not in self._result.tech_stack:
                        self._result.tech_stack.append(t)

                # Check page source for secrets
                content = await page.content()
                self._scan_for_secrets(content, url)

            except Exception as e:
                _logger.debug(f"[BrowserCrawler] Error on {url}: {e}")
        return page  # engel sonrası yeniden açılmış olabilir → SPA rota keşfi bunu kullanır

    # SPA formu başına en çok bu kadar sn (doldur + gönder + XHR bekle); sayfa başına
    # en çok _MAX_SUBMIT_CAPTURES form → keşif bütçesini yemez.
    _MAX_SUBMIT_CAPTURES = 3
    # Gönderim yakalama listesinin üst sınırı (bellek; uzun SPA'larda beacon seli).
    _MAX_SUBMISSION_RECORDS = 400
    _SUBMIT_SETTLE_MS = 1500
    # Ödeme alanı içeren formlar gönderilmez (keşif aşamasında yan etki istemeyiz).
    _NO_SUBMIT_CONTEXTS = frozenset({"card", "cvv", "iban", "expiry"})

    async def _capture_spa_submissions(self, page, page_url: str,
                                       forms_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """SPA formunu zararsız değerlerle BİR KEZ gönderip tetiklediği gerçek API
        isteğini (URL + yöntem + JSON anahtarları) form olarak döndürür.

        SPA formunun DOM ``action``'ı sayfanın kendisidir (``/#/login``); veri
        JS ile ``POST /rest/user/login {"email","password"}`` olarak gider. Eskiden
        tarayıcılar formu sayfa URL'sine gönderiyordu → login SQLi hiç denenmedi (O7b).
        Yalnız action'ı sayfanın kendisi olan formlar; ödeme alanlı formlar hariç."""
        out: List[Dict[str, Any]] = []
        page_base = page_url.split("#", 1)[0].rstrip("/")
        spa_idx = [i for i, f in enumerate(forms_data or [])
                   if isinstance(f, dict)
                   and str(f.get("action") or page_url).split("#", 1)[0].rstrip("/") == page_base]
        for i in spa_idx[:self._MAX_SUBMIT_CAPTURES]:
            try:
                if page.url != page_url:
                    await page.goto(page_url, timeout=self.config.timeout_ms,
                                    wait_until="domcontentloaded")
                    await page.wait_for_timeout(600)
                handles = await page.query_selector_all("form")
                if i >= len(handles):
                    break
                form = handles[i]
                fields = []
                for el in await form.query_selector_all("input,textarea"):
                    meta = await el.evaluate(
                        "e => ({name: e.name || '', id: e.id || '', type: (e.type || 'text').toLowerCase(),"
                        " placeholder: e.placeholder || '', autocomplete: e.autocomplete || '',"
                        " aria: e.getAttribute('aria-label') || '', visible: !!e.offsetParent,"
                        " required: !!e.required})")
                    fields.append((el, meta, _classify_input_context(meta)))
                if not fields or any(c in self._NO_SUBMIT_CONTEXTS for _, _, c in fields):
                    continue
                for el, meta, ctx in fields:
                    # Zorunlu onay kutusu (kayıt formundaki "koşulları kabul
                    # ediyorum") işaretlenmezse form istemci tarafında reddedilir
                    # ve gerçek API isteği HİÇ gitmez.
                    if meta.get("type") == "checkbox" and meta.get("required"):
                        try:
                            await el.check(timeout=1500)
                        except Exception as exc:
                            _logger.debug("[BrowserCrawler] check %s: %s", meta.get("name"), exc)
                        continue
                    if not meta.get("visible") or meta.get("type") in (
                            "hidden", "submit", "button", "file", "range", "checkbox", "radio"):
                        continue
                    try:
                        await el.fill(_BENIGN_BY_CONTEXT.get(ctx, "test"), timeout=1500)
                    except Exception as exc:
                        _logger.debug("[BrowserCrawler] fill %s: %s", meta.get("name"), exc)
                before = len(self._submission_requests)
                await self._submit_form_handle(form)
                await page.wait_for_timeout(self._SUBMIT_SETTLE_MS)
                rec = _first_json_submission(self._submission_requests[before:])
                if rec is None:
                    continue
                rec["captured_from"] = page_url
                scope = _submission_scope(rec["action"], page_url,
                                          self.config.extra_scope_hosts,
                                          self.config.auto_tenant_backends)
                if scope == "external":
                    self._result.external_submissions.append({
                        "page": page_url, "action": rec["action"], "method": rec["method"],
                        "fields": [i["name"] for i in rec["inputs"]],
                    })
                    _logger.info(
                        "[BrowserCrawler] %s formu veriyi üçüncü taraf %s adresine "
                        "gönderiyor — test EDİLMEDİ (sitenin kendi backend'iyse ve "
                        "yetkiniz varsa config scope.extra_hosts'a ekleyin).",
                        page_url, urlparse(rec["action"]).hostname)
                    continue
                if scope == "tenant_backend":
                    _logger.warning(
                        "[BrowserCrawler] %s formu veriyi sitenin kendi backend'i %s "
                        "adresine gönderiyor — otomatik kapsama alındı, test ediliyor.",
                        page_url, urlparse(rec["action"]).hostname)
                rec["scope"] = scope
                out.append(rec)
            except Exception as exc:
                _logger.debug("[BrowserCrawler] SPA submit capture %s #%d: %s", page_url, i, exc)
        return out

    @staticmethod
    async def _submit_form_handle(form) -> None:
        for sel in ('button[type="submit"]', 'input[type="submit"]', "button"):
            try:
                btn = await form.query_selector(sel)
                if btn:
                    await btn.click(timeout=2500)
                    return
            except Exception:
                continue
        try:
            await form.evaluate("f => f.requestSubmit ? f.requestSubmit() : f.submit()")
        except Exception as exc:
            _logger.debug("[BrowserCrawler] requestSubmit: %s", exc)

    async def _discover_spa_routes(self, page, base_url, base_domain, _over_budget):
        """JS dosyalarindan SPA rotalari cikarir (fetch AbortController 20sn + wait_for) ve rotalarda gezinir."""
        # -- Phase 2: SPA route extraction from JS bundles --------------
        # KRİTİK: sayfa-içi fetch()'in timeout'u YOKTUR; Tor üzerinde asılı bir
        # JS-bundle indirmesi page.evaluate'i (kendisi de timeout'suz) sonsuza
        # dek bekletir → tüm tarama donar. İki katmanlı sınır: (1) sayfa-içi
        # AbortController 20sn'de fetch'i iptal eder, (2) Python tarafında
        # asyncio.wait_for donmuş bir sekme/evaluate'e karşı son kalkan.
        spa_routes_discovered: List[str] = []
        for js_url in self._result.js_files[:15]:
            if _over_budget():
                break
            js_content = ""
            try:
                js_content = await asyncio.wait_for(
                    page.evaluate(
                        "async (u) => {"
                        "  try {"
                        "    const c = new AbortController();"
                        "    const t = setTimeout(() => c.abort(), 20000);"
                        "    const r = await fetch(u, {signal: c.signal});"
                        "    const txt = await r.text();"
                        "    clearTimeout(t);"
                        "    return txt;"
                        "  } catch(e) { return ''; }"
                        "}",
                        js_url,
                    ),
                    timeout=25,
                )
            except Exception as exc:
                _logger.debug(f"[BrowserCrawler] JS route extraction {js_url}: {exc}")
                js_content = ""
            if js_content:
                for route in self._extract_spa_routes_from_js(js_content, base_url):
                    if route not in spa_routes_discovered:
                        spa_routes_discovered.append(route)

        # -- Phase 3: Navigate to newly discovered SPA routes ------------
        for route in spa_routes_discovered[:25]:
            if _over_budget():
                break
            if urlparse(route).netloc != base_domain:
                continue
            if route in self._visited:
                continue
            await self._simulate_spa_navigation(page, route, base_domain)

    def _extract_spa_routes_from_js(self, js_content: str, base_url: str) -> List[str]:
        """
        Parse a JS bundle for route path strings (React Router, Vue Router,
        Angular Router, Next.js, plain history.push, etc.).
        Returns absolute URLs on the same origin.
        """
        routes: List[str] = []
        seen: Set[str] = set()
        for pattern in self._SPA_ROUTE_PATTERNS:
            for m in pattern.finditer(js_content):
                path = m.group(1)
                if len(path) < 2 or any(path.endswith(ext) for ext in (".js", ".css", ".png", ".jpg", ".svg")):
                    continue
                if path in seen:
                    continue
                seen.add(path)
                full_url = urljoin(base_url, path)
                if urlparse(full_url).netloc != urlparse(base_url).netloc:
                    continue
                # /[pagePath] route-şablonları ve özyinelemeli urljoin çöpünü
                # kaynakta ele — fuzz havuzuna sızmasın.
                if _is_junk_url(full_url):
                    continue
                routes.append(full_url)
        return routes

    async def _simulate_spa_navigation(
        self, page: "Page", route_url: str, base_domain: str
    ) -> None:
        """
        Navigate to a SPA route via history.pushState (no full page reload).
        Extracts new links and forms that appear after the client-side render.
        """
        parsed = urlparse(route_url)
        spa_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        try:
            await page.evaluate(
                f"() => window.history.pushState(null, '', {json.dumps(spa_path)})"
            )
            await page.wait_for_timeout(800)

            new_links = await page.evaluate("""
                () => Array.from(document.querySelectorAll('a[href]'))
                      .map(a => a.href)
                      .filter(h => h.startsWith('http'))
            """)
            for link in new_links:
                if urlparse(link).netloc == base_domain and link not in self._result.endpoints:
                    self._result.endpoints.append(link)

            new_forms = await page.evaluate("""
                () => Array.from(document.querySelectorAll('form')).map(f => ({
                    action: f.action || window.location.href,
                    method: (f.method || 'GET').toUpperCase(),
                    inputs: Array.from(f.querySelectorAll('input,textarea,select'))
                              .map(i => ({name: i.name, type: i.type || 'text', value: i.value || ''}))
                              .filter(i => i.name)
                }))
            """)
            if new_forms:
                _infer_form_methods(new_forms, route_url)
                self._result.forms_meta.append({"url": route_url + "#spa-nav", "forms": new_forms})

            if route_url not in self._result.spa_routes:
                self._result.spa_routes.append(route_url)
            self._visited.add(route_url)
        except Exception as exc:
            _logger.debug(f"[BrowserCrawler] SPA nav {route_url}: {exc}")

    async def _detect_framework(self, page: "Page", url: str) -> List[str]:
        detected = []
        try:
            # Check for framework-specific global variables
            checks = {
                "React": "typeof window.__REACT_DEVTOOLS_GLOBAL_HOOK__ !== 'undefined'",
                "Angular": "typeof window.ng !== 'undefined' || document.querySelector('[ng-version]') !== null",
                "Vue": "typeof window.Vue !== 'undefined' || typeof window.__vue_meta_installed !== 'undefined'",
                "Next.js": "typeof window.__NEXT_DATA__ !== 'undefined'",
                "Nuxt.js": "typeof window.__NUXT__ !== 'undefined'",
            }
            for framework, expr in checks.items():
                try:
                    result = await page.evaluate(f"() => {{ try {{ return {expr}; }} catch(e) {{ return false; }} }}")
                    if result:
                        detected.append(framework)
                except Exception as exc:
                    _logger.debug(f"[core.browser_crawler] {type(exc).__name__}: {exc!r}")
        except Exception as exc:
            _logger.debug(f"[core.browser_crawler] {type(exc).__name__}: {exc!r}")
        return detected

    def _scan_for_secrets(self, content: str, url: str) -> None:
        # Tek kaynak: js_analyzer._SECRET_PATTERNS (derlenmiş, capture-grup'lu, 32 pattern).
        # capture-grup varsa onu (gerçek sır) al, yoksa tam eşleşme. Modül yoksa yerel dict.
        if _JS_SECRET_PATTERNS:
            for name, rx in _JS_SECRET_PATTERNS:
                for match in rx.finditer(content):
                    secret_val = match.group(match.lastindex) if match.lastindex else match.group(0)
                    self._result.secrets_found.append({
                        "type": name,
                        "url": url,
                        "value_preview": secret_val[:20] + "...",
                        "severity": "High",
                    })
        else:
            for name, pattern in self._SECRET_PATTERNS.items():
                for match in re.finditer(pattern, content):
                    secret_val = match.group(0)
                    self._result.secrets_found.append({
                        "type": name,
                        "url": url,
                        "value_preview": secret_val[:20] + "...",
                        "severity": "High",
                    })


def should_use_browser_crawler(http_result: Dict) -> bool:
    """
    Heuristic: escalate to Playwright if:
    - HTTP crawler bulamadı HİÇ form (forms_found == 0) — formlar JS ile render
      ediliyor olabilir; input alanlarının (login/register/ödeme) fuzz'lanabilmesi
      için tarayıcıyla render edip keşfetmek ŞART. Statik HTML parse SPA formlarını
      göremez → bu olmadan scanner'lar yalnız URL query'sini test eder.
    - fewer than 5 unique endpoints found by HTTP crawler
    - page source contains React/Angular/Vue script tags
    - JavaScript-heavy indicators present
    """
    # Form keşfi en kritik tetikleyici: statik parse form bulamadıysa tarayıcıya yüksel.
    if not http_result.get("forms_found"):
        return True
    endpoints = http_result.get("endpoints", [])
    if len(endpoints) < 5:
        return True
    tech = http_result.get("tech_stack", [])
    spa_techs = {"React", "Angular", "Vue", "Next.js", "Nuxt.js", "Svelte"}
    if any(t in spa_techs for t in tech):
        return True
    # Teknoloji tespiti keşifle PARALEL koşar → bu karar anında tech_stack çoğu kez boş.
    # O7b tur-2: juice-shop'ta statik crawler'ın bulduğu tek-tük form tarayıcıyı
    # "gereksiz" saydırıyordu → Angular login formu (JSON POST SQLi) hiç görülmedi.
    # Kök HTML'deki SPA kabuk imleri doğrudan bakılır.
    return _looks_like_spa_shell(http_result.get("root_html") or "")


_SPA_SHELL_MARKERS = (
    "<app-root", "ng-version=", 'id="root"', "id='root'", 'id="app"', "id='app'",
    "data-reactroot", "__NEXT_DATA__", "__NUXT__", "data-server-rendered", "ng-app",
)


def _looks_like_spa_shell(html: str) -> bool:
    """Kök sayfa bir JS çerçevesi kabuğu mu (içerik JS ile render ediliyor)?"""
    head = (html or "")[:200_000]
    return any(m in head for m in _SPA_SHELL_MARKERS)


# SPA form-gönderim yakalama (_capture_spa_submissions) için alan sınıflandırma +
# zararsız varsayılan değerler (headless; form API isteğini bir kez tetikler).
# Alan bağlamına göre benign (zararsız) varsayılan değerler — hedef-DIŞI alanlar
# formun geçerli kalması için bunlarla doldurulur, böylece submit gerçekten gider.
_BENIGN_BY_CONTEXT: Dict[str, str] = {
    "email":     "tester@example.com",
    "username":  "tester",
    "password":  "Passw0rd!23",
    "card":      "4111111111111111",
    "cvv":       "123",
    "iban":      "DE89370400440532013000",
    "expiry":    "12/29",
    "phone":     "5551234567",
    "name":      "Test User",
    "address":   "Test Mah. 1 Sok. No:1",
    "numeric":   "12",
    "birthdate": "01/01/1990",
    "url":       "https://example.com",
    "raffle":    "TEST123",
    "search":    "test",
    "comment":   "test mesaji",
    "generic":   "test",
}

def _classify_input_context(meta: Dict[str, Any]) -> str:
    """Bir input alanını içeriğine göre sınıflandır — site yapımcılarının kullandığı
    GENİŞ id/name/placeholder/autocomplete/aria kalıp kümesiyle (Türkçe + İngilizce).

    Amaç: sitedeki HER input alanını (ad, soyad, e-posta, telefon, kart no, CVV,
    adres, posta kodu, doğum tarihi, çekiliş/kupon kodu, miktar, yorum...) doğru
    sınıfa oturtup uygun payload'ı vermek. Önce HTML `autocomplete` standardı
    token'larına bakar (en güvenilir), sonra serbest name/id/placeholder sezgisi.
    """
    t = str(meta.get("type") or "text").lower()
    ac = str(meta.get("autocomplete") or "").lower().strip()
    blob = " ".join(str(meta.get(k) or "") for k in
                    ("name", "id", "placeholder", "autocomplete", "aria")).lower()

    def has(*ks: str) -> bool:
        return any(k in blob for k in ks)

    # --- 1) HTML autocomplete standardı (en yüksek güven) ---
    _AC = {
        "cc-number": "card", "cc-csc": "cvv", "cc-exp": "expiry",
        "cc-exp-month": "expiry", "cc-exp-year": "expiry",
        "email": "email", "username": "username",
        "tel": "phone", "tel-national": "phone",
        "given-name": "name", "family-name": "name", "additional-name": "name",
        "street-address": "address", "address-line1": "address",
        "address-line2": "address", "address-level1": "address",
        "address-level2": "address", "country": "address", "country-name": "address",
        "postal-code": "numeric", "bday": "birthdate", "organization": "address",
    }
    if ac in _AC:
        return _AC[ac]
    if ac in ("new-password", "current-password"):
        return "password"

    # --- 2) Ödeme / gizli alanlar (en spesifik sezgi önce) ---
    if t == "password" or has("password", "passwd", "pwd", "şifre", "sifre", "parola"):
        return "password"
    if has("cardnumber", "card_number", "card-number", "cc-number", "ccnumber", "cardno",
           "card_no", "card-no", "creditcard", "credit-card", "cc_num", "kredikart",
           "kartnumar", "kart_no", "kart-no", "kartno", "card number"):
        return "card"
    if has("cvv", "cvc", "cvv2", "cvc2", "csc ", "securitycode", "security-code",
           "security code", "güvenlik kod", "guvenlik kod", "güvenlikkod", "guvenlikkod"):
        return "cvv"
    if "iban" in blob:
        return "iban"
    if has("expir", "exp-date", "exp_date", "expdate", "exp_month", "exp_year",
           "exp-month", "exp-year", "son kullan", "sonkullan", "mm/yy", "aa/yy", "valid thru"):
        return "expiry"

    # --- 3) Kimlik / iletişim ---
    if t == "email" or has("email", "e-mail", "e_mail", "e-posta", "eposta", "mailadr"):
        return "email"
    if t == "tel" or has("phone", "telephone", "mobile", "gsm", "telefon", "phonenumber",
           "phone_number", "phone-number", "msisdn", "contactnumber", "cellphone",
           "cep telefon", "ceptelefon"):
        return "phone"
    if has("username", "user_name", "user-name", "userid", "user_id", "uname", "nickname",
           "kullanıcıad", "kullaniciad", "kullanıcı ad", "kullanici ad", "loginname",
           "login_name"):
        return "username"

    # --- 4) Ad / soyad / unvan (serbest metin) ---
    if has("surname", "lastname", "last_name", "last-name", "familyname", "family_name",
           "family-name", "soyad", "soyisim", "firstname", "first_name", "first-name",
           "givenname", "given_name", "fname", "lname", "fullname", "full_name",
           "full-name", "namesurname", "ad soyad", "adsoyad", "adınız", "adiniz",
           "isim", "isminiz", "your name", "yourname"):
        return "name"

    # --- 5) Adres / lokasyon / kurum ---
    if has("address", "adres", "street", "sokak", "mahalle", "cadde", "billing",
           "shipping", "apartment", "building", "city", "şehir", "sehir", "town",
           "ilçe", "ilce", "district", "province", "country", "ülke", "ulke",
           "company", "organization", "organisation", "firma", "şirket", "sirket",
           "kurum"):
        return "address"

    # --- 6) Sayısal alanlar (telefon dışı): posta/yaş/miktar/kimlik no ---
    if has("zip", "postal", "postcode", "posta kod", "postakod", "posta_kod", "zipcode",
           "plz", "age", "yaş", "quantity", "qty", "adet", "miktar", "amount", "tutar",
           "price", "fiyat", "stok", "stock", "tckn", "kimlik no", "kimlikno",
           "national id", "nationalid", "ssn", "vergi no", "vergino"):
        return "numeric"

    # --- 7) Doğum tarihi ---
    if has("birth", "dob", "doğum", "dogum", "bday", "birthday", "dateofbirth",
           "date_of_birth"):
        return "birthdate"

    # --- 8) Çekiliş / kupon / promosyon / davet kodu ---
    if has("raffle", "çekiliş", "cekilis", "draw", "lottery", "kupon", "coupon", "promo",
           "promocode", "promo_code", "indirim kod", "discount", "giftcard", "gift_card",
           "voucher", "referral", "davet kod", "invite", "referans"):
        return "raffle"

    # --- 9) URL / link alanları ---
    if t == "url" or has("website", "homepage", "weburl", "web site", " url", "url ",
           "redirect", "return ", "callback", "goto", "site adres"):
        return "url"

    # --- 10) Arama / mesaj-yorum (textarea dahil) ---
    if str(meta.get("name") or "").lower() == "q" or has("search", "query", "arama",
           "filter", "keyword"):
        return "search"
    if meta.get("tag") == "textarea" or has("comment", "message", "mesaj", "review",
           "feedback", "bio", "about", "description", "açıklama", "aciklama", "content",
           "body", "post", "yorum", "note", "subject", "konu", "başlık", "baslik",
           "detay", "title"):
        return "comment"

    return "generic"


__all__ = [
    'BrowserCrawlConfig',
    'BrowserCrawlResult',
    'BrowserCrawler',
    'should_use_browser_crawler',
]
