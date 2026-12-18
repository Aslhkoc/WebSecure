"""
websecure.scanners.dom_xss
--------------------------
DOM-based XSS scanner using Playwright.
Detects XSS that only fires in browser context (not visible in raw HTTP response).

Includes:
  - DOMXSSScanner        — payload injection into URL params / fragment / storage / postMessage
  - DOMXSSMonkeyPatchProber — JS sink override via add_init_script + canary tracking
  - PostMessageInterceptionProber — postMessage origin-check bypass detection
  - StoredXSSCorrelator  — multi-endpoint stored XSS correlation
"""
from __future__ import annotations
import asyncio
import re
import logging
import random
import string
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse, urlencode, parse_qsl

from websecure.core.payloads import get_payloads
from websecure.scanners.base import BaseScanner
from websecure.core.egress import browser_launch_options

_logger = logging.getLogger(__name__)


def _new_browser_loop() -> asyncio.AbstractEventLoop:
    """Tarayıcı aşamaları için olay döngüsü.

    Bütçe dolunca _within_deadline bir sayfa işlemini iptal eder; tarayıcı kapanırken
    Playwright'ın içindeki sahipsiz future TargetClosedError ile biter ve asyncio
    bunu "Future exception was never retrieved" ERROR'u olarak basıyordu. Bu
    BEKLENEN kapanış gürültüsü debug'a indirilir; diğer tüm hatalar aynen raporlanır.
    """
    loop = asyncio.new_event_loop()

    def _handler(lp, context):
        exc = context.get("exception")
        if exc is not None and type(exc).__name__ == "TargetClosedError":
            _logger.debug("[dom_xss] Kapanışta iptal edilen sayfa işlemi: %r", exc)
            return
        lp.default_exception_handler(context)

    loop.set_exception_handler(_handler)
    return loop


async def _within_deadline(coro, deadline: Optional[float]) -> bool:
    """coro'yu kalan bütçeyle sınırla. Bütçe bittiyse False (çağıran döngüyü keser).

    Üç tarayıcı aşaması (ana tarama + MonkeyPatch + postMessage) × 20 sayfa hiçbir
    bütçe olmadan koşuyordu; faz tavanı dolunca TÜM faz terk ediliyordu. Paylaşılan
    son tarih aşamaları faz tavanından önce temiz durdurur, biten iş korunur.
    """
    if deadline is None:
        await coro
        return True
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        coro.close()
        return False
    try:
        await asyncio.wait_for(coro, timeout=remaining)
    except asyncio.TimeoutError:
        return False
    return True

try:
    from playwright.async_api import async_playwright
    _PLAYWRIGHT_AVAILABLE = True
except ImportError:
    _PLAYWRIGHT_AVAILABLE = False



# DOM-specific canary payloads (used when get_payloads returns nothing)
_DOM_PAYLOADS_FALLBACK = [
    "<img src=x onerror=console.error('DOMXSS_{CANARY}')>",
    "<svg onload=console.error('DOMXSS_{CANARY}')>",
    "javascript:console.error('DOMXSS_{CANARY}')",
    "'-console.error('DOMXSS_{CANARY}')-'",
    "\"><script>console.error('DOMXSS_{CANARY}')</script>",
    "{{constructor.constructor('console.error(\"DOMXSS_{CANARY}\")')()}}",   # Angular
    "${console.error('DOMXSS_{CANARY}')}",                                   # Template literal
    "</script><script>console.error('DOMXSS_{CANARY}')</script>",
    "'><img src=x onerror=console.error('DOMXSS_{CANARY}')>",
    "<details open ontoggle=console.error('DOMXSS_{CANARY}')>",
    "<input autofocus onfocus=console.error('DOMXSS_{CANARY}')>",
]


_RE_DIALOG_CALL = re.compile(r"\b(?:alert|confirm|prompt)\s*(?:\([^()]*\)|`[^`]*`)")


def _get_dom_payloads(canary: str) -> List[str]:
    """Kanaryalı DOM XSS payload'ları: önce yerel kanaryalı set, sonra merkezi depo.

    Tespit YALNIZ kanaryayla olur (console'da ya da DOM'da 'DOMXSS_<canary>'). Eskiden
    merkezi depo (438 payload, HİÇBİRİ {CANARY} taşımıyor: alert(1)…) dolu olduğu için
    yerel kanaryalı set hiç kullanılmıyordu → sorgu parametreli DOM XSS HİÇBİR hedefte
    tespit edilemiyordu (O7b: Juice /#/search?q= çalıştı ama raporlanmadı). Merkezi
    payload'lardaki alert/confirm/prompt çağrısı kanaryalı console.error ile değiştirilir;
    çağrı içermeyenler (tespit edilemez) atlanır.
    """
    sink = f"console.error('DOMXSS_{canary}')"
    result: List[str] = [p.replace("{CANARY}", canary) for p in _DOM_PAYLOADS_FALLBACK]
    for p in get_payloads("xss") or []:
        if "{CANARY}" in p:
            result.append(p.replace("{CANARY}", canary))
            continue
        q = _RE_DIALOG_CALL.sub(sink, p)
        if q != p:
            result.append(q)
    return list(dict.fromkeys(result))


def _gen_canary() -> str:
    return "ws" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


class DOMXSSScanner(BaseScanner):
    """
    Playwright-based DOM XSS scanner.
    Injects payloads into URL params, fragments, and postMessage handlers,
    then monitors console output and DOM changes for XSS indicators.
    """

    name = "dom_xss"
    phase = "browser"
    # Üç tarayıcı aşamasının PAYLAŞTIĞI toplam bütçe — faz tavanının (240s) altında.
    _SCAN_BUDGET_S: float = 210.0

    def __init__(self, session=None, results: Dict = None, debug: bool = False,
                 timeout_ms: int = 8000):
        super().__init__(session, results, debug)
        self._deadline: Optional[float] = None
        self.timeout_ms = timeout_ms
        self._seen_dom_findings: set = set()  # (url_path, param_name) dedup

    def run(self, target: str, **kwargs):
        """Sync entry point."""
        if not _PLAYWRIGHT_AVAILABLE:
            _logger.warning("[DOMXSSScanner] Playwright not available, skipping")
            return
        endpoints = kwargs.get("endpoints") or [target]
        self._deadline = time.monotonic() + self._SCAN_BUDGET_S
        try:
            loop = _new_browser_loop()
            loop.run_until_complete(self._async_scan_all(endpoints))
            loop.close()
        except Exception as exc:
            _logger.warning(f"[DOMXSSScanner] Event loop error: {exc!r}")

        # --- MonkeyPatch prober: JS sink override + canary injection ------
        try:
            monkey_prober = DOMXSSMonkeyPatchProber(
                session=self.session,
                results=self.results,
                debug=self.debug,
                timeout_ms=self.timeout_ms,
            )
            monkey_prober.run(target, endpoints=endpoints, deadline=self._deadline)
        except Exception as exc:
            _logger.warning(f"[DOMXSSScanner] MonkeyPatchProber error: {exc!r}")

        # --- PostMessage interception prober ------------------------------
        try:
            pm_prober = PostMessageInterceptionProber(
                session=self.session,
                results=self.results,
                debug=self.debug,
                timeout_ms=self.timeout_ms,
            )
            pm_prober.run(target, endpoints=endpoints, deadline=self._deadline)
        except Exception as exc:
            _logger.warning(f"[DOMXSSScanner] PostMessageInterceptionProber error: {exc!r}")

        # --- DOM Clobbering tespiti (HTTP-tabanlı, Playwright gerektirmez) --
        try:
            self._test_dom_clobbering_http(target)
        except Exception as exc:
            _logger.warning(f"[DOMXSSScanner] DOM clobbering probe error: {exc!r}")

        # --- Adım 4: Stored XSS multi-endpoint correlation ----------------
        write_eps: List[Dict] = kwargs.get("write_endpoints") or []
        read_eps: List[str]   = kwargs.get("read_endpoints")  or endpoints
        if write_eps and self.session:
            correlator = StoredXSSCorrelator(timeout_ms=self.timeout_ms)
            for finding in correlator.correlate(write_eps, read_eps, self.session):
                self._report(
                    finding["write_url"],
                    finding["write_param"],
                    finding["payload"],
                    finding["evidence"],
                )

    async def _async_scan_all(self, endpoints: List[str]):
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(**browser_launch_options(session=self.session))
            context = await browser.new_context()
            page = await context.new_page()
            for url in endpoints[:20]:  # Limit to 20 endpoints
                if not await _within_deadline(self._scan_url(page, url), self._deadline):
                    _logger.info("[DOMXSSScanner] Tarama bütçesi doldu — ana tarama durdu")
                    break
            await browser.close()

    @staticmethod
    def _fragment_route(parsed) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
        """Hash yönlendirmeli SPA rotası "#/search?q=1" → ("/search", [("q","1")]).

        Bu parametreler sunucuya hiç gitmez (fragment); istemci yönlendiricisi okur ve
        DOM'a yazar → DOM XSS'in asıl kaynağı. Eskiden yalnız parsed.query okunuyordu,
        /#/search?q= "parametresiz" sayılıyordu (O7b: Juice arama DOM XSS'i kaçtı).
        """
        frag = parsed.fragment or ""
        if not frag.startswith("/") or "?" not in frag:
            return None
        route, _, fq = frag.partition("?")
        fparams = parse_qsl(fq, keep_blank_values=True)
        return (route, fparams) if fparams else None

    def _server_reflects(self, test_url: str, payload: str) -> bool:
        """Payload sunucunun HAM yanıtında kaçışsız mı? (JS çalışmadan önce)"""
        if self.session is None:
            return False
        try:
            body = self.session.get(test_url, timeout=10).text or ""
        except Exception as exc:
            _logger.debug("[DOMXSSScanner] ham yanıt alınamadı %s: %r", test_url, exc)
            return False
        return payload in body

    def _inject(self, parsed, params, param_name: str, payload: str, route: Optional[str]) -> str:
        new_params = dict(params)
        new_params[param_name] = payload
        if route is not None:
            return urlunparse(parsed._replace(fragment=f"{route}?{urlencode(new_params)}"))
        return urlunparse(parsed._replace(query=urlencode(new_params)))

    async def _scan_url(self, page, url: str):
        parsed = urlparse(url)
        params = parse_qsl(parsed.query)
        route: Optional[str] = None
        if not params:
            _fr = self._fragment_route(parsed)
            if _fr:
                route, params = _fr

        if not params:
            # No query params — test all alternative DOM sources
            await self._test_fragment(page, url)
            await self._test_window_name(page, url)
            await self._test_localstorage(page, url)
            await self._test_postmessage(page, url)
            return

        for param_name, _ in params:
            canary = _gen_canary()
            dom_payloads = _get_dom_payloads(canary)

            # 5 çeşit payload dene, her biri farklı teknik
            _diverse = [
                next((p for p in dom_payloads if "<img" in p), dom_payloads[0]),
                next((p for p in dom_payloads if "<svg" in p or "onload" in p.lower()), dom_payloads[min(1, len(dom_payloads)-1)]),
                next((p for p in dom_payloads if "script" in p.lower()), dom_payloads[min(2, len(dom_payloads)-1)]),
                next((p for p in dom_payloads if "onerror" in p.lower()), dom_payloads[min(3, len(dom_payloads)-1)]),
                next((p for p in dom_payloads if "alert" in p.lower()), dom_payloads[min(4, len(dom_payloads)-1)]),
            ]
            _diverse = list(dict.fromkeys(_diverse))  # deduplicate preserving order

            found = None
            for payload in _diverse:
                test_url = self._inject(parsed, params, param_name, payload, route)
                found = await self._navigate_and_check(page, test_url, canary, param_name)
                if found:
                    break

            # Sunucu payload'ı ham HTML'e yansıtıyorsa bu REFLECTED XSS'tir (xss tarayıcısının
            # sahası) — DOM XSS diye ikinci kez raporlama. Fragment payload'ı sunucuya hiç
            # gitmediğinden istemci-rotasında bu kontrol gerekmez.
            if found and route is None and self._server_reflects(test_url, payload):
                _logger.debug("[DOMXSSScanner] sunucu yansıması (reflected XSS) — DOM değil: %s", url)
                found = None

            if found:
                _dom_key = (urlparse(url).path + (f"#{route}" if route else ""), param_name)
                if _dom_key not in self._seen_dom_findings:
                    self._seen_dom_findings.add(_dom_key)
                    self._report(url, param_name, payload, found)

        # Also test fragment and postMessage on parametrised pages (istemci rotasında
        # fragment zaten rota — üstüne "#payload" eklemek anlamsız URL üretir)
        if route is None:
            await self._test_fragment(page, url)
        await self._test_postmessage(page, url)

    async def _test_fragment(self, page, url: str):
        """Test hash-based DOM XSS (location.hash sources)."""
        _key = (url, "#fragment")
        if _key in self._seen_dom_findings:
            return
        canary = _gen_canary()
        payload = f"<img src=x onerror=console.error('DOMXSS_{canary}')>"
        test_url = url.rstrip("/") + f"#{payload}"
        found = await self._navigate_and_check(page, test_url, canary, "#fragment")
        if found:
            self._seen_dom_findings.add(_key)
            self._report(url, "#fragment", payload, found)

    async def _test_window_name(self, page, url: str):
        """Test window.name as a DOM XSS source."""
        canary = _gen_canary()
        payload = f"<img src=x onerror=console.error('DOMXSS_{canary}')>"
        try:
            # Set window.name to the payload, then navigate — window.name persists across navigations
            await page.evaluate(f"window.name = {repr(payload)}")
            found = await self._navigate_and_check(page, url, canary, "window.name")
            if found:
                self._report(url, "window.name", payload, found)
        except Exception as exc:
            _logger.debug(f"[DOMXSSScanner] window.name test error on {url}: {exc!r}")

    async def _test_localstorage(self, page, url: str):
        """Test localStorage/sessionStorage as DOM XSS sources."""
        canary = _gen_canary()
        payload = f"<img src=x onerror=console.error('DOMXSS_{canary}')>"
        storage_keys = ["xss", "data", "token", "user", "payload", "q", "search", "redirect"]
        try:
            await page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            for key in storage_keys:
                await page.evaluate(f"""
                    () => {{
                        try {{
                            localStorage.setItem({repr(key)}, {repr(payload)});
                            sessionStorage.setItem({repr(key)}, {repr(payload)});
                        }} catch(e) {{}}
                    }}
                """)
            # Reload to trigger any code that reads storage on load
            found = await self._navigate_and_check(page, url, canary, "localStorage/sessionStorage")
            if found:
                self._report(url, "localStorage/sessionStorage", payload, found)
            # Clean up
            await page.evaluate("() => { try { localStorage.clear(); sessionStorage.clear(); } catch(e) {} }")
        except Exception as exc:
            _logger.debug(f"[DOMXSSScanner] localStorage test error on {url}: {exc!r}")

    async def _test_postmessage(self, page, url: str):
        """Test postMessage-based DOM XSS (event.data sink).

        FALSE-POSITIVE FIX (2026-06-20): eski kod KENDİ 'message' listener'ını
        ekleyip canary'yi aynı pencereye post ediyor, listener tetiklenince
        "DOM XSS" raporluyordu. Bir pencere kendine post ettiği mesajı HER ZAMAN
        alır → her HTML sayfası sahte "DOM XSS (postMessage)" oluyordu (raporun 20
        High DOM XSS'inin kaynağı; hepsi 403-ban'lı /admin, /auth/* sayfalarında).
        Mesajın ALINMASI zafiyet DEĞİLDİR. Artık yalnız canary'yi post ederiz ve
        SAYFANIN KENDİ handler'ı onu gerçek bir sink'e (JS yürütme / DOM yazımı)
        akıtırsa rapor ederiz. Kendi listener'ımızı EKLEMEYİZ.
        """
        _key = (url, "postMessage")
        if _key in self._seen_dom_findings:
            return
        canary = _gen_canary()
        payloads = [
            f"<img src=x onerror=console.error('DOMXSS_{canary}')>",
            f"javascript:console.error('DOMXSS_{canary}')",
            f"DOMXSS_{canary}",
        ]
        console_hits: List[str] = []

        def on_console(msg):
            try:
                if canary in msg.text:
                    console_hits.append(f"console.{msg.type}: {msg.text[:120]}")
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "scanners.dom_xss.on_console", _swallowed)

        page.on("console", on_console)
        try:
            await page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            await page.wait_for_timeout(500)
            for payload in payloads:
                # Canary'yi yalnız POST et — kendi listener'ımızı kurmuyoruz.
                # Sayfanın handler'ı varsa ve e.data'yı bir sink'e akıtırsa,
                # ya console (yürütme) ya da DOM'a yazım gerçekleşir.
                await page.evaluate(f"""
                    () => {{
                        try {{ window.postMessage({repr(payload)}, '*'); }} catch(e) {{}}
                        try {{ window.postMessage({{type: 'data', data: {repr(payload)}}}, '*'); }} catch(e) {{}}
                        try {{ window.postMessage({{message: {repr(payload)}}}, '*'); }} catch(e) {{}}
                    }}
                """)
                await page.wait_for_timeout(500)
                if console_hits:
                    self._seen_dom_findings.add(_key)
                    self._report(url, "postMessage", payload,
                                 f"postMessage → JS execution: {console_hits[0]}")
                    return
                # Sayfanın handler'ı canary'yi DOM'a (innerHTML) yazdı mı?
                wrote = await page.evaluate(f"""
                    () => {{
                        const canary = {repr('DOMXSS_' + canary)};
                        const body = document.body ? document.body.innerHTML : '';
                        return body.indexOf(canary) !== -1 ? 'canary_written_to_dom' : null;
                    }}
                """)
                if wrote:
                    self._seen_dom_findings.add(_key)
                    self._report(url, "postMessage", payload,
                                 f"postMessage → DOM sink: {wrote}")
                    return
        except Exception as exc:
            _logger.debug(f"[DOMXSSScanner] postMessage test error on {url}: {exc!r}")
        finally:
            try:
                page.remove_listener("console", on_console)
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "scanners.dom_xss._test_postmessage", _swallowed)

    @staticmethod
    async def _leave_same_document(page, url: str) -> None:
        """Hedef, açık sayfadan yalnız #fragment ile ayrılıyorsa önce about:blank'e git.

        Aynı belgede yalnız hash değişince tarayıcı sayfayı YENİDEN YÜKLEMEZ (goto
        same-document navigation): SPA bileşeni yeniden kurulmaz, payload hiç
        işlenmez. Tek sekmede ardışık /#/rota?x= hedefleri bu yüzden kaçıyordu
        (O7b kimlikli Juice: /#/search tek başına bulunuyor, listede bulunmuyordu).
        """
        try:
            cur = page.url or ""
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "scanners.dom_xss._leave_same_document", _swallowed)
            return
        if "#" in url and cur.split("#")[0] == url.split("#")[0]:
            try:
                await page.goto("about:blank")
            except Exception as exc:
                _logger.debug("[DOMXSSScanner] about:blank geçişi başarısız: %r", exc)

    async def _navigate_and_check(self, page, url: str, canary: str, param: str) -> Optional[str]:
        """Navigate to URL and check for XSS execution. Returns evidence or None."""
        console_hits = []

        def on_console(msg):
            if canary in msg.text:
                console_hits.append(f"console.{msg.type}: {msg.text}")

        page.on("console", on_console)

        try:
            await self._leave_same_document(page, url)
            _resp = await page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            # Blok/hata sayfasında (403/401/5xx) tarama yapma — uygulamanın gerçek
            # DOM'u değil, WAF/hata sayfası. Aksi halde ban'lı URL'lerde sahte bulgu.
            _status = getattr(_resp, "status", None)
            if _status is not None and (_status in (401, 403) or _status >= 500):
                _logger.debug("[DOMXSSScanner] blok/hata sayfası (HTTP %s) atlandı: %s", _status, url)
                return None
            await page.wait_for_timeout(1000)

            # Check console for canary execution
            if console_hits:
                return f"JS execution via console: {console_hits[0]}"

            # Kanarya YÜRÜTÜLEBİLİR bir bağlama enjekte edildi mi? (CSP yürütmeyi
            # engellese bile sink kanıtı). Yalnız metin olarak görünmesi (escape'li
            # yansıma, "Sonuçlar: <img…>") DOM XSS DEĞİL — eski innerHTML.includes
            # kontrolü her kanaryalı payload'da bunu sahte High'a çevirirdi.
            dom_check = await page.evaluate(f"""
                () => {{
                    const canary = '{canary}';
                    for (const el of document.querySelectorAll('*')) {{
                        for (const at of Array.from(el.attributes || [])) {{
                            const n = at.name.toLowerCase(), v = at.value || '';
                            if (!v.includes(canary)) continue;
                            if (n.startsWith('on')) return 'handler_attribute_injected';
                            if (['href', 'src', 'action', 'formaction'].includes(n)
                                && /^\\s*javascript:/i.test(v)) return 'javascript_url_injected';
                        }}
                    }}
                    return null;
                }}
            """)
            if dom_check:
                return f"DOM context: {dom_check}"

            # Test postMessage injection — post the canary, then check whether the
            # PAGE's OWN handler routes it into a dangerous sink (JS execution via
            # console, or written into the DOM/innerHTML). Mere receipt of the
            # message is NOT a vulnerability.
            #
            # FALSE-POSITIVE FIX: the old code added its OWN 'message' listener,
            # posted the canary to the same window, then returned a "High DOM XSS"
            # whenever that listener fired — which it ALWAYS does on every page
            # (a window receives messages it posts to itself). That made every
            # crawled HTML URL a confirmed DOM XSS (e.g. /_next, /auth/reset-password
            # were both flagged here with identical evidence). It proved nothing
            # about the page's handling. We now only flag a real sink.
            # postMessage AYRI bir kanarya taşır: URL payload'ının kanaryası sayfada
            # (escape'li metin olarak bile) zaten görünebilir → aynı kanaryayla
            # "DOM'a yazıldı" her yansıtan sayfada sahte High olurdu (O7b tur-3 e2e FP).
            pm_canary = canary + "pm"
            await page.evaluate(f"""
                () => {{ try {{ window.postMessage('{pm_canary}', '*'); }} catch (e) {{}} }}
            """)
            await page.wait_for_timeout(400)
            if any(pm_canary in h for h in console_hits):
                return f"postMessage -> JS execution: {console_hits[-1]}"
            post_dom = await page.evaluate(f"""
                () => {{
                    const canary = '{pm_canary}';
                    const body = document.body ? document.body.innerHTML : '';
                    // HIT only if the page's handler wrote our canary INTO the DOM
                    // (innerHTML sink) — i.e. a real, attacker-controllable sink.
                    return body.includes(canary) ? 'canary_written_to_dom' : null;
                }}
            """)
            if post_dom:
                return f"postMessage DOM sink: {post_dom}"

        except Exception as exc:
            _logger.debug(f"[DOMXSSScanner] Navigate error on {url}: {exc!r}")
        finally:
            page.remove_listener("console", on_console)

        return None

    def _report(self, url: str, param: str, payload: str, evidence: str):
        finding = {
            "type": "DOM XSS",
            "severity": "High",
            "url": url,
            "parameter": param,
            "payload": payload,
            "evidence": evidence,
            "verified": True,
            "confidence": "high",
        }
        self.add("offensive", finding)  # self.add() already calls add_result() internally
        _logger.warning(f"[DOMXSSScanner] DOM XSS found: {url} param={param}")

    def _test_dom_clobbering_http(self, url: str) -> None:
        """DOM Clobbering — id/name çakışan HTML enjekte et, kaynak kodda sink ara (Playwright gerektirmez)."""
        import re as _re
        from urllib.parse import urlparse as _up, parse_qsl as _pqsl, urlencode as _ue, urlunparse as _uup

        parsed = _up(url)
        params = _pqsl(parsed.query)
        if not params:
            return

        clobber_payloads = [
            '<a id="x"><a id="x" name="y" href="javascript:alert(1)">',
            '<form id="config"><input name="token" value="CLOBBERED">',
            '<a id="location" href="javascript:alert(document.domain)">',
            '<img id="XMLHttpRequest" name="open">',
            '<a id="document"><a id="document" name="cookie">',
            '<form name="window"><input name="fetch" value="clobbered">',
        ]
        sink_patterns = [
            r'document\[id\]', r'window\[name\]',
            r'document\.getElementById\(',
            r'innerHTML\s*=', r'location\s*=\s*[a-z]',
            r'eval\(.*id', r'src\s*=\s*(?:id|name|data)',
        ]

        for param, _ in params[:3]:
            for payload in clobber_payloads:
                test_url = _uup(parsed._replace(query=_ue(
                    [(k, payload if k == param else v) for k, v in params]
                )))
                try:
                    resp = self.session.get(test_url, timeout=8)
                    body = resp.text or ""
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "scanners.dom_xss._test_dom_clobbering_http", _swallowed)
                    continue
                if payload[:30].lower() in body.lower():
                    for sink in sink_patterns:
                        if _re.search(sink, body, _re.IGNORECASE):
                            self.report_finding(
                                vuln_type="DOM Clobbering (Reflected + Dangerous Sink)",
                                url=url, param=param, payload=payload,
                                severity="High",
                                evidence=f"Payload reflected and sink '{sink}' found in source",
                            )
                            return


def run(target: str, session=None, results=None, debug=False, **kwargs):
    scanner = DOMXSSScanner(session=session, results=results, debug=debug)
    scanner.run(target, **kwargs)


# ===========================================================================
# DOMXSSMonkeyPatchProber — JS sink override via add_init_script
# ===========================================================================

# Canary constant — unique enough to avoid false positives
_MONKEY_CANARY = "__WEBSECURE_DOMXSS_789__"

# Common parameter names used for canary injection
_CANARY_PARAM_NAMES = [
    "q", "s", "id", "url", "redirect", "next", "return",
    "ref", "path", "data", "input", "term", "search",
]

# URL-encoded and alternate encoding variants of the canary
_CANARY_ENCODED_VARIANTS = [
    _MONKEY_CANARY,                                     # raw
    "%5F%5FWEBSECURE%5FDOMXSS%5F789%5F%5F",            # URL-encoded
    "&#95;&#95;WEBSECURE&#95;DOMXSS&#95;789&#95;&#95;",  # HTML entities
]

# JavaScript injected as init script to override dangerous sinks
_MONKEY_PATCH_JS = r"""
(function () {
    window.__domxss_hits__ = [];

    // FALSE-POSITIVE GUARD: Playwright'in page.evaluate() mekanizması, canary'yi
    // gönderen probe fonksiyonumuzun KAYNAĞINI (içinde '__WEBSECURE_DOMXSS_789__'
    // string literali geçen ok-fonksiyonu) eval/Function üzerinden çalıştırır.
    // Bu, sayfanın canary'yi bir sink'e akıtması DEĞİL — kendi enjeksiyon
    // harness'ımızın eval'e çarpmasıdır. Gerçek bir sink'te `val` çıplak canary
    // (veya sayfanın sardığı küçük bir parça) olur; bizim probe'umuzun imzası
    // (window.postMessage / addEventListener('message' / __pm_ / __domxss) ASLA
    // gerçek bir saldırı yükünün parçası olmaz. Bu imzayı taşıyan code-exec
    // sink kayıtlarını ele.
    function _isSelfHarness(val) {
        var s = String(val);
        return s.indexOf('window.postMessage') !== -1
            || s.indexOf("addEventListener('message'") !== -1
            || s.indexOf('__pm_intercept') !== -1
            || s.indexOf('__pm_listeners') !== -1
            || s.indexOf('__domxss_hits__') !== -1;
    }

    function _record(sink, val) {
        window.__domxss_hits__.push({sink: sink, val: String(val).slice(0, 200)});
    }

    // Yalnızca code-exec sink'leri (eval/Function/setTimeout/setInterval) için:
    // self-harness değilse kaydet. DOM sink'leri (innerHTML vb.) doğrudan _record.
    function _recordExec(sink, val) {
        if (_isSelfHarness(val)) return;
        _record(sink, val);
    }

    // --- Element.prototype.innerHTML ---
    var _descInner = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (_descInner && _descInner.set) {
        Object.defineProperty(Element.prototype, 'innerHTML', {
            get: _descInner.get,
            set: function(v) {
                if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
                    _record('innerHTML', v);
                return _descInner.set.call(this, v);
            },
            configurable: true
        });
    }

    // --- Element.prototype.outerHTML ---
    var _descOuter = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
    if (_descOuter && _descOuter.set) {
        Object.defineProperty(Element.prototype, 'outerHTML', {
            get: _descOuter.get,
            set: function(v) {
                if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
                    _record('outerHTML', v);
                return _descOuter.set.call(this, v);
            },
            configurable: true
        });
    }

    // --- document.write ---
    var _origWrite = document.write.bind(document);
    document.write = function(v) {
        if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
            _record('document.write', v);
        return _origWrite(v);
    };

    // --- eval ---
    var _origEval = window.eval;
    window.eval = function(v) {
        if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
            _recordExec('eval', v);
        return _origEval(v);
    };

    // --- Function constructor ---
    var _origFunction = window.Function;
    window.Function = function() {
        var args = Array.prototype.slice.call(arguments);
        for (var i = 0; i < args.length; i++) {
            if (String(args[i]).indexOf('__WEBSECURE_DOMXSS_789__') !== -1) {
                _recordExec('Function', args[i]);
                break;
            }
        }
        return _origFunction.apply(this, args);
    };
    window.Function.prototype = _origFunction.prototype;

    // --- setTimeout ---
    var _origSetTimeout = window.setTimeout;
    window.setTimeout = function(fn) {
        if (typeof fn === 'string' && fn.indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
            _recordExec('setTimeout', fn);
        return _origSetTimeout.apply(this, arguments);
    };

    // --- setInterval ---
    var _origSetInterval = window.setInterval;
    window.setInterval = function(fn) {
        if (typeof fn === 'string' && fn.indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
            _recordExec('setInterval', fn);
        return _origSetInterval.apply(this, arguments);
    };

    // --- location.href ---
    var _descHref = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
    if (_descHref && _descHref.set) {
        Object.defineProperty(Location.prototype, 'href', {
            get: _descHref.get,
            set: function(v) {
                if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
                    _record('location.href', v);
                return _descHref.set.call(this, v);
            },
            configurable: true
        });
    }

    // --- location.assign ---
    var _origAssign = location.assign.bind(location);
    try {
        location.assign = function(v) {
            if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
                _record('location.assign', v);
            return _origAssign(v);
        };
    } catch(e) {}

    // --- localStorage.setItem ---
    var _origLSSet = localStorage.setItem.bind(localStorage);
    try {
        localStorage.setItem = function(k, v) {
            if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
                _record('localStorage.setItem', v);
            return _origLSSet(k, v);
        };
    } catch(e) {}

    // --- sessionStorage.setItem ---
    var _origSSSet = sessionStorage.setItem.bind(sessionStorage);
    try {
        sessionStorage.setItem = function(k, v) {
            if (String(v).indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
                _record('sessionStorage.setItem', v);
            return _origSSSet(k, v);
        };
    } catch(e) {}

    // --- postMessage source tracking ---
    window.addEventListener('message', function(e) {
        var d = String(typeof e.data === 'object' ? JSON.stringify(e.data) : e.data);
        if (d.indexOf('__WEBSECURE_DOMXSS_789__') !== -1)
            _record('postMessage_received', d);
    });
})();
"""

# JavaScript for postMessage interception prober
_POSTMESSAGE_INTERCEPT_JS = r"""
(function() {
    window.__pm_intercept_hits__ = [];
    window.__pm_listeners__ = [];
    var _origAEL = window.addEventListener;
    window.addEventListener = function(type, handler, opts) {
        if (type === 'message') {
            window.__pm_listeners__.push({
                handler: handler.toString().slice(0, 300),
                hasOriginCheck: handler.toString().indexOf('origin') !== -1
            });
            var wrapped = function(e) {
                var d = String(typeof e.data === 'object' ? JSON.stringify(e.data) : e.data);
                if (d.indexOf('__WEBSECURE_DOMXSS_789__') !== -1) {
                    window.__pm_intercept_hits__.push({
                        listener: handler.toString().slice(0, 200),
                        hasOriginCheck: handler.toString().indexOf('origin') !== -1,
                        data: d.slice(0, 200)
                    });
                }
                return handler.apply(this, arguments);
            };
            return _origAEL.call(this, type, wrapped, opts);
        }
        return _origAEL.apply(this, arguments);
    };
})();
"""


# FALSE-POSITIVE GUARD (2026-06-21 → genişletildi 2026-06-23): aşağıdaki "sink"
# adları GERÇEK bir JS YÜRÜTME sink'i DEĞİL — kanary onlara aksa bile kod çalışmaz,
# dolayısıyla tek başlarına DOM XSS KANITI değildir:
#   • postMessage_received    → yalnız 'message' dinleyicisinin canary'yi ALDIĞINI
#                               gösteren makbuz (satır-669 kendi dinleyicimiz her
#                               postMessage canary'sinde tetiklenir).
#   • localStorage.setItem    → DEPOLAMA yazımı; veriyi saklamak çalıştırmak değildir.
#   • sessionStorage.setItem  → DEPOLAMA yazımı; aynı şekilde zararsız.
#   • location.href / .assign → NAVİGASYON; kanary'miz `javascript:`/`data:` şeması
#                               DEĞİL (düz işaretçi) → açık-yönlendirme adayı olabilir
#                               ama XSS yürütmesi değildir.
# GERÇEK DOM XSS, verinin innerHTML/outerHTML/document.write/eval/Function/
# setTimeout(string)/setInterval(string) gibi YÜRÜTME sink'ine aktığını gerektirir
# (bunlar `_record`/`_recordExec` ile aynı listeye yazılır ve burada KORUNUR).
# 2026-06-23 (atlassian.com denetimi): SPA'lar URL parametrelerini rutin olarak
# localStorage.setItem'e yazar → bu küme elenmeden 19 sahte "Critical DOM XSS"
# (param=localStorage.setItem) üretiliyordu. Bu kümeyi Critical sink yolundan eleriz;
# eğer aynı veri AYRICA bir yürütme sink'ine de akarsa o hit ayrı kaydedilir ve kalır.
_RECEIPT_ONLY_SINKS = frozenset({
    "postMessage_received",
    "localStorage.setItem",
    "sessionStorage.setItem",
    "location.href",
    "location.assign",
})


def _drop_receipt_only_hits(hits):
    """__domxss_hits__ listesinden YÜRÜTME-olmayan (FP) sink kayıtlarını eler."""
    if not isinstance(hits, list):
        return []
    return [h for h in hits
            if isinstance(h, dict) and str(h.get("sink", "")) not in _RECEIPT_ONLY_SINKS]


class DOMXSSMonkeyPatchProber(BaseScanner):
    """
    JS sink override via Playwright add_init_script + canary injection.

    Strategy:
    1. Inject a monkey-patch init script that overrides dangerous JS sinks
       (innerHTML, outerHTML, document.write, eval, Function, setTimeout,
        setInterval, location.href, location.assign, localStorage.setItem,
        sessionStorage.setItem) to record canary hits in window.__domxss_hits__.
    2. Navigate to URL with canary injected into all common query params,
       hash fragment, and storage.
    3. After load, inspect window.__domxss_hits__ — any hit → Critical finding.

    Single Responsibility: only monkey-patch + canary probe logic.
    """

    name = "dom_xss_monkey"
    phase = "browser"

    def __init__(self, session=None, results: Dict = None, debug: bool = False,
                 timeout_ms: int = 8000):
        super().__init__(session, results, debug)
        self.timeout_ms = timeout_ms

    def run(self, target: str, **kwargs) -> None:
        """Sync entry point."""
        if not _PLAYWRIGHT_AVAILABLE:
            _logger.warning("[DOMXSSMonkeyPatchProber] Playwright not available, skipping")
            return
        endpoints = kwargs.get("endpoints") or [target]
        self._deadline = kwargs.get("deadline")
        try:
            loop = _new_browser_loop()
            loop.run_until_complete(self._async_run(endpoints))
            loop.close()
        except Exception as exc:
            _logger.warning(f"[DOMXSSMonkeyPatchProber] Event loop error: {exc!r}")

    async def _async_run(self, endpoints: List[str]) -> None:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(**browser_launch_options(session=self.session))
            context = await browser.new_context()
            # Inject the monkey-patch on every page before any scripts run
            await context.add_init_script(script=_MONKEY_PATCH_JS)
            page = await context.new_page()
            for url in endpoints[:20]:
                if not await _within_deadline(self._probe_url(page, url), self._deadline):
                    break
            await browser.close()

    async def _probe_url(self, page, url: str) -> None:
        """Probe a single URL with all canary encoding variants."""
        parsed = urlparse(url)
        existing_params = dict(parse_qsl(parsed.query))

        # Build all param name candidates: existing + common param names
        param_names = list(existing_params.keys()) or _CANARY_PARAM_NAMES

        for variant in _CANARY_ENCODED_VARIANTS:
            # 1. Inject canary into all param names simultaneously
            injected_params = {p: variant for p in param_names}
            new_query = urlencode(injected_params)
            test_url_query = urlunparse(parsed._replace(query=new_query, fragment=""))

            # 2. Also test with hash fragment injection
            test_url_hash = urlunparse(parsed._replace(
                query=new_query, fragment=variant
            ))

            for test_url in (test_url_query, test_url_hash):
                hits = await self._navigate_and_collect(page, test_url)
                if hits:
                    for hit in hits:
                        self.report_finding(
                            vuln_type="DOM XSS (MonkeyPatch Sink Hit)",
                            url=test_url,
                            param=hit.get("sink", "unknown"),
                            payload=variant,
                            severity="Critical",
                            evidence=f"Sink={hit.get('sink','?')} value={hit.get('val','?')}",
                            verified=True,
                            confidence="high",
                        )
                    return  # One confirmed hit per URL is sufficient

        # 3. Storage-based canary: store canary, then reload
        await self._probe_storage(page, url, parsed)

    async def _navigate_and_collect(self, page, url: str) -> List[Dict]:
        """Navigate to URL and collect __domxss_hits__."""
        try:
            await page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            await page.wait_for_timeout(800)
            hits = await page.evaluate("window.__domxss_hits__ || []")
            # Reset for next probe
            await page.evaluate("window.__domxss_hits__ = []")
            return _drop_receipt_only_hits(hits)
        except Exception as exc:
            _logger.debug(f"[DOMXSSMonkeyPatchProber] Navigate error on {url}: {exc!r}")
            return []

    async def _probe_storage(self, page, url: str, parsed) -> None:
        """Inject canary into localStorage/sessionStorage, reload and check hits."""
        base_url = urlunparse(parsed._replace(query="", fragment=""))
        try:
            await page.goto(base_url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            canary = _MONKEY_CANARY
            await page.evaluate(f"""
                () => {{
                    try {{
                        var keys = ['xss','data','token','user','payload','q','search','redirect'];
                        for (var i = 0; i < keys.length; i++) {{
                            localStorage.setItem(keys[i], {repr(canary)});
                            sessionStorage.setItem(keys[i], {repr(canary)});
                        }}
                    }} catch(e) {{}}
                }}
            """)
            # Reload to trigger code that reads storage on load
            await page.reload(timeout=self.timeout_ms, wait_until="domcontentloaded")
            await page.wait_for_timeout(800)
            hits = _drop_receipt_only_hits(await page.evaluate("window.__domxss_hits__ || []"))
            await page.evaluate(
                "() => { try { localStorage.clear(); sessionStorage.clear(); } catch(e) {} }"
            )
            if hits:
                for hit in hits:
                    self.report_finding(
                        vuln_type="DOM XSS (MonkeyPatch Sink Hit via Storage)",
                        url=base_url,
                        param=hit.get("sink", "localStorage/sessionStorage"),
                        payload=canary,
                        severity="Critical",
                        evidence=f"Sink={hit.get('sink','?')} value={hit.get('val','?')}",
                        verified=True,
                        confidence="high",
                    )
        except Exception as exc:
            _logger.debug(f"[DOMXSSMonkeyPatchProber] Storage probe error on {url}: {exc!r}")


# ===========================================================================
# PostMessageInterceptionProber — postMessage origin check bypass
# ===========================================================================


class PostMessageInterceptionProber(BaseScanner):
    """
    Detects postMessage handlers that lack origin validation.

    Strategy:
    1. Inject an init script that wraps window.addEventListener to capture
       all 'message' event listeners and record whether they check event.origin.
    2. Navigate to the target page.
    3. Send a canary postMessage from within the page context.
    4. Check window.__pm_intercept_hits__ and window.__pm_listeners__:
       - If a listener received the canary and lacks an origin check → High
       - If the canary also reached a DOM sink (via monkey-patch) → Critical

    Single Responsibility: postMessage origin-check detection only.
    """

    name = "dom_xss_postmessage"
    phase = "browser"

    def __init__(self, session=None, results: Dict = None, debug: bool = False,
                 timeout_ms: int = 8000):
        super().__init__(session, results, debug)
        self.timeout_ms = timeout_ms

    def run(self, target: str, **kwargs) -> None:
        """Sync entry point."""
        if not _PLAYWRIGHT_AVAILABLE:
            _logger.warning("[PostMessageInterceptionProber] Playwright not available, skipping")
            return
        endpoints = kwargs.get("endpoints") or [target]
        self._deadline = kwargs.get("deadline")
        try:
            loop = _new_browser_loop()
            loop.run_until_complete(self._async_run(endpoints))
            loop.close()
        except Exception as exc:
            _logger.warning(f"[PostMessageInterceptionProber] Event loop error: {exc!r}")

    # URL'nin DOM/postMessage handler'ı barındırabilecek bir HTML sayfası olup
    # olmadığını belirleyen pattern'ler.
    _API_PATH_PATTERNS = (
        "/api/", "/rest/", "/graphql", "/gql",
        "/v1/", "/v2/", "/v3/", "/v4/",
        ".json", ".xml", ".csv", ".txt", ".rss", ".atom",
    )
    _API_EXTENSIONS = {".json", ".xml", ".csv", ".txt", ".rss", ".atom", ".yaml", ".yml"}

    @classmethod
    def _is_html_candidate(cls, url: str) -> bool:
        """False döner → postMessage testi atlanır (JSON/API endpoint)."""
        from urllib.parse import urlparse
        try:
            parsed = urlparse(url.rstrip("\\/"))
            path_lower = parsed.path.lower()
            # Bilinen API path prefixleri
            if any(p in path_lower for p in cls._API_PATH_PATTERNS):
                return False
            # Dosya uzantısı
            ext = path_lower.rsplit(".", 1)[-1] if "." in path_lower.rsplit("/", 1)[-1] else ""
            if f".{ext}" in cls._API_EXTENSIONS:
                return False
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "scanners.dom_xss._is_html_candidate", _swallowed)
        return True

    async def _async_run(self, endpoints: List[str]) -> None:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(**browser_launch_options(session=self.session))
            context = await browser.new_context()
            # Both scripts: monkey-patch sinks + postMessage interception
            await context.add_init_script(script=_MONKEY_PATCH_JS)
            await context.add_init_script(script=_POSTMESSAGE_INTERCEPT_JS)
            page = await context.new_page()
            for url in endpoints[:20]:
                if not self._is_html_candidate(url):
                    _logger.debug(
                        "[PostMessageInterceptionProber] API/data endpoint atlandı: %s", url
                    )
                    continue
                if not await _within_deadline(self._probe_url(page, url), self._deadline):
                    break
            await browser.close()

    async def _probe_url(self, page, url: str) -> None:
        """Navigate and send canary postMessages; inspect listener hits."""
        try:
            _resp = await page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")

            # FALSE-POSITIVE GUARD: WAF/blok veya hata sayfasında (403/401/5xx) DOM
            # taraması yapma. Banlanmış sayfa uygulamanın gerçek handler'larını
            # içermez; orada "bulunan" her şey blok-sayfası artefaktıdır. (Raporda
            # DOM XSS bulgularının /admin, /auth/* gibi 403-ban'lı URL'lerde
            # çıkmasının nedeni buydu.)
            _status = getattr(_resp, "status", None)
            if _status is not None and (_status in (401, 403) or _status >= 500):
                _logger.debug(
                    "[PostMessageInterceptionProber] blok/hata sayfası (HTTP %s) atlandı: %s",
                    _status, url,
                )
                return

            # İkinci güvenlik katmanı: sayfanın Content-Type'ına bak.
            # JSON/XML dönen endpoint'lerde DOM veya postMessage handler olmaz.
            content_type = await page.evaluate(
                "() => { try { return document.contentType || ''; } catch(e) { return ''; } }"
            )
            if any(t in (content_type or "").lower() for t in ("json", "xml", "plain", "csv")):
                _logger.debug(
                    "[PostMessageInterceptionProber] Non-HTML content-type (%s), atlandı: %s",
                    content_type, url,
                )
                return

            await page.wait_for_timeout(600)

            canary = _MONKEY_CANARY
            # Send canary as plain string and as common object structures
            await page.evaluate(f"""
                () => {{
                    var c = {repr(canary)};
                    window.postMessage(c, '*');
                    try {{ window.postMessage({{type: 'data', data: c}}, '*'); }} catch(e) {{}}
                    try {{ window.postMessage({{message: c}}, '*'); }} catch(e) {{}}
                    try {{ window.postMessage({{payload: c}}, '*'); }} catch(e) {{}}
                    try {{ window.postMessage({{html: c}}, '*'); }} catch(e) {{}}
                    try {{ window.postMessage({{content: c}}, '*'); }} catch(e) {{}}
                }}
            """)
            await page.wait_for_timeout(800)

            # Collect interception hits and sink hits
            pm_hits = await page.evaluate("window.__pm_intercept_hits__ || []")
            pm_listeners = await page.evaluate("window.__pm_listeners__ || []")
            sink_hits = await page.evaluate("window.__domxss_hits__ || []")

            # Reset for next probe
            await page.evaluate(
                "window.__pm_intercept_hits__ = []; "
                "window.__pm_listeners__ = []; "
                "window.__domxss_hits__ = []"
            )

            # Defense-in-depth: JS guard'a ek olarak Python tarafında da kendi
            # enjeksiyon harness'ımızın sızdırdığı sahte sink kayıtlarını ele.
            # Playwright page.evaluate() bizim probe fonksiyonumuzu eval/Function
            # üzerinden çalıştırırken canary'yi içeren KENDİ kaynağımız sink olarak
            # kaydolabiliyordu (14 sahte Critical'ın kaynağı). Gerçek sink hit'inde
            # `val` çıplak canary olur; bizim harness imzamızı (postMessage/listener)
            # taşıyan kayıt asla gerçek bir saldırı yükü değildir.
            _HARNESS_MARKERS = (
                "window.postMessage", "addEventListener('message'",
                "addEventListener(\"message\"", "__pm_intercept",
                "__pm_listeners", "__domxss_hits__", "=> {", "function(",
            )
            # FALSE-POSITIVE FIX (2026-06-21): ``postMessage_received`` GERÇEK bir DOM
            # XSS sink DEĞİL — yalnızca bir 'message' dinleyicisinin (üstelik bizim
            # monkey-patch'imizin KENDİ kurduğu satır-669 dinleyicisinin) gönderdiğimiz
            # canary'yi ALDIĞINI gösteren bir MAKBUZ'dur. Prober canary'yi
            # ``window.postMessage`` ile yollar → kendi dinleyicimiz onu alır → sink=
            # "postMessage_received", val=çıplak canary kaydeder; harness-marker ve
            # canary filtreleri bunu yakalayamaz (val sadece canary). Bu yüzden 16 sahte
            # "Sink Reached [Critical]" üretiyordu (preview.owasp-juice.shop SPA'sının
            # her hash-route'unda aynı sayfa). GERÇEK postMessage→XSS, verinin TEHLİKELİ
            # bir yürütme sink'ine (innerHTML/outerHTML/document.write/eval/Function/
            # setTimeout-string/location.*/insertAdjacentHTML) aktığını gerektirir —
            # bunlar zaten ayrı, gerçek sink adıyla kaydedilir. Salt "alındı" Critical olamaz.
            real_sink_hits = []
            for hit in (sink_hits or []):
                if str(hit.get("sink", "")) in _RECEIPT_ONLY_SINKS:
                    continue  # makbuz — yürütme sink'i değil, FP (modül sabiti)
                val = str(hit.get("val", ""))
                if any(m in val for m in _HARNESS_MARKERS):
                    continue  # kendi harness'ımız — sahte
                if canary not in val:
                    continue  # canary gerçekten sink'e ulaşmamış
                real_sink_hits.append(hit)

            if real_sink_hits:
                # Canary GERÇEKTEN postMessage üzerinden bir DOM sink'e aktı → Critical
                for hit in real_sink_hits:
                    self.report_finding(
                        vuln_type="DOM XSS via postMessage (Sink Reached)",
                        url=url,
                        param="postMessage → " + hit.get("sink", "unknown"),
                        payload=canary,
                        severity="Critical",
                        evidence=(
                            f"postMessage canary reached sink={hit.get('sink','?')} "
                            f"value={hit.get('val','?')}"
                        ),
                        verified=True,
                        confidence="high",
                    )
                return

            if pm_hits:
                for hit in pm_hits:
                    has_origin = hit.get("hasOriginCheck", False)
                    severity = "High" if not has_origin else "Medium"
                    self.report_finding(
                        vuln_type="postMessage Handler Without Origin Check",
                        url=url,
                        param="postMessage",
                        payload=canary,
                        severity=severity,
                        evidence=(
                            f"Listener received canary; origin_check={has_origin}; "
                            f"handler={hit.get('listener','?')[:120]}"
                        ),
                        verified=True,
                        confidence="high" if not has_origin else "medium",
                    )
                return

            # No hits — report discovered listeners as informational if they lack origin check
            for listener in pm_listeners:
                if not listener.get("hasOriginCheck", True):
                    self.report_finding(
                        vuln_type="postMessage Handler Without Origin Check (Passive)",
                        url=url,
                        param="postMessage",
                        payload="",
                        severity="High",
                        evidence=(
                            f"Listener found without origin check: "
                            f"{listener.get('handler','?')[:120]}"
                        ),
                        verified=False,
                        confidence="medium",
                    )

        except Exception as exc:
            _logger.debug(f"[PostMessageInterceptionProber] Error on {url}: {exc!r}")


# ===========================================================================
# Adım 4 — Stored XSS Multi-Endpoint Correlator
# ===========================================================================

_STORED_XSS_PAYLOADS: List[str] = [
    "<img src=x id='ws_stored_{uid}' onerror=console.error('WSXSS_{uid}')>",
    "<svg id='ws_stored_{uid}' onload=console.error('WSXSS_{uid}')>",
    "<input id='ws_stored_{uid}' autofocus onfocus=console.error('WSXSS_{uid}')>",
    "<details open ontoggle=console.error('WSXSS_{uid}') id='ws_stored_{uid}'>x</details>",
    "ws_stored_{uid}<script>console.error('WSXSS_{uid}')</script>",
]


class StoredXSSCorrelator:
    """
    Multi-endpoint Stored XSS correlation.
    Phase 1 (write): Inject canary payload on write endpoints (POST/PUT).
    Phase 2 (read):  Check read endpoints via Playwright for unescaped execution.

    Single Responsibility: stored XSS detection across endpoint pairs only.
    Dependency Inversion: accepts session + page, no hard coupling to scanner.
    """

    def __init__(self, timeout_ms: int = 8000) -> None:
        self.timeout_ms = timeout_ms

    # -- Sync entry point --------------------------------------------------

    def correlate(
        self,
        write_endpoints: List[Dict[str, Any]],
        read_endpoints: List[str],
        session: Any,
        debug: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        write_endpoints: list of dicts with keys:
            url (str), method (str, POST|PUT|PATCH), params (dict)
        read_endpoints: list of URLs to check after injection.
        Returns list of finding dicts.
        """
        if not _PLAYWRIGHT_AVAILABLE:
            _logger.warning("[StoredXSSCorrelator] Playwright not available — skipping")
            return []
        try:
            loop = _new_browser_loop()
            result = loop.run_until_complete(
                self._async_correlate(write_endpoints, read_endpoints, session)
            )
            loop.close()
            return result
        except Exception as exc:
            _logger.warning("[StoredXSSCorrelator] Event loop error: %r", exc)
            return []

    # -- Async implementation ----------------------------------------------

    async def _async_correlate(
        self,
        write_endpoints: List[Dict[str, Any]],
        read_endpoints: List[str],
        session: Any,
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(**browser_launch_options(session=session))
            context = await browser.new_context()
            page = await context.new_page()

            for write_ep in write_endpoints[:10]:
                url = write_ep.get("url", "")
                method = (write_ep.get("method") or "POST").upper()
                base_params: Dict[str, Any] = write_ep.get("params") or {}

                for param_name in list(base_params.keys())[:5]:
                    uid = random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=8)
                    uid_str = "".join(uid)

                    for tpl in _STORED_XSS_PAYLOADS:
                        payload = tpl.format(uid=uid_str)
                        injected_params = dict(base_params)
                        injected_params[param_name] = payload

                        # Phase 1: write
                        try:
                            if method in ("POST", "PUT", "PATCH"):
                                session.request(method, url, data=injected_params, timeout=8)
                            else:
                                session.get(url, params=injected_params, timeout=8)
                        except Exception as exc:
                            _logger.debug("[StoredXSSCorrelator] Write error %s: %r", url, exc)
                            continue

                        # Phase 2: read — check all read endpoints
                        for read_url in read_endpoints[:10]:
                            evidence = await self._check_stored(page, read_url, uid_str)
                            if evidence:
                                findings.append({
                                    "type": "Stored XSS (Multi-Endpoint Correlation)",
                                    "severity": "Critical",
                                    "write_url": url,
                                    "write_param": param_name,
                                    "read_url": read_url,
                                    "payload": payload,
                                    "uid": uid_str,
                                    "evidence": evidence,
                                    "verified": True,
                                    "confidence": "high",
                                })
                                _logger.warning(
                                    "[StoredXSSCorrelator] Stored XSS: write=%s param=%s -> read=%s",
                                    url, param_name, read_url,
                                )
                                break  # found for this param, move on

            await browser.close()
        return findings

    async def _check_stored(self, page: Any, url: str, uid: str) -> Optional[str]:
        """Navigate to read_url and check for canary execution."""
        canary = f"WSXSS_{uid}"
        console_hits: List[str] = []

        def on_console(msg: Any) -> None:
            if canary in msg.text:
                console_hits.append(f"console.{msg.type}: {msg.text[:120]}")

        page.on("console", on_console)
        try:
            await page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            await page.wait_for_timeout(1200)

            if console_hits:
                return console_hits[0]

            # Fallback: DOM check for unescaped canary
            dom_hit = await page.evaluate(f"""
                () => {{
                    const uid = '{uid}';
                    const body = document.body ? document.body.innerHTML : '';
                    if (body.includes('ws_stored_' + uid)) return 'canary_in_dom_unescaped';
                    return null;
                }}
            """)
            return dom_hit or None
        except Exception as exc:
            _logger.debug("[StoredXSSCorrelator] Read error %s: %r", url, exc)
            return None
        finally:
            page.remove_listener("console", on_console)
