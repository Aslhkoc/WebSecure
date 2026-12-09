"""Keşif runner'ları: katana, browser crawler/enjeksiyon, HTTP crawler orkestratörü, subdomain.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import re
import threading
import time as _t
from typing import List
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.core.phases._common import (
    _logger,
    _merge_endpoints,
    _merge_forms_meta,
    _report_phase_error,
    _resolve_proxy,
    _results_dict,
)
from websecure.core.phases._policy import (
    _phase_deadline,
    is_blocked,
)
from websecure.core.phases._recon import (
    run_discovery_extended,
)


_KATANA_CLAIM_LOCK = threading.Lock()


def _runner_katana(ctx) -> None:
    """katana web crawler — keşif fazı öncesi JS-aware endpoint tarama."""
    try:
        # İDEMPOTENCY: tek çağıran artık bağımsız 'katana' fazıdır (2026-12-07'de
        # _runner_discovery'deki inline çağrı kaldırıldı). Bayrak yine de İŞ
        # BAŞINDA ve kilit altında alınır: eskiden iş BİTİNCE set ediliyordu →
        # eşzamanlı iki çağıran ikisi de geçip katana'yı çift koşuyordu.
        _cr = getattr(ctx, "results", None)
        if isinstance(_cr, dict):
            with _KATANA_CLAIM_LOCK:
                if _cr.get("_katana_done"):
                    return
                _cr["_katana_done"] = True
        from websecure.integrations.katana import KatanaWrapper
        wrapper = KatanaWrapper()
        if not wrapper.is_available():
            add_result("meta", {"stage": "katana", "status": "skipped:not-installed"})
            return
        url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
        if not url:
            return
        # Ensure URL has protocol prefix before passing to katana
        if url and not url.startswith(("http://", "https://")):
            url = "https://" + url
        # Config'den derinlik, süre ve JS tarama seçeneklerini al
        cfg = getattr(ctx, "config", {}) or {}
        katana_cfg = cfg.get("katana") or {}
        # max_depth default 2 — agresif 3 her zaman timeout sebebidir
        depth = int(katana_cfg.get("depth") or (cfg.get("discovery") or {}).get("max_depth") or 2)
        js_crawl = bool(katana_cfg.get("js_crawl", True))
        # crawl_duration_s config'den alınabilir; default 240s (eski 120s gerçek
        # taramada kısmi sonuçla kesiliyordu — subprocess timeout buna bağlı)
        crawl_duration_s = int(katana_cfg.get("crawl_duration_s") or 240)
        rate_limit = int(katana_cfg.get("rate_limit") or 50)
        # Faz watchdog'u (katana=180s) varsayılan 240s crawl'dan KISAYDI → katana
        # yavaşladığında faz terk ediliyor, kısmi sonuç da kayboluyordu. Crawl
        # süresi (katana -ct graceful çıkışı) fazın işbirlikçi son anına sığdırılır;
        # parse+merge için ~10s pay bırakılır.
        _kdl = _phase_deadline()
        if _kdl is not None:
            crawl_duration_s = max(15, min(crawl_duration_s, int(_kdl - _t.monotonic()) - 10))
        wrapper.depth = depth
        wrapper.crawl_duration_s = crawl_duration_s
        wrapper.rate_limit = rate_limit
        # Proxy'i geç — Tor aktifse gerçek IP sızmasın
        _katana_proxy = _resolve_proxy(ctx)
        result = wrapper.run(url, depth=depth, js_crawl=js_crawl, proxy=_katana_proxy,
                             deadline=_kdl)
        unique_urls = result.extra.get("unique_urls", [])
        endpoints_data = result.extra.get("endpoints", [])
        timed_out = result.extra.get("timed_out", False)
        # Katana, Next.js/GitBook gibi SPA'larda relative-urljoin özyinelemesi ve
        # /[pagePath] gibi route-şablonlarından çöp URL üretebilir (docs.kick.com
        # taramasında görüldü). Havuza girmeden ele — yoksa Tor üzerinde boşa
        # istek harcanır ve rapor şişer.
        from websecure.core.utils import is_junk_url as _is_junk, is_streaming_endpoint as _is_stream
        # ctx.results["endpoints"] 'a katana URL'lerini ekle. socket.io/SSE/long-poll
        # uçlarını enjeksiyon havuzuna SOKMA (XSS/SQLi onlara payload atıp Tor'da
        # ~45s asılı kalıyor, yansıma imkânsız = verimsiz). ws_fuzz bunları kendi
        # keşfedip test eder → kapsam kaybı yok.
        if unique_urls:
            _merge_endpoints(_results_dict(ctx), (
                u for u in unique_urls if not _is_junk(u) and not _is_stream(u)))
        # endpoints bucket'a yaz
        for ep_dict in endpoints_data:
            ep_url = ep_dict.get("url", "")
            if ep_url and not _is_junk(ep_url):
                add_result("endpoints", {
                    "url": ep_url,
                    "method": ep_dict.get("method", "GET"),
                    "source": f"katana:{ep_dict.get('source', '')}",
                    "params": ep_dict.get("params", []),
                })
        # ToolFinding'leri meta'ya yaz
        for f in result.findings:
            add_result("meta", f.to_dict())
        add_result("meta", {
            "stage": "katana",
            "status": "partial" if timed_out else "ok",
            "endpoints": len(unique_urls),
            "duration_s": round(result.duration_s, 1),
            "timed_out": timed_out,
        })
        _logger.info(
            f"[phases] katana: {len(unique_urls)} URL keşfedildi"
            f"{'  [kısmi-timeout]' if timed_out else ''}"
        )
    except Exception as e:
        _logger.warning(f"[phases] katana runner error: {e}")
        _report_phase_error("katana", "phases._runner_katana", e)


def _root_html_for_spa_check(ctx) -> str:
    """Kök sayfanın ilk ~200 KB'ı (SPA kabuk tespiti için); hata → boş."""
    url = (getattr(ctx, "base_url", "") or getattr(ctx, "url", "")
           or getattr(ctx, "target", ""))
    session = getattr(ctx, "session", None)
    if not url or session is None:
        return ""
    try:
        r = session.get(url, timeout=15)
        return (getattr(r, "text", "") or "")[:200_000]
    except Exception as exc:
        _logger.debug("[phases] SPA kabuk kontrolü için kök alınamadı: %r", exc)
        return ""


def _runner_browser_crawler(ctx) -> None:
    """
    Playwright tabanlı BrowserCrawler — JS-heavy SPA'lar için.
    should_use_browser_crawler() heuristic'i True dönerse devreye girer.
    Playwright yoksa veya site JS-heavy değilse sessizce atlar.
    """
    try:
        # İDEMPOTENCY (2026-06-22): browser_crawler HEM bağımsız faz HEM de
        # _runner_discovery içinden çağrılır → çift Playwright crawl'ı discovery
        # bütçesini yiyordu. Bir kez koştuysa tekrar etme.
        _cr0 = getattr(ctx, "results", None)
        if isinstance(_cr0, dict) and _cr0.get("_browser_crawler_done"):
            return
        from websecure.core.browser_crawler import (
            BrowserCrawler, BrowserCrawlConfig, should_use_browser_crawler,
        )
        existing_results = getattr(ctx, "results", {}) or {}
        http_result = {
            "endpoints": list(existing_results.get("endpoints", [])),
            "tech_stack": list(getattr(ctx, "technologies", []) or []),
            # Statik parse hiç form bulamadıysa (SPA'da JS-render formlar) tarayıcıyla
            # render edip keşfet → input alanları fuzz'lanabilsin.
            "forms_found": sum(
                len(p.get("forms", []) or [])
                for p in (existing_results.get("forms_meta", []) or [])
                if isinstance(p, dict)
            ),
        }
        http_result["root_html"] = _root_html_for_spa_check(ctx)
        if not should_use_browser_crawler(http_result):
            add_result("meta", {"stage": "browser_crawler", "status": "skipped:not-needed"})
            return

        url = (getattr(ctx, "url", "") or getattr(ctx, "base_url", "")
               or getattr(ctx, "target", ""))
        if not url:
            return

        cfg = getattr(ctx, "config", {}) or {}
        # Config yolları: üst seviye browser_crawler/browser VEYA crawl.browser
        # (kullanıcının config.json'da headless ayarı crawl.browser altında).
        bc_cfg = (cfg.get("browser_crawler") or cfg.get("browser")
                  or (cfg.get("crawl") or {}).get("browser") or {})
        _headless = bool(bc_cfg.get("headless", True))
        config = BrowserCrawlConfig(
            headless=_headless,
            # headless=False zaten görünür Chrome açar; show_browser onu garanti eder
            show_browser=bool(bc_cfg.get("show_browser", not _headless)),
            slow_mo_ms=int(bc_cfg.get("slow_mo_ms") or 0),
            max_pages=int(bc_cfg.get("max_pages") or 50),
            timeout_ms=int(bc_cfg.get("timeout_ms") or 15000),
            # Tor/proxy üzerinden geçir ki tarayıcı da gerçek IP'yi gizlesin
            proxy_url=_resolve_proxy(ctx),
        )

        crawler = BrowserCrawler(config)
        import asyncio as _asyncio

        def _run(coro):
            # Python 3.10+ deprecates get_event_loop() outside async context.
            # get_event_loop_policy().get_event_loop() degrades gracefully; if it
            # raises or the loop is closed, build a fresh loop.
            try:
                loop = _asyncio.get_event_loop_policy().get_event_loop()
                if loop.is_closed():
                    raise RuntimeError("event loop is closed")
            except RuntimeError:
                loop = _asyncio.new_event_loop()
                _asyncio.set_event_loop(loop)
            return loop.run_until_complete(coro)

        # Son kalkan: crawl içindeki bütçe normalde önce devreye girip KISMİ sonuç
        # döndürür; bu sert tavan (bütçe + 120sn) crawl'ın HER DURUMDA geri
        # dönmesini garanti eder — no_timeout faz-watchdog'unu kapattığı için tek
        # bir donmuş await aksi halde tüm taramayı sonsuza dek kilitler.
        _hard_cap = crawler.overall_budget_seconds() + 120
        try:
            result = _run(_asyncio.wait_for(crawler.crawl(url), timeout=_hard_cap))
        except _asyncio.TimeoutError:
            _logger.warning(
                "[phases] BrowserCrawler sert süre tavanını (%ss) aştı — "
                "faz sonlandırıldı, tarama devam ediyor", int(_hard_cap)
            )
            add_result("meta", {"stage": "browser_crawler", "status": "skipped:timeout",
                                 "hard_cap_secs": int(_hard_cap)})
            return

        # Endpoint'leri ctx.results'a ekle.
        # Defense-in-depth: browser_crawler kapsam dışı host'ları zaten elemeli,
        # ama burada da same-site süzgeci uygula — üçüncü-parti analytics/ads
        # beacon URL'lerinin (analytics.google.com vb.) fuzz havuzuna sızıp
        # taramayı şişirmesini ikinci kez engeller.
        try:
            from websecure.core.utils import (
                same_site as _same_site, is_junk_url as _is_junk,
                is_streaming_endpoint as _is_stream,
            )
            # socket.io/SSE/long-poll uçları enjeksiyon havuzuna girmesin (verimsiz
            # asılı kalma); ws_fuzz onları kendi keşfedip test eder → kapsam kaybı yok.
            new_urls = {
                u for u in (result.endpoints + result.api_endpoints + result.spa_routes)
                if _same_site(u, url) and not _is_junk(u) and not _is_stream(u)
            }
        except Exception:
            new_urls = set(result.endpoints + result.api_endpoints + result.spa_routes)
        ctx_results = _results_dict(ctx)
        _merge_endpoints(ctx_results, sorted(new_urls))

        # Keşfedilen FORM'ları (SPA login/register/ödeme alanları) scanner'lara
        # ulaştır. BU MERGE EKSİKTİ: browser_crawler formları buluyor
        # (result.forms_meta) ama xss/sqli/nosqli/csrf `results["forms_meta"]`'dan
        # okuyor → forms_meta hiç dolmuyordu → input alanları (name/email/password/
        # kart) HİÇ fuzz'lanmıyor, yalnızca URL query'si test ediliyordu. SPA'da
        # formlar JS ile render edildiğinden statik HTML parse (form_parser) onları
        # GÖREMEZ → tek kaynak browser_crawler'dır.
        bc_forms = getattr(result, "forms_meta", None) or []
        _bc_forms_added = 0
        if bc_forms:
            _bc_forms_added = _merge_forms_meta(ctx_results, [
                {"url": page.get("url") or url, "forms": list(page.get("forms") or [])}
                for page in bc_forms
                if isinstance(page, dict) and page.get("forms")
            ])
            _logger.info(
                "[phases] BrowserCrawler: %d form (SPA dahil) forms_meta'ya eklendi "
                "→ input alanları (name/email/password/kart) artık POST/JSON ile "
                "fuzz'lanacak", _bc_forms_added,
            )

        # Tech stack güncelle
        if result.tech_stack:
            existing_tech = list(getattr(ctx, "technologies", []) or [])
            for t in result.tech_stack:
                if t not in existing_tech:
                    existing_tech.append(t)
            try:
                ctx.technologies = existing_tech
            except AttributeError:
                pass

        # Exposed secret'ler bulgu olarak kaydet
        for secret in result.secrets_found:
            add_result("offensive", {
                "type": "SecretExposed",
                "severity": secret.get("severity", "High"),
                "title": f"Exposed Secret: {secret.get('type', 'Unknown')}",
                "url": secret.get("url", url),
                "evidence": secret.get("value_preview", ""),
                "tool": "browser_crawler",
                "verified": False,
            })

        # 0 sayfa = keşif hiç olmadı; "completed" diye sessizce geçmek O7b tur-2'de
        # ölü Tor proxy'sini aylarca gizledi. Görünür uyar.
        _empty = not (result.endpoints or result.api_endpoints or bc_forms)
        if _empty:
            _logger.warning(
                "[phases] BrowserCrawler HİÇBİR sayfa açamadı (proxy=%s) — SPA formları/"
                "rotaları keşfedilmedi; proxy/Tor erişimini ve hedefi kontrol edin.",
                config.proxy_url or "yok",
            )
        add_result("meta", {
            "stage": "browser_crawler",
            "status": "empty" if _empty else "completed",
            "proxy": config.proxy_url or None,
            "endpoints_found": len(result.endpoints),
            "api_endpoints": len(result.api_endpoints),
            "spa_routes": len(result.spa_routes),
            "secrets_found": len(result.secrets_found),
            "forms_found": _bc_forms_added,
            "tech_stack": result.tech_stack,
        })
        _logger.info(
            f"[phases] BrowserCrawler: {len(new_urls)} URL, "
            f"{len(result.secrets_found)} secret, {result.tech_stack}"
        )
        if isinstance(_cr0, dict):
            _cr0["_browser_crawler_done"] = True
    except Exception as e:
        _logger.debug(f"[phases] BrowserCrawler error (Playwright not available?): {e}")
        add_result("meta", {"stage": "browser_crawler", "status": "skipped:error",
                             "error": str(e)[:200]})


def _runner_browser_inject(ctx) -> None:
    """
    Görünür-tarayıcı FORM ENJEKSİYONU — yalnızca kullanıcı başlangıçta 'E' dediyse
    (cfg['browser_injection']['enabled']). Gerçek Chrome penceresinde login/kayıt/
    yorum/ödeme formlarındaki alanlara (kullanıcı adı/e-posta/şifre/kart/CVV/yorum)
    SQLi+XSS payload'larını TEK TEK yazar, gönderir, sonucu (alert/SQL hata) gözler.
    Kapalıyken (varsayılan) sessizce atlar — HTTP-katmanı form taraması zaten çalışır.
    """
    cfg = getattr(ctx, "config", {}) or {}
    if not bool((cfg.get("browser_injection") or {}).get("enabled")):
        return
    if is_blocked(ctx):
        add_result("meta", {"stage": "browser_inject", "status": "skipped:blocked"})
        return
    try:
        from websecure.core.browser_crawler import (
            run_browser_form_injection, BrowserCrawlConfig,
        )

        url = (getattr(ctx, "url", "") or getattr(ctx, "base_url", "")
               or getattr(ctx, "target", ""))
        if not url:
            return

        results = getattr(ctx, "results", {}) or {}

        # 1) Form İÇEREN sayfa URL'leri (forms_meta tarayıcı/statik keşiften gelir)
        page_urls: List[str] = []
        for p in (results.get("forms_meta", []) or []):
            if isinstance(p, dict) and p.get("url") and (p.get("forms")):
                _u = str(p["url"]).split("#")[0]
                if _u and _u not in page_urls:
                    page_urls.append(_u)

        # 2) Form ihtimali yüksek endpoint'ler (login/kayıt/yorum/ödeme/arama/iletişim)
        _form_hint = re.compile(
            r"(login|signin|sign-in|log-in|register|signup|sign-up|auth|account|"
            r"comment|review|feedback|contact|checkout|payment|odeme|sepet|cart|"
            r"search|ara|profile|settings|password|reset)",
            re.I,
        )
        for ep in (results.get("endpoints", []) or []):
            try:
                if _form_hint.search(str(ep)) and str(ep) not in page_urls:
                    page_urls.append(str(ep))
            except Exception:
                continue

        # 3) ORTAK FORM YOLLARI tohumla — keşif WAF/403 ile bloklandıysa endpoints
        # BOŞ kalır ve enjektör yalnız kök sayfayı dener (taramaveri.txt: "1 sayfa").
        # GERÇEK Chrome (Playwright, hakiki tarayıcı parmak izi) çoğu zaman Python
        # requests katmanını 403'leyen WAF'ı GEÇER → login/register/iletişim gibi
        # form sayfalarını her hâlükârda gerçek tarayıcıyla DENE. Kapsam içi + tekil.
        _common_form_paths = [
            "/login", "/signin", "/sign-in", "/auth/login", "/account/login",
            "/register", "/signup", "/sign-up", "/account/register",
            "/contact", "/contact-us", "/iletisim", "/feedback",
            "/account", "/profile", "/settings", "/password/reset",
            "/checkout", "/cart", "/sepet", "/search",
        ]
        try:
            _base = url.rstrip("/")
            for _p in _common_form_paths:
                _cand = _base + _p
                if _cand not in page_urls:
                    page_urls.append(_cand)
        except Exception:
            pass

        bc_cfg = (cfg.get("browser_crawler") or cfg.get("browser")
                  or (cfg.get("crawl") or {}).get("browser") or {})
        _show = bool(bc_cfg.get("show_browser", True))
        config = BrowserCrawlConfig(
            headless=bool(bc_cfg.get("headless", False)),
            show_browser=_show,
            slow_mo_ms=int(bc_cfg.get("slow_mo_ms") or 120),
            timeout_ms=int(bc_cfg.get("timeout_ms") or 15000),
            # SPA register/login formları geç render eder → daha cömert bekleme.
            wait_after_load_ms=int(bc_cfg.get("wait_after_load_ms") or 1200),
            # Görünür modda pencere son denemeden sonra ~25 sn açık kalsın (kullanıcı
            # "ekran 10 sn açık kalabildi" dedi); headless'te beklemeye gerek yok.
            keep_open_seconds=int(bc_cfg.get("keep_open_seconds") or (25 if _show else 0)),
            proxy_url=_resolve_proxy(ctx),
        )

        try:
            from websecure.core.http import no_timeout_enabled as _nt_enabled
            _budget = 600 if _nt_enabled() else 300
        except Exception:
            _budget = 300

        # LOUD çıktı: logger.info genelde WARNING'e filtrelenir → kullanıcı "hiçbir şey
        # olmuyor" sanır. print ile garanti göster (Chrome açılıyor + ilerleme + sonuç).
        _vis = not bool((config.headless and not config.show_browser))
        print("\n" + "=" * 60, flush=True)
        if _vis:
            print(f"  [>] GÖRÜNÜR FORM ENJEKSİYONU — Chrome açılıyor "
                  f"({len(page_urls) + 1} sayfa).", flush=True)
            print("      Form alanlarına (kullanıcı adı/şifre/kart/yorum) SQLi+XSS "
                  "payload'ları TEK TEK yazılacak; izleyin.", flush=True)
        else:
            print(f"  [>] Form enjeksiyonu (arka plan/headless) — "
                  f"{len(page_urls) + 1} sayfa.", flush=True)
        print("=" * 60, flush=True)

        findings = run_browser_form_injection(
            url, page_urls, config, max_total_seconds=_budget,
        )

        for f in (findings or []):
            add_result("offensive", f)

        add_result("meta", {
            "stage": "browser_inject",
            "status": "completed",
            "pages": len(page_urls) + 1,
            "findings": len(findings or []),
        })
        _n = len(findings or [])
        if _n:
            print(f"  [+] Görünür form enjeksiyonu bitti — {_n} ONAYLI bulgu:", flush=True)
            for f in (findings or []):
                print(f"      - {f.get('vuln_type', f.get('type', '?'))}: "
                      f"{f.get('param', '?')} @ {f.get('url', '?')}", flush=True)
        else:
            print("  [i] Görünür form enjeksiyonu bitti — onaylı bulgu yok "
                  "(form bulunamadı ya da alanlar enjeksiyona kapalı olabilir).", flush=True)
        _logger.info("[phases] browser_inject bitti — %d onaylı bulgu.", _n)
    except Exception as exc:
        _logger.debug("[phases] browser_inject error: %r", exc)
        add_result("meta", {"stage": "browser_inject", "status": "skipped:error",
                            "error": str(exc)[:200]})


def _runner_http_crawler_orchestrator(ctx) -> None:
    """
    CrawlerOrchestrator — HTTP + OpenAPI + GraphQL + gRPC + ParameterMiner + Sitemap.
    Core crawler pipeline for endpoint discovery beyond Katana.
    """
    try:
        url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or ""
        if not url:
            return
        # İDEMPOTENCY (2026-06-21): bu runner HEM bağımsız 'http_crawler_orchestrator'
        # fazı olarak HEM de _runner_discovery içinden (Katana sonrası) çağrılır →
        # eskiden CrawlerOrchestrator İKİ KEZ koşuyordu. Normal bağlantıda sadece
        # israf; Tor'da en pahalı crawl'ı (binlerce yavaş istek) İKİYE KATLAYIP
        # discovery aşamasının bütçesini yiyor, offensive fazları geç başlatıyordu.
        # Bir kez koştuysa tekrar etme (kısmi de olsa sonuç ctx.results'ta).
        # Bayrak yalnız BİTİŞTE yazıldığından iki çağıran (Aşama-1'de EŞZAMANLI
        # koşan bağımsız faz + discovery) ikisi de kontrolü geçip orkestratörü
        # paralel İKİ KEZ koşuyordu (log: iki ParameterMiner turu). Kilit: ikinci
        # çağıran ilki bitene dek bekler, sonra bayrağı görüp döner.
        with _HTTP_ORCH_LOCK:
            _cr = getattr(ctx, "results", None)
            if isinstance(_cr, dict) and _cr.get("_http_crawler_orchestrator_done"):
                return
            _run_http_crawler_orchestrator_once(ctx)
    except Exception as exc:
        _logger.debug(f"[phases] CrawlerOrchestrator error: {exc!r}")
        _report_phase_error("http_crawler", "phases._runner_http_crawler_orchestrator", exc)


_HTTP_ORCH_LOCK = threading.Lock()


def _run_http_crawler_orchestrator_once(ctx) -> None:
    """CrawlerOrchestrator'ı koşup sonucunu ctx.results'a birleştirir (kilit altında çağrılır)."""
    from websecure.core.crawler import CrawlerOrchestrator
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or ""
    session = getattr(ctx, "session", None) or hardened_session()
    cfg = getattr(ctx, "config", {}) or {}
    disc_cfg = cfg.get("discovery") or {}
    orchestrator = CrawlerOrchestrator(
        max_pages=int(disc_cfg.get("max_pages", 200)),
        enable_openapi=bool(disc_cfg.get("enable_openapi", True)),
        enable_graphql=bool(disc_cfg.get("enable_graphql", True)),
        enable_grpc=bool(disc_cfg.get("enable_grpc", False)),
        enable_version_scan=bool(disc_cfg.get("enable_version_scan", True)),
        enable_param_mining=bool(disc_cfg.get("enable_param_mining", True)),
        param_mine_limit=int(disc_cfg.get("param_mine_limit", 20)),
    )
    result = orchestrator.run(url, session)
    # Merge discovered endpoints into ctx.results
    ctx_results = _results_dict(ctx)
    # B1 FIX: CrawlResult.api_endpoints = List[EndpointMeta] (hashable DEĞİL —
    # plain @dataclass + mutable `params: List` → __hash__ = None). Eskiden bu
    # nesneler doğrudan set'e ekleniyordu:
    #   (a) `existing.update(result.api_endpoints)` → TypeError: unhashable type:
    #       'EndpointMeta' → TÜM http_crawler fazı çöküyordu (API/OpenAPI/GraphQL
    #       endpoint keşfi KAYBOLUYORDU — kimlikli taramada enjeksiyon hedefleri
    #       eksik kalıyordu),
    #   (b) çökmese bile `endpoints` (URL-string havuzu) içine nesne karışıp
    #       downstream urlparse/is_static_asset'i bozardı.
    # Çözüm: EndpointMeta'dan .url çıkar; api_endpoints'i url-string olarak
    # (url'e göre tekilleştirilmiş) sakla.
    def _ep_url(e):
        if hasattr(e, "url"):
            return e.url
        if isinstance(e, dict):
            return e.get("url")
        return str(e)

    _merge_endpoints(ctx_results, list(result.endpoints) + [
        _ep_url(e) for e in result.api_endpoints if _ep_url(e)])
    if result.discovered_params:
        ctx_results.setdefault("discovered_params", {}).update(result.discovered_params)
    if result.sitemap:
        ctx_results["sitemap"] = result.sitemap
    if result.api_endpoints:
        ctx_results.setdefault("api_endpoints", [])
        _api_seen = {_ep_url(e) for e in ctx_results["api_endpoints"]}
        for _e in result.api_endpoints:
            _u = _ep_url(_e)
            if _u and _u not in _api_seen:
                _api_seen.add(_u)
                ctx_results["api_endpoints"].append(_u)
    add_result("meta", {
        "stage": "http_crawler",
        "status": "ok",
        "endpoints": len(result.endpoints),
        "api_endpoints": len(result.api_endpoints),
        "grpc_services": len(result.grpc_services),
    })
    _logger.info(
        "[phases] CrawlerOrchestrator: %d endpoints, %d API, %d gRPC",
        len(result.endpoints), len(result.api_endpoints), len(result.grpc_services),
    )
    if isinstance(ctx_results, dict):
        ctx_results["_http_crawler_orchestrator_done"] = True


def _runner_discovery(ctx) -> None:
    if is_blocked(ctx):
        add_result('meta', {'stage': 'discovery', 'status': 'skipped:blocked'})
        return
    # Katana burada ÇAĞRILMAZ (2026-12-07). Kendi Aşama-1 fazı ('katana') var ve
    # Aşama-2 tüm Aşama-1'i beklediği için URL'leri saldırı fazlarına yine ulaşır.
    # Eskiden burada senkron çağrılıyordu: (1) config'te katana KAPALI olsa da
    # koşuyordu (config-ghost), (2) katana'nın 240s'si discovery watchdog'unu (240s)
    # tek başına yiyip fazı terk ettiriyordu → HTTP crawler/form keşfi hiç koşmuyor,
    # aynı kodla e2e bir GEÇİP bir KALIYORDU (0 form).
    # CrawlerOrchestrator: HTTP + OpenAPI + GraphQL + gRPC + ParameterMiner + Sitemap
    _runner_http_crawler_orchestrator(ctx)
    run_discovery_extended(ctx)
    # BrowserCrawler: HTTP crawler az endpoint bulduysa veya JS-heavy SPA ise devreye girer
    _runner_browser_crawler(ctx)

def _runner_subdomain(ctx) -> None:
    """Subdomain enumeration: DNS brute + subfinder + amass + crt.sh"""
    try:
        from websecure.scanners.subdomain import run as _sub_run
        target = getattr(ctx, "target", None) or getattr(ctx, "base_url", None) or ""
        if not target:
            return
        cfg = getattr(ctx, "config", {}) or {}
        # _sub_run (stream=True) her subdomain'i bulunduğu an KANONİK 'subdomains'
        # kovasına (ÇOĞUL) yazar — rapor (html_dashboard "Keşfedilen Subdomain'ler"
        # + pdf reporter) bunu okur. Akış sayesinde yavaş/aktif amass terk edilse
        # bile crt.sh/HackerTarget/subfinder sonuçları rapora düşer (eski hâl:
        # scan() yalnız HEPSİ bitince dönüyordu → uzun amass kuyruğu kesilince
        # TÜM subdomain'ler kayboluyordu). Burada TEKRAR add_result YOK (çift kayıt).
        results = _sub_run(target, cfg=cfg)
        _logger.info(f"[phases] Subdomain tarama tamamlandı: {len(results)} bulgu")
    except Exception as e:
        _logger.warning(f"[phases] Subdomain tarama hatası: {e}")
        _report_phase_error("subdomain", "phases._runner_subdomain", e)
