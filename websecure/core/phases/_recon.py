"""Recon fazları: teknoloji tespiti, WAF tespiti, port tarama (nmap + Python fallback), genişletilmiş keşif.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import re
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.crawler import CrawlerConfig
from websecure.crawler import WebCrawler
from websecure.core.phases._common import (
    _BOUNDARY_EXC,
    _RESULTS_MERGE_LOCK,
    _get,
    _get_config,
    _logger,
    _merge_endpoints,
    _merge_forms_meta,
    _mk_result,
    _report_phase_error,
    _resolve_proxy,
    _results_dict,
)
from websecure.core.phases._seeding import (
    _seed_parameterized_endpoints,
)
from websecure.core.phases._offensive import (
    _runner_feroxbuster,
    _runner_ffuf,
)


# =============================================================================
# TECH DETECTION ENGINE
# Detects CMS/framework/language/DB from HTTP headers, cookies, and body.
# Called BEFORE phase selection so tech_trigger logic fires correctly.
# =============================================================================

def _detect_technologies(resp) -> set:
    """
    Detect technologies from an HTTP response object.
    Returns a set of lowercase technology identifiers.
    """
    techs: set[str] = set()
    if resp is None:
        return techs

    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
    body = ""
    try:
        body = (resp.text or "").lower()
    except (AttributeError, UnicodeDecodeError) as exc:
        _logger.debug(f"[phases] Response body decode skipped: {exc!r}")
    cookies_str = " ".join(headers.get("set-cookie", "").lower().split())

    # --- Server header ---
    # Değerler KÜÇÜK HARFE çevrilir: eskiden yalnız başlık ADLARI çevriliyordu →
    # "Apache/2.4", "Microsoft-IIS/10.0", "PHP/8.2", "Jetty(9.4)", "Caddy" hiç
    # tanınmıyordu (en yaygın Apache+PHP yığınında teknoloji listesi BOŞ kalıyordu).
    server = headers.get("server", "").lower()
    if "coyote" in server:       techs.add("tomcat"); techs.add("java")   # Apache-Coyote = Tomcat
    elif "apache" in server:     techs.add("apache")
    if "nginx" in server:        techs.add("nginx")
    if "iis" in server:          techs.add("iis"); techs.add("windows")
    if "cloudflare" in server:   techs.add("cloudflare")
    if "lighttpd" in server:     techs.add("lighttpd")
    if "caddy" in server:        techs.add("caddy")
    if "tomcat" in server:       techs.add("tomcat"); techs.add("java")
    if "jetty" in server:        techs.add("jetty"); techs.add("java")

    # --- X-Powered-By ---
    xpb = headers.get("x-powered-by", "").lower()
    if "php" in xpb:             techs.add("php")
    if "asp.net" in xpb.lower(): techs.add("aspnet"); techs.add("iis")
    if "express" in xpb.lower(): techs.add("nodejs"); techs.add("express")

    # --- Cookies ---
    if "phpsessid" in cookies_str:        techs.add("php")
    if "jsessionid" in cookies_str:       techs.add("java"); techs.add("tomcat")
    if "asp.net_sessionid" in cookies_str: techs.add("aspnet")
    if "laravel_session" in cookies_str:  techs.add("php"); techs.add("laravel")
    if "django" in cookies_str or "csrftoken" in cookies_str: techs.add("python"); techs.add("django")
    # Çerez ADI tam "session" olmalı: düz "session=" alt-dizesi laravel_session=,
    # ci_session= (PHP) gibi çerezlerde de eşleşip Laravel/CodeIgniter sitelerini
    # Python/Flask sanıyordu.
    if "flask" in cookies_str or re.search(r"(?<![\w.-])session=", cookies_str):
        techs.add("python"); techs.add("flask")

    # --- CMS/Framework specific headers ---
    if "x-drupal-cache" in headers or "x-drupal-dynamic-cache" in headers:
        techs.add("drupal"); techs.add("php")
    if "x-pingback" in headers:
        techs.add("wordpress"); techs.add("php")
    xgen = headers.get("x-generator", "")
    if "wordpress" in xgen.lower(): techs.add("wordpress"); techs.add("php")
    if "drupal" in xgen.lower():    techs.add("drupal"); techs.add("php")
    if "joomla" in xgen.lower():    techs.add("joomla"); techs.add("php")

    # --- Body patterns ---
    if "wp-content" in body or "wp-includes" in body or "/wp-json/" in body:
        techs.add("wordpress"); techs.add("php")
    if "joomla" in body and ("option=com_" in body or "mosConfig" in body):
        techs.add("joomla"); techs.add("php")
    if "drupal" in body and ("drupal.settings" in body or "drupal.behaviors" in body):
        techs.add("drupal"); techs.add("php")
    if "laravel" in body or "_token" in body:
        if "php" not in techs and "laravel" in body:
            techs.add("laravel"); techs.add("php")
    if "react" in body and ("__reactfiber" in body or "react.development" in body or "_next" in body):
        techs.add("react")
    if "_next/static" in body or "next.js" in body:
        techs.add("nextjs"); techs.add("nodejs")
    if "nuxt" in body:             techs.add("nuxtjs"); techs.add("nodejs")
    if "angular" in body and ("ng-version" in body or "ng-app" in body):
        techs.add("angular")
    if "vue.js" in body or "vue.min.js" in body:
        techs.add("vue")
    if "django" in body:           techs.add("python"); techs.add("django")
    if "flask" in body and "werkzeug" in body: techs.add("python"); techs.add("flask")
    if "graphql" in body or "/graphql" in body or "graphiql" in body:
        techs.add("graphql")
    if "apollo" in body or "__apollo_client" in body or "relaystore" in body:
        techs.add("graphql")
    if "swagger" in body or "openapi" in body:
        techs.add("rest_api")
    if "/api/v" in body or "/api/" in body:
        techs.add("rest_api")
    # --- WebSocket / realtime signals ---
    if ("socket.io" in body or "ws://" in body or "wss://" in body
            or "new websocket(" in body or "websocket(" in body or "sockjs" in body):
        techs.add("websocket")

    # --- Content-type based ---
    ct = headers.get("content-type", "")
    if "application/json" in ct:   techs.add("rest_api")
    if "application/graphql" in ct: techs.add("graphql")
    # WebSocket upgrade advertised on the base response
    if "upgrade" in headers.get("connection", "").lower() and "websocket" in headers.get("upgrade", "").lower():
        techs.add("websocket")

    return techs


def _probe_attack_surface(sess, base_url: str) -> set:
    """
    Active attack-surface fingerprint — the part a single homepage GET CANNOT see.

    A REST API, a GraphQL endpoint or a WebSocket rarely link themselves from the
    landing page, so the homepage-only probe used to miss them and the Smart-Tactics
    tech-triggers (rest_api / graphql / websocket) never fired → tech-gated
    escalation (CMS/CVE payloads, NoSQL/JWT/GraphQL/WS suites) stayed generic. We
    now actively knock on a handful of high-signal endpoints. Bounded (short
    timeouts, all failures swallowed) so it stays a *quick* probe.
    """
    found: set = set()
    try:
        from urllib.parse import urljoin
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._recon._probe_attack_surface", _swallowed)
        return found

    # --- REST / OpenAPI ---
    for path in ("/api", "/api/v1", "/api/v2", "/swagger.json", "/openapi.json",
                 "/v2/api-docs", "/api/swagger.json", "/api-docs", "/rest"):
        try:
            r = sess.get(urljoin(base_url, path), timeout=6, allow_redirects=True)
            if int(getattr(r, "status_code", 0) or 0) >= 500:
                continue
            ct = (r.headers.get("content-type", "") or "").lower()
            snippet = (r.text[:2000] or "").lower()
            if "json" in ct or "swagger" in snippet or "openapi" in snippet or '"paths"' in snippet:
                found.add("rest_api")
                break
        except Exception as exc:
            _logger.debug(f"[TechProbe] api probe {path}: {exc!r}")

    # --- GraphQL: POST a tiny introspection query, look for a real GraphQL reply ---
    for path in ("/graphql", "/api/graphql", "/v1/graphql", "/query", "/graphiql"):
        try:
            r = sess.post(urljoin(base_url, path),
                          json={"query": "{__typename}"}, timeout=6, allow_redirects=True)
            body = (r.text[:2000] or "").lower()
            # A GraphQL server answers __typename ("__typename":"Query") or returns a
            # GraphQL-style errors array. Yanıt, gönderdiğimiz isteği yansıtıyorsa
            # ({"query": "{__typename}"}) eskiden GraphQL sanılıyordu → anahtar:değer şart.
            if re.search(r'"__typename"\s*:\s*"', body) or ('"errors"' in body and "graphql" in body):
                found.add("graphql")
                break
        except Exception as exc:
            _logger.debug(f"[TechProbe] graphql probe {path}: {exc!r}")

    return found


def _quick_tech_probe(ctx) -> set:
    """
    Makes a fast GET to the target + active attack-surface probes and populates
    ctx.technologies. Called at build_plan() time so _flag(tech_trigger=...) works.
    """
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None)
    if not url:
        return set()
    existing = getattr(ctx, "technologies", None)
    if existing:
        return set(existing)
    try:
        sess = getattr(ctx, "session", None) or hardened_session({})
        resp = sess.get(url, timeout=8, allow_redirects=True)
        techs = _detect_technologies(resp)
        # Active surface probing — makes rest_api/graphql/websocket triggers real.
        try:
            techs |= _probe_attack_surface(sess, url)
        except Exception as exc:
            _logger.debug(f"[TechProbe] attack-surface probe failed: {exc!r}")
        ctx.technologies = list(techs)
        if techs:
            _logger.info(f"[TechProbe] Detected: {', '.join(sorted(techs))}")
            add_result("meta", {"stage": "tech_probe", "technologies": list(techs), "url": url, "message": f"Tespit edilen teknolojiler: {', '.join(sorted(techs))}"})
        return techs
    except Exception as e:
        _logger.debug(f"[TechProbe] Quick probe failed: {e}")
        return set()


def phase_waf_detect(ctx: dict):
    """
    Detect WAF before offensive scanning to choose bypass strategies.

    İki katmanlı tespit:
    1. WAFDetector (waf_bypass) — aktif prob + imza tabanlı tespit
    2. detect_waf_from_response() (analysis) — HTTP yanıtı analizi (fallback)
    """
    _ctx_get = ctx.get if hasattr(ctx, "get") else lambda k, d=None: getattr(ctx, k, d)
    target = _ctx_get("target") or _ctx_get("url") or ""
    if not target:
        return

    _waf_bypass_succeeded = False

    # --- Katman 1: WAFDetector (waf_bypass modülü) -----------------------
    try:
        from websecure.core.waf_bypass import WAFDetector
        session = _ctx_get("session") or hardened_session()
        detector = WAFDetector()
        profile = detector.detect(target, session=session)
        # Profile'ı ctx'e kaydet
        try:
            if isinstance(ctx, dict):
                ctx["waf_profile"] = profile
            else:
                ctx.waf_profile = profile
        except Exception as _fix_e:
            _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")
        # Bypass session oluştur
        try:
            from websecure.core.waf_bypass import build_bypass_session
            _bypass_sess = build_bypass_session(profile)
            try:
                if isinstance(ctx, dict):
                    ctx["bypass_session"] = _bypass_sess
                else:
                    ctx.bypass_session = _bypass_sess
            except Exception as _fix_e:
                _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")
        except (ImportError, AttributeError) as exc:
            _logger.debug(f"[phases] WAF bypass session unavailable: {exc!r}")
        add_result("waf", {
            "url": target,
            "target": target,
            "vendor": profile.vendor,
            "confidence": profile.confidence,
            "detected": profile.detected,
            "bypass_strategies": profile.bypass_strategies,
            "message": (
                f"WAF: {profile.vendor} (güven: {profile.confidence:.0%})"
                if profile.detected else "WAF tespit edilmedi"
            ),
        })
        if profile.detected:
            _logger.info(f"[phases] WAF detected: {profile.vendor} ({profile.confidence:.0%})")
        _waf_bypass_succeeded = True
    except Exception as _e1:
        _logger.debug(f"[phases] WAF detection (waf_bypass) skipped: {_e1}")

    # --- Katman 2: detect_waf_from_response() fallback (analysis.py) -----
    # waf_bypass başarısız veya WAF tespit edemediyse HTTP yanıtını analiz et
    if not _waf_bypass_succeeded:
        try:
            from websecure.core.analysis import detect_waf_from_response as _dwfr
            _sess = _ctx_get("session") or hardened_session()
            _resp = _sess.get(target, timeout=8, allow_redirects=True, verify=False)
            _waf = _dwfr(_resp)
            _conf = 0.75 if _waf.blocked else 0.0
            add_result("waf", {
                "url": target,
                "target": target,
                "vendor": _waf.vendor or ("Unknown" if _waf.blocked else "None"),
                "confidence": _conf,
                "detected": _waf.blocked,
                "bypass_strategies": [],
                "reasons": _waf.reasons,
                "message": (
                    f"WAF (response analysis): {_waf.vendor} — {', '.join(_waf.reasons)}"
                    if _waf.blocked else "WAF tespit edilmedi (response analysis)"
                ),
            })
            if _waf.blocked:
                _logger.info(
                    f"[phases] WAF detected via response analysis: "
                    f"{_waf.vendor} reasons={_waf.reasons}"
                )
                try:
                    if isinstance(ctx, dict):
                        ctx["waf_profile"] = _waf
                    else:
                        ctx.waf_profile = _waf
                except Exception as _fix_e:
                    _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")
        except Exception as _e2:
            _logger.debug(f"[phases] detect_waf_from_response fallback skipped: {_e2}")


def phase_discovery(ctx: dict):
    s = hardened_session()
    target = ctx.get("target") or ""
    if not target:
        return
    # trivial probe to ensure session works
    try:
        r = s.get(target, timeout=6, allow_redirects=True)
        add_result("discovery", {"severity":"info","message":f"Discovery touched: {target} ({r.status_code})","url":target})
    except _BOUNDARY_EXC as e:
        _logger.error('phase error [phases]', exc_info=True)
        _report_phase_error('phases', 'phases.py', e)
        add_result("discovery", {"severity":"warning","message":f"Discovery failed: {e}","url":target})
    
    # [WS3] External Discovery Tools
    try:
        # FFUF
        if _get(ctx.get("config",{}), "offensive.ffuf.enabled", True):
             _runner_ffuf(ctx)
        
        # Feroxbuster
        if _get(ctx.get("config",{}), "offensive.feroxbuster.enabled", True):
             _runner_feroxbuster(ctx)
    except Exception as e:
        _logger.warning(f"External discovery tool failed: {e}")


def _phase_httpx_port_fallback(ctx, host: str) -> None:
    """
    Nmap yokken devreye giren Python-native port scanner.
    Top-1000 TCP portu tarar, banner grabbing + servis tespiti yapar.
    """
    import socket as _socket
    import concurrent.futures as _cf

    # En yaygın ~200 TCP portu (sıra korunarak tekrarsız: liste 7 portu iki kez
    # içeriyordu → aynı açık port rapora İKİ kez yazılıyordu).
    _TOP_PORTS = list(dict.fromkeys([
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
        1723, 3306, 3389, 5900, 8080, 8443, 8888, 8000, 8008, 8081, 8082,
        8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8443, 8888, 9090,
        9200, 9300, 4443, 4080, 3000, 4000, 5000, 5001, 5432, 5984, 6379,
        6443, 7001, 7002, 7080, 7443, 9000, 9001, 9002, 9003, 9080, 9443,
        10000, 10443, 11211, 27017, 27018, 28017, 50000, 50070,
        # SSH/FTP/Telnet/SMTP
        20, 69, 79, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90,
        102, 104, 109, 119, 123, 137, 138, 161, 162, 179, 194,
        389, 427, 465, 512, 513, 514, 515, 543, 544, 548, 554,
        587, 631, 636, 646, 873, 990, 992, 1080, 1194, 1433, 1434,
        1521, 1723, 2000, 2049, 2082, 2083, 2086, 2087, 2095, 2096,
        2181, 2375, 2376, 2377, 2379, 2380, 3128, 3268, 3269, 3306,
        4040, 4848, 5000, 5006, 5007, 5044, 5060, 5061, 5601, 5672,
        5900, 5985, 5986, 6000, 6001, 6080, 6443, 6514, 7077, 7474,
        8161, 8888, 9042, 9060, 9092, 9418, 9999, 10250, 10255, 15672,
        18080, 18081, 25672, 32400, 49152, 49153, 49154, 49155,
    ]))

    # Servis tahmin tablosu (port → isim)
    _SVC = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
        139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
        445: "microsoft-ds", 587: "smtp", 993: "imaps", 995: "pop3s",
        1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
        2375: "docker", 2376: "docker-tls", 3000: "http-alt",
        3306: "mysql", 3389: "rdp", 4443: "https-alt", 4848: "glassfish",
        5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc",
        5984: "couchdb", 5985: "winrm", 5986: "winrm-tls",
        6379: "redis", 7001: "weblogic", 8080: "http-proxy",
        8161: "activemq", 8443: "https-alt", 8888: "http-alt",
        9000: "http-alt", 9042: "cassandra", 9092: "kafka",
        9200: "elasticsearch", 9300: "elasticsearch-node",
        9418: "git", 11211: "memcached", 15672: "rabbitmq-mgmt",
        27017: "mongodb", 27018: "mongodb", 28017: "mongodb-http",
        50070: "hadoop-namenode",
    }

    _HTTPS_PORTS = {443, 8443, 4443, 9443, 7443, 6443, 2083, 2087, 2096, 5986}

    def _grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
        """TCP banner grabbing."""
        try:
            with _socket.create_connection((host, port), timeout=timeout) as s:
                s.settimeout(timeout)
                try:
                    data = s.recv(1024)
                    return data.decode("utf-8", errors="replace")[:200].strip()
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.phases._recon._grab_banner", _swallowed)
                    return ""
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._recon._grab_banner", _swallowed)
            return ""

    def _probe_port(port: int):
        """Tek portu tara, açıksa bulgu döndür."""
        try:
            with _socket.create_connection((host, port), timeout=1.5):
                pass
        except (ConnectionRefusedError, _socket.timeout, OSError):
            return None
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._recon._probe_port", _swallowed)
            return None

        svc = _SVC.get(port, "unknown")
        is_https = port in _HTTPS_PORTS
        banner = ""

        # Banner grabbing (sadece bazı servisler için)
        if svc not in ("http", "https", "https-alt", "http-proxy", "http-alt"):
            banner = _grab_banner(host, port)

        # HTTP/HTTPS probe
        http_info = {}
        if svc in ("http", "https", "http-alt", "https-alt", "http-proxy") or port in _HTTPS_PORTS or port == 80:
            session = hardened_session({})
            scheme = "https" if is_https else "http"
            try:
                r = session.get(f"{scheme}://{host}:{port}/", timeout=4,
                                allow_redirects=False, verify=False)
                http_info = {
                    "status": r.status_code,
                    "server": r.headers.get("Server", ""),
                    "title": "",
                }
                from bs4 import BeautifulSoup as _BS
                try:
                    soup = _BS(r.text[:4096], "html.parser")
                    t = soup.find("title")
                    if t:
                        http_info["title"] = t.get_text(strip=True)[:100]
                except Exception as _fix_e:
                    _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")
                if svc == "unknown":
                    svc = scheme
            except Exception as _fix_e:
                _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")

        severity = "info"
        # Kritik servisler için severity yükselt
        if svc in ("ssh", "ftp", "telnet", "rdp", "vnc", "redis",
                   "mongodb", "memcached", "elasticsearch", "docker"):
            severity = "medium"

        detail = banner or (f"HTTP {http_info.get('status','')} — {http_info.get('server','')} — {http_info.get('title','')}" if http_info else "")
        return {
            "severity": severity,
            "message": f"Açık port: {port}/tcp ({svc})" + (f" — {detail[:120]}" if detail.strip() else ""),
            "host": host,
            "port": port,
            "proto": "tcp",
            "service": svc,
            "state": "open",
            "banner": banner[:200],
            "http_info": http_info,
            "scripts": {},
            "source": "python-portscan",
        }

    print(f"[PortScan/Python] {host} — {len(_TOP_PORTS)} port taranıyor…")
    open_ports = []
    with _cf.ThreadPoolExecutor(max_workers=150) as ex:
        futures = {ex.submit(_probe_port, p): p for p in _TOP_PORTS}
        for fut in _cf.as_completed(futures):
            result = fut.result()
            if result:
                open_ports.append(result)
                add_result("nmap", result)

    print(f"[PortScan/Python] Tamamlandı — {len(open_ports)} açık port bulundu.")


def run_portscan(ctx):
    """Port taraması: Nmap entegrasyonu — profile göre maksimum güç."""
    from websecure.integrations.nmap import NmapWrapper
    from urllib.parse import urlparse

    cfg = getattr(ctx, "config", {}) or {}
    nmap_cfg = cfg.get("nmap", {}) or {}
    # results: ctx.results referansına bağlı kalmalı — yeni dict oluşturma (falsy boş dict'e dikkat)
    _ctx_results = getattr(ctx, "results", None)
    if not isinstance(_ctx_results, dict):
        _ctx_results = {}
        try:
            ctx.results = _ctx_results
        except (AttributeError, TypeError) as _fix_e:
            _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")
    results = _ctx_results

    # Nmap disabled ise atla
    if not nmap_cfg.get("enabled", True):
        add_result("meta", {"stage": "portscan", "severity": "note", "message": "Nmap devre dışı (config)."})
        return _mk_result("portscan", "skipped", {"reason": "disabled"})

    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None)
    if not url:
        return _mk_result("portscan", "failed", {"error": "no_url"})

    # Host adını ayıkla
    if "://" in url:
        host = urlparse(url).hostname or url
    else:
        host = url.split(":")[0]

    nmap = NmapWrapper()
    if not nmap.is_available():
        # Nmap binary yok → Python-native port fallback devreye girer (banner
        # grabbing + HTTP probe). Fail etmek yerine kapsamı korur.
        add_result("meta", {"stage": "portscan", "severity": "warning", "message": "Nmap binary bulunamadı — Python-native port fallback devrede."})
        _phase_httpx_port_fallback(ctx, host)
        return _mk_result("portscan", "ok", {"engine": "python-fallback"})

    # --- Mod seçimi: scan_profile'a göre —
    # Config portları veya arguments YOK SAYILIR — en güçlü tarama yapılır
    scan_profile = str(
        cfg.get("scan_profile") or
        (cfg.get("settings") or {}).get("scan_profile") or "aggressive"
    ).upper()
    nmap_mode = {
        "STEALTH":    "stealth",    # -sT -T2 (root gerektirmez, gizli)
        "AGGRESSIVE": "aggressive", # -sV -sC --top-ports 10000 + vuln + root'ta -A
        "NORMAL":     "normal",     # -sV top-1000 ports (deep/65535 çok yavaş)
    }.get(scan_profile, "aggressive")

    # Akıllı port tarama stratejisi: hedefe göre mod seç
    import socket as _socket
    try:
        resolved_ip = _socket.gethostbyname(host)
        # RFC-1918 private ranges: 10.x.x.x, 172.16–31.x.x, 192.168.x.x
        _parts = resolved_ip.split(".")
        _second = int(_parts[1]) if len(_parts) >= 2 else 0
        _private = (
            resolved_ip.startswith("10.") or
            resolved_ip.startswith("192.168.") or
            (resolved_ip.startswith("172.") and 16 <= _second <= 31)
        )
        if _private and nmap_mode == "aggressive":
            nmap_mode = "deep"  # iç ağda aggressive çok gürültülü
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._recon.run_portscan", _swallowed)
        resolved_ip = None

    _tor_proxy = cfg.get("_tor_proxy")
    # Config'deki port listesi ve ekstra argümanlar
    _cfg_ports = nmap_cfg.get("ports", [])
    ports_arg = ",".join(map(str, _cfg_ports)) if _cfg_ports else None
    extra_args = list(nmap_cfg.get("arguments", []) or []) or None

    # [CDN/origin] CDN/WAF arkasındaysa origin'i keşfet; bulunamazsa 80/443'e
    # sınırla — tüm port taraması CDN edge'i üzerinde anlamsızdır.
    _scan_target = host
    try:
        from websecure.integrations.nmap import assess_cdn_origin
        _do_origin = bool(nmap_cfg.get("origin_discovery", True))
        _cdn = assess_cdn_origin(host, url=url, do_origin_discovery=_do_origin)
        add_result("nmap_recon", _cdn)
        if _cdn.get("is_cdn"):
            add_result("meta", {"stage": "portscan", "severity": "note",
                                "message": _cdn.get("note", "")})
            if _cdn.get("origin_ip") and _cdn.get("origin_verified"):
                _scan_target = _cdn["origin_ip"]
                _logger.info(f"[Nmap] CDN bypass — gerçek origin taranıyor: {_scan_target}")
            elif _cdn.get("limit_ports") and nmap_cfg.get("cdn_limit_to_web", True):
                ports_arg = _cdn["limit_ports"]
                _logger.info(f"[Nmap] CDN edge — port taraması {ports_arg} ile sınırlandı")
    except Exception as _ce:
        _logger.debug(f"[Nmap] CDN/origin değerlendirmesi atlandı: {_ce!r}")

    _logger.info(f"[Nmap] Başlıyor — host={_scan_target}, mod={nmap_mode} (profil={scan_profile}), ports={ports_arg or 'default'}")

    try:
        scan_res = nmap.scan(_scan_target, mode=nmap_mode, ports=ports_arg, extra_args=extra_args, proxy=_tor_proxy)
    except Exception as e:
        _logger.debug("%s yutuldu: %r", "core.phases._recon.run_portscan", e)
        return _mk_result("portscan", "failed", {"error": str(e)})

    port_records = []
    open_ports = []

    for item in scan_res:
        p = item.get("port")
        if not p:
            continue
        open_ports.append(p)
        svc = item.get("service", "unknown")
        product = item.get("product", "")
        version = item.get("version", "")
        scripts = item.get("scripts", {})
        _h = item.get("ip") or host
        record = {
            "severity": "info",
            "message": f"Açık port: {p}/{item.get('protocol','tcp')} ({svc} {product} {version})".strip(),
            "url": f"{_h}:{p}",
            "target": _h,
            "host": _h,
            "port": p,
            "proto": item.get("protocol", "tcp"),
            "service": svc,
            "product": product,
            "version": version,
            "cpe": item.get("cpe", []),
            "os_guess": item.get("os_guess", ""),
            "scripts": scripts,
            "state": "open",
        }
        port_records.append(record)
        # Rapor bucket'ına ekle
        add_result("nmap", record)

        # NSE script çıktılarından yapılandırılmış finding'ler üret
        _scheme = "https" if svc in ("https", "ssl", "tls") or p in (443, 8443, 4443) else "http"
        _base_url = f"{_scheme}://{_h}:{p}"

        if "ssl-cert" in scripts:
            add_result("tls", {
                "severity": "Info", "type": "SSL Certificate",
                "url": _base_url, "host": _h, "port": p,
                "message": f"SSL Certificate on {_h}:{p}",
                "detail": {"raw": scripts["ssl-cert"][:1500]},
            })

        if "ssl-enum-ciphers" in scripts:
            _ct = scripts["ssl-enum-ciphers"]
            _cs = "Info"; _ctype = "TLS Cipher Suites"
            if any(f" - {g}" in _ct for g in ("C", "D", "F")):
                _cs = "High"; _ctype = "Weak TLS Cipher Suite"
            elif " - B" in _ct:
                _cs = "Medium"; _ctype = "Moderate TLS Cipher Suite"
            add_result("tls", {
                "severity": _cs, "type": _ctype,
                "url": _base_url, "host": _h, "port": p,
                "message": f"TLS Cipher Suites on {_h}:{p}",
                "detail": {"raw": _ct[:1500]},
            })

        if "ssl-heartbleed" in scripts and "VULNERABLE" in scripts["ssl-heartbleed"].upper():
            add_result("tls", {
                "severity": "Critical", "type": "SSL Heartbleed (CVE-2014-0160)",
                "url": _base_url, "host": _h, "port": p,
                "message": f"Heartbleed vulnerability on {_h}:{p}",
                "detail": {"raw": scripts["ssl-heartbleed"][:500]},
            })

        if "ssl-poodle" in scripts and "VULNERABLE" in scripts["ssl-poodle"].upper():
            add_result("tls", {
                "severity": "High", "type": "SSL POODLE (CVE-2014-3566)",
                "url": _base_url, "host": _h, "port": p,
                "message": f"POODLE vulnerability on {_h}:{p}",
                "detail": {"raw": scripts["ssl-poodle"][:500]},
            })

        if "ssl-dh-params" in scripts:
            _dh = scripts["ssl-dh-params"]
            if any(kw in _dh.lower() for kw in ("logjam", "weak", "anonymous")):
                add_result("tls", {
                    "severity": "Medium", "type": "Weak DH Parameters",
                    "url": _base_url, "host": _h, "port": p,
                    "message": f"Weak DH parameters on {_h}:{p}",
                    "detail": {"raw": _dh[:500]},
                })

        if "http-title" in scripts:
            add_result("tls", {
                "severity": "Info", "type": "HTTP Title",
                "url": _base_url, "host": _h, "port": p,
                "message": scripts["http-title"][:150],
                "detail": {"raw": scripts["http-title"]},
            })

        if "http-server-header" in scripts:
            add_result("tls", {
                "severity": "Info", "type": "HTTP Server Header",
                "url": _base_url, "host": _h, "port": p,
                "message": f"Server: {scripts['http-server-header'][:100]}",
                "detail": {"raw": scripts["http-server-header"]},
            })

        # NSE script çıktısında GERÇEK zafiyet sinyali taşıyanları vulnerability'e ekle.
        # B1/B3 FIX (FP): eski kod "vuln" SUBSTRING'ini arıyordu → http-xssed'in benign
        # çıktısı "No previously reported XSS vuln." içinde "vuln" geçtiği için HIGH
        # false-positive üretiyordu (kanıt "zafiyet YOK" diyor, severity HIGH diyordu).
        # Artık: (a) negatif/benign çıktıları ele, (b) yalnız nmap'in standart vuln
        # state'i olan TAM KELİME "vulnerable" (NOT VULNERABLE hariç) ya da gerçek bir
        # CVE-id (cve-YYYY-NNNN) sinyalini zafiyet say. Bilgilendirici scriptler
        # (http-xssed/http-title/...) artık yanlış alarm üretmez.
        _NSE_BENIGN = (
            "not vulnerable", "no previously reported", "couldn't find",
            "could not find", "no relevant", "no findings", "no cve",
            "none found", "no xss", "0 vulnerabilities",
        )
        for script_id, script_out in scripts.items():
            if not script_out:
                continue
            _low = script_out.lower()
            if any(_neg in _low for _neg in _NSE_BENIGN):
                continue
            _is_vuln = bool(
                (re.search(r"\bvulnerable\b", _low) and "not vulnerable" not in _low)
                or re.search(r"cve-\d{4}-\d{3,}", _low)
            )
            if _is_vuln:
                add_result("vulnerability", {
                    "severity": "High", "type": f"NSE: {script_id}",
                    "tool": "nmap-nse", "script": script_id,
                    "url": _base_url, "host": _h, "port": p,
                    "evidence": script_out[:500],
                })

        # Web servisleri teknoloji listesine ekle
        if svc in ("http", "https", "http-alt", "http-proxy"):
            ctx_techs = getattr(ctx, "technologies", None)
            if isinstance(ctx_techs, list) and "web" not in ctx_techs:
                ctx_techs.append("web")

    # OS tahmini results'a yaz (ctx.__slots__ kısıtı için güvenli)
    os_guesses = list({item["os_guess"] for item in scan_res if item.get("os_guess")})
    if os_guesses:
        results["os_guess"] = os_guesses[0]
        try:
            ctx.os_guess = os_guesses[0]
        except (AttributeError, TypeError) as _fix_e:
            _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")

    # Reporting uyumluluğu için results dict'e de yaz
    results["port_scan"] = port_records
    results["nmap"] = port_records
    results["open_ports"] = open_ports

    if not port_records:
        add_result("meta", {"stage": "portscan", "severity": "note", "message": "Açık port bulunamadı (Nmap)."})

    return _mk_result("portscan", "ok", {"scanned": nmap_mode, "open": len(open_ports)})

def run_discovery_extended(ctx) -> None:
    """
    Runs the advanced crawler discovery phase.
    Supports Visibility and Proxy.
    """
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None)
    if not url:
        return

    _logger.info(f"Starting Extended Discovery on {url}")
    session = getattr(ctx, "session", None) or hardened_session()
    
    # Configure Crawler
    c_cfg = CrawlerConfig()
    c_cfg.max_depth = int(_get_config(ctx, "crawl.max_depth", 3))
    c_cfg.max_pages = int(_get_config(ctx, "crawl.max_pages", 50))
    # Kapsam + kalıcılık ayarları (config.crawl.*) — önceden CrawlerConfig'e hiç
    # aktarılmıyordu: kullanıcı deny_paths/allow_paths verse bile yok sayılıyordu.
    c_cfg.timeout_http = int(_get_config(ctx, "crawl.timeout_http", c_cfg.timeout_http))
    for _key in ("allow_paths", "deny_paths", "blocklist_urls"):
        _val = _get_config(ctx, f"crawl.{_key}", None)
        if _val:
            setattr(c_cfg, _key, {str(x) for x in _val if x})
    for _key in ("allow_regex", "deny_regex"):
        _val = _get_config(ctx, f"crawl.{_key}", None)
        if _val:
            setattr(c_cfg, _key, [str(x) for x in _val if x])
    c_cfg.record_dir = _get_config(ctx, "crawl.record_dir", c_cfg.record_dir)
    c_cfg.resume = bool(_get_config(ctx, "crawl.resume", c_cfg.resume))
    c_cfg.checkpoint_every_pages = int(_get_config(ctx, "crawl.checkpoint_every_pages", c_cfg.checkpoint_every_pages))
    c_cfg.checkpoint_ttl_seconds = int(_get_config(ctx, "crawl.checkpoint_ttl_seconds", c_cfg.checkpoint_ttl_seconds))
    
    # Tarayıcı tabanlı JS keşfini config'ten etkinleştir (crawl.use_browser).
    # Aksi halde _run_browser_discovery() hiç çağrılmaz (tarayıcı daima headless).
    c_cfg.browser_js_discovery = bool(
        _get_config(ctx, "crawl.use_browser", c_cfg.browser_js_discovery)
    )
    c_cfg.browser_max_pages = int(
        _get_config(ctx, "crawl.browser.max_pages", c_cfg.browser_max_pages)
    )
    # Tarayıcı sayfa zaman aşımı — tarayıcı-crawler fazıyla aynı kaynak (browser.timeout_ms).
    c_cfg.browser_timeout_ms = int(
        _get_config(ctx, "crawl.browser.timeout_ms",
                    _get_config(ctx, "browser.timeout_ms", c_cfg.browser_timeout_ms))
    )
    # [Check 5] Proxy/Evasion
    proxy_server = _resolve_proxy(ctx)
    if proxy_server:
        _logger.info(f"[Evasion] Crawler using proxy: {proxy_server}")
        c_cfg.proxy_url = proxy_server

    # browser_js_discovery / proxy c_cfg üzerinden WebCrawler'a geçiyor
    crawler = WebCrawler(
        session,
        start_url=url,
        config=c_cfg,
        debug=bool(getattr(ctx, "debug", False)),
        driver=None
    )
    
    res = crawler.start()
    
    # Update Context Results
    if isinstance(res, dict):
        current_res = _results_dict(ctx)
        # Merge carefully
        found_endpoints = res.get("endpoints", [])
        
        # [WS3] Fallback: If no endpoints found, use base URL to ensure offensive scanners have a target.
        if not found_endpoints and url:
             _logger.info("Discovery yielded no endpoints. Forcing base URL as target for offensive phases.")
             found_endpoints = [url]
        
        # [WS3] Enhanced Form Parsing (User Logic Integration)
        # Force a fetch of base URL to parse dynamic inputs/forms if not done
        try:
             from websecure.core.form_parser import extract_all_inputs
             t_html = ""
             t_cookie = ""
             # Try to get HTML from crawler results if available, else fetch
             if isinstance(res, dict) and res.get("html"):
                  t_html = str(res.get("html") or "")
             elif ctx.session:
                  # Quick fetch
                  try:
                       rr = ctx.session.get(url, timeout=10)
                       t_html = rr.text
                       t_cookie = "; ".join(
                           f"{c.name}={c.value}" for c in getattr(rr, "cookies", [])
                       )
                  except Exception as exc:
                      import logging as _lg
                      _lg.getLogger("websecure.core.phases").debug(f"[Phases] Form fetch failed for {url}: {exc!r}")

             if t_html:
                  all_inputs = extract_all_inputs(t_html, url, cookie_header=t_cookie)
                  new_forms = all_inputs.get("forms", [])
                  if new_forms:
                        _logger.info(f"[FormParser] Extracted {len(new_forms)} forms (including dynamic script inputs).")
                        _merge_forms_meta(current_res, [{"url": url, "forms": new_forms}])
                  # Store additional extracted input vectors for scanners
                  for _key in ("url_params", "json_fields", "cookies", "headers"):
                        _vals = all_inputs.get(_key, [])
                        if _vals:
                             current_res.setdefault(_key, []).extend(_vals)
        except ImportError:
             _logger.warning("Could not import form_parser.")
        except Exception as e:
             _logger.error(f"Form parsing failed: {e}")

        _merge_endpoints(current_res, found_endpoints)

        # Diğer anahtarlar: forms_meta BİRLEŞTİRİLİR (eskiden toptan üzerine
        # yazılıyordu → FormParser'ın/diğer fazların formları kayboluyordu);
        # liste/sözlük olanlar genişletilir, yalnız skalerler atanır.
        with _RESULTS_MERGE_LOCK:
            for k, v in res.items():
                if k == "endpoints":
                    continue
                if k == "forms_meta":
                    _merge_forms_meta(current_res, v or [])
                elif isinstance(v, list) and isinstance(current_res.get(k), list):
                    _cur_list = current_res[k]
                    for _item in v:
                        if _item not in _cur_list:
                            _cur_list.append(_item)
                elif isinstance(v, dict) and isinstance(current_res.get(k), dict):
                    current_res[k].update(v)
                else:
                    current_res[k] = v
        
        ctx.results = current_res

    # -- Endpoint Seeding: probe parameterized paths when crawler found few --
    _seed_parameterized_endpoints(ctx)

    add_result("meta", {"stage": "discovery_extended", "count": len(getattr(ctx, "results", {}).get("endpoints", []))})
