"""Plan kurma ve koşturma: _offensive_phases, build_plan, run_plan_if_needed ve run() giriş noktası.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import concurrent.futures as _cf
import time as _t
from types import SimpleNamespace
from typing import Any
from typing import Dict
from typing import List
from typing import Tuple
from typing import Optional
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.core.reporting import log_warn
from websecure.core.phases._procs import (
    _SCAN_CANCEL,
)
from websecure.core.phases._common import (
    _ensure_results_bucket,
    _get,
    _logger,
)
from websecure.core.phases._policy import (
    Phase,
    _BACKGROUND_MAX_WORKERS,
    _BACKGROUND_PHASES,
    _DEFAULT_PHASE_PRIORITY,
    _FINALIZER_PHASES,
    _NON_OFFENSIVE_PHASES,
    _PHASE_PRIORITY,
    _STAGE_DISCOVERY,
    _STAGE_MAX_WORKERS,
    _STAGE_PRE_BACKGROUND,
    _STAGE_WAF,
    _prioritize_offensive_targets,
    _safe,
)
from websecure.core.phases._recon import (
    _quick_tech_probe,
    phase_waf_detect,
    run_portscan,
)
from websecure.core.phases._tools import (
    run_polyglot_probe,
)
from websecure.core.phases._discovery import (
    _runner_browser_crawler,
    _runner_discovery,
    _runner_http_crawler_orchestrator,
    _runner_katana,
    _runner_subdomain,
)
from websecure.core.phases._offensive import (
    _runner_auth_matrix,
    _runner_business_logic,
    _runner_business_logic_races,
    _runner_bypass_403,
    _runner_chain_reactor,
    _runner_clickjacking,
    _runner_cmdi,
    _runner_cors,
    _runner_crlf_injection,
    _runner_csrf,
    _runner_dalfox_verify,
    _runner_dom_xss,
    _runner_exploit_orchestrator,
    _runner_feroxbuster,
    _runner_ffuf,
    _runner_fuzz_and_param_discovery,
    _runner_graphql,
    _runner_headers_scanner,
    _runner_httpx_probe,
    _runner_idor,
    _runner_js_analysis,
    _runner_jwt,
    _runner_lfi,
    _runner_mass_assignment,
    _runner_nosqli,
    _runner_nuclei,
    _runner_oast_active,
    _runner_oast_verification,
    _runner_open_redirect,
    _runner_owasp_nuclei,
    _runner_param_pollution,
    _runner_passive_recon,
    _runner_prototype_pollution,
    _runner_race_condition,
    _runner_reporting_and_integration,
    _runner_scanners_file_upload,
    _runner_scanners_graphql,
    _runner_scanners_request_smuggling,
    _runner_scanners_ssrf_xxe,
    _runner_scanners_tls,
    _runner_scanners_ws_fuzz,
    _runner_server_injection,
    _runner_web_cache,
    _runner_plugins,
    _runner_session_scanner,
    _runner_sqli,
    _runner_sqlmap,
    _runner_ssrf,
    _runner_ssti,
    _runner_subdomain_takeover,
    _runner_active_verification,
    _runner_llm_verification,
    _runner_correlation,
    _runner_waf_bypass_validate,
    _runner_waf_fingerprint,
    _runner_xss,
    _runner_xxe,
)
from websecure.core.phases._finalize import (
    run_reporting_and_integration,
)


# ----------------------------- Plan Builder End ---------------------------

def _offensive_phases(ctx) -> List[Phase]:
    cfg = getattr(ctx, "config", {}) or {}
    off = cfg.get("offensive", {}) if isinstance(cfg, dict) else {}

    base_enabled = bool(_get(off, "enabled", True))
    # aggressive override: ctx.mode AGGRESSIVE => always evaluate offensive set
    mode = str(getattr(ctx, "mode", getattr(getattr(ctx, "config", {}), "mode", "")).upper())
    if mode in ("AGGRESSIVE","DEEP"):
        base_enabled = True
    # Max-power / no_timeout (default ON): the smart scan must run the FULL
    # offensive suite — never silently downgrade to a recon-only pass. An explicit
    # offensive.enabled=False in config is still honored (handled per-phase by the
    # user_val check inside _flag), so this only lifts the *implicit* gate.
    if base_enabled is not True and _get(off, "enabled") is not False:
        try:
            from websecure.core.http import no_timeout_enabled as _nt_full
            if _nt_full():
                base_enabled = True
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._plan._offensive_phases", _swallowed)
    # [Smart Tactics] "Avcı" Modu ve Derinlemesine Analiz
    detected_techs = getattr(ctx, "technologies", []) or []
    
    def _flag(key: str, default: bool = False, tech_trigger: Optional[str] = None) -> bool:
        """
        Phase etkinleştirme mantığı:
        1. Config'de AÇIK ise -> True
        2. Config'de KAPALI ise -> False (Kullanıcı explicit olarak kapattıysa saygı duy)
        3. Config'de BELİRSİZ ise:
           a. İlgili teknoloji tespit edildiyse -> TRUE (Smart Activation)
           b. Profil Aggressive/Deep ise -> TRUE
           c. Varsayılan (default) -> ...
        """
        
        # 1. Config Check (Explicit)
        user_val = _get(off, f"{key}.enabled")
        if user_val is False:
             return False # Kullanıcı ısrarla kapatmış
        if user_val is True:
             return True # Kullanıcı ısrarla açmış
             
        # 2. Smart Tech Trigger
        if tech_trigger and tech_trigger in detected_techs:
             print(f"[Smart Tactics] '{key}' modülü, '{tech_trigger}' algoritması tespit edildiği için OTOMATİK etkinleştirildi.")
             return True
             
        # 3. Profile/Default Fallback
        return base_enabled and default

    phases: List[Phase] = [
        Phase(id="waf_detect", title="WAF Tespiti", enabled=True, runner=lambda c: _safe(c, lambda: phase_waf_detect(c), "waf_detect"), tags=["waf","recon"]),
        Phase(id="subdomain", title="Subdomain Enumeration", enabled=_flag("subdomain", default=True), runner=lambda c: _safe(c, lambda: _runner_subdomain(c), "subdomain"), tags=["recon","dns","passive"]),
        Phase(
            id="katana",
            title="Katana JS-Aware Web Crawler",
            enabled=_flag("katana", default=True),
            runner=lambda c: _safe(c, lambda: _runner_katana(c), "katana"),
            tags=["recon", "crawler", "js", "endpoints"],
        ),
        Phase(
            id="browser_crawler",
            title="Browser Crawler (Playwright/SPA)",
            enabled=_flag("browser_crawler", default=True),
            runner=lambda c: _safe(c, lambda: _runner_browser_crawler(c), "browser_crawler"),
            tags=["recon", "crawler", "js", "spa", "playwright"],
        ),
        Phase(id="discovery", title="Keşif", enabled=True, runner=lambda c: _safe(c, lambda: _runner_discovery(c), "discovery"), tags=["crawl","map"]),
        Phase(
            id="http_crawler_orchestrator",
            title="HTTP Crawler Orchestrator (OpenAPI/GraphQL/gRPC/Param)",
            enabled=_flag("http_crawler_orchestrator", default=True),
            runner=lambda c: _safe(c, lambda: _runner_http_crawler_orchestrator(c), "http_crawler_orchestrator"),
            tags=["crawl", "recon", "endpoints", "openapi", "graphql"],
        ),
        Phase(id="passive_recon", title="Pasif Keşif", enabled=_flag("passive_recon", default=True), runner=lambda c: _safe(c, lambda: _runner_passive_recon(c), "passive_recon"), tags=["passive"]),
        Phase(
            id="httpx_probe",
            title="httpx HTTP/2 Prob & Teknoloji Tespiti",
            enabled=_flag("httpx_probe", default=True),
            runner=lambda c: _safe(c, lambda: _runner_httpx_probe(c), "httpx_probe"),
            tags=["recon", "tech-detect", "http2"],
        ),
        Phase(id="js_analysis", title="JS Dosya & Endpoint Analizi", enabled=True, runner=lambda c: _safe(c, lambda: _runner_js_analysis(c), "js_analysis"), tags=["js","recon","secrets"]),
        Phase(id="ffuf", title="FFUF Content & File Fuzzing", enabled=True, runner=lambda c: _safe(c, lambda: _runner_ffuf(c), "ffuf"), tags=["fuzz","content","files"]),
        Phase(id="feroxbuster", title="Feroxbuster Recursive Discovery", enabled=True, runner=lambda c: _safe(c, lambda: _runner_feroxbuster(c), "feroxbuster"), tags=["fuzz","content"]),
        Phase(id="nuclei", title="Nuclei Vulnerability Scanner", enabled=_flag("nuclei", default=True), runner=lambda c: _safe(c, lambda: _runner_nuclei(c), "nuclei"), tags=["vuln","cve","nuclei"]),
        Phase(id="port_scan", title="Port Taraması", enabled=True, runner=lambda c: _safe(c, lambda: run_portscan(c), "portscan"), tags=["infra","port"]),
        Phase(id="xss", title="XSS Scan (Nuclei/Dalfox)", enabled=_flag("xss", default=True), runner=lambda c: _safe(c, lambda: _runner_xss(c), "xss"), tags=["xss","active"]),
        Phase(id="sqli", title="SQL Injection (Python)", enabled=_flag("sqli", default=True), runner=lambda c: _safe(c, lambda: _runner_sqli(c), "sqli"), tags=["sqli","active"]),
        Phase(
            id="dalfox_verify",
            title="Dalfox XSS Doğrulama",
            enabled=_flag("dalfox_verify", default=True),
            runner=lambda c: _safe(c, lambda: _runner_dalfox_verify(c), "dalfox_verify"),
            tags=["xss", "verify", "dalfox"],
        ),
        Phase(id="csrf", title="CSRF Scanner", enabled=_flag("csrf", default=True), runner=lambda c: _safe(c, lambda: _runner_csrf(c), "csrf"), tags=["csrf","active"]),
        Phase(
            id="scanners.ssrf_xxe",
            title="SSRF/XXE",
            enabled=_flag("scanners.ssrf_xxe", default=True), # Deep profilde varsayılan açık olsun
            runner=lambda c: _safe(c, lambda: _runner_scanners_ssrf_xxe(c), "scanners.ssrf_xxe"),
            tags=["active", "oast"],
        ),
        Phase(
            id="scanners.request_smuggling",
            title="HTTP Request Smuggling",
            enabled=_flag("scanners.request_smuggling", default=True),
            runner=lambda c: _safe(c, lambda: _runner_scanners_request_smuggling(c), "scanners.request_smuggling"),
            tags=["active", "http"],
        ),
        Phase(
            id="mass_assignment",
            title="Mass Assignment",
            enabled=_flag("mass_assignment", default=True, tech_trigger="rest_api"),
            runner=lambda c: _safe(c, lambda: _runner_mass_assignment(c), "mass_assignment"),
            tags=["api", "json"],
        ),
        Phase(
            id="nosqli",
            title="NoSQL Injection",
            enabled=_flag("nosqli", default=True, tech_trigger="rest_api"), # API varsa NoSQL riski yüksek
            runner=lambda c: _safe(c, lambda: _runner_nosqli(c), "nosqli"),
            tags=["api", "query"],
        ),
        Phase(
            id="polyglot_probe",
            title="Polyglot Injection-Surface Probe",
            enabled=_flag("polyglot_probe", default=True),
            runner=lambda c: _safe(c, lambda: run_polyglot_probe(c), "polyglot_probe"),
            tags=["active", "triage", "fuzz"],
        ),
        Phase(
            id="scanners.file_upload",
            title="File Upload Abuse",
            enabled=_flag("scanners.file_upload", default=True),
            runner=lambda c: _safe(c, lambda: _runner_scanners_file_upload(c), "scanners.file_upload"),
            tags=["active", "upload"],
        ),
        Phase(
            id="scanners.graphql",
            title="GraphQL Scanner",
            enabled=_flag("scanners.graphql", default=True, tech_trigger="graphql"),
            runner=lambda c: _safe(c, lambda: _runner_scanners_graphql(c), "scanners.graphql"),
            tags=["active", "graphql"],
        ),
        Phase(
            id="scanners.ws_fuzz",
            title="WebSocket Fuzzer",
            enabled=_flag("scanners.ws_fuzz", default=True, tech_trigger="websocket"),
            runner=lambda c: _safe(c, lambda: _runner_scanners_ws_fuzz(c), "scanners.ws_fuzz"),
            tags=["active", "websocket"],
        ),
        Phase(
            id="scanners.tls",
            title="TLS/SSL Analysis",
            enabled=_flag("scanners.tls", default=True),
            runner=lambda c: _safe(c, lambda: _runner_scanners_tls(c), "scanners.tls"),
            tags=["ssl", "config"],
        ),
        Phase(
            id="sqlmap",
            title="SQLMap Scan",
            enabled=_flag("sqlmap", default=True),
            runner=lambda c: _safe(c, lambda: _runner_sqlmap(c), "sqlmap"),
            tags=["sqli", "active"],
        ),
        Phase(
            id="jwt",
            title="JWT Manipülasyonları",
            enabled=_flag("jwt", default=True, tech_trigger="rest_api"),
            runner=lambda c: _safe(c, lambda: _runner_jwt(c), "jwt"),
            tags=["auth", "token"],
        ),
        Phase(id="races", title="Race/Concurrency", enabled=_flag("races", default=True), runner=lambda c: _safe(c, lambda: _runner_business_logic_races(c), "races"), tags=["race","concurrency"]),
        Phase(
            id="scanners.graphql_attacks",
            title="GraphQL Saldırı Seti",
            enabled=_flag("graphql_attacks", default=True, tech_trigger="graphql"),
            runner=lambda c: _safe(c, lambda: _runner_graphql(c), "scanners.graphql_attacks"),
            tags=["graphql", "api"],
        ),
        Phase(
            id="owasp_and_nuclei",
            title="OWASP & Nuclei",
            enabled=_flag("owasp_nuclei", default=True),
            runner=lambda c: _safe(c, lambda: _runner_owasp_nuclei(c), "owasp_and_nuclei"),
            tags=["active", "signatures"],
        ),
        # Phase 4 new scanners
        Phase(
            id="ssti",
            title="SSTI (Template Injection)",
            enabled=_flag("ssti", default=True),
            runner=lambda c: _safe(c, lambda: _runner_ssti(c), "ssti"),
            tags=["active", "injection", "rce"],
        ),
        Phase(
            id="idor",
            title="IDOR / Object Access Control",
            enabled=_flag("idor", default=True),
            runner=lambda c: _safe(c, lambda: _runner_idor(c), "idor"),
            tags=["active", "access_control"],
        ),
        Phase(
            id="auth_matrix",
            title="Authorization Matrix",
            enabled=_flag("auth_matrix", default=True),
            runner=lambda c: _safe(c, lambda: _runner_auth_matrix(c), "auth_matrix"),
            tags=["auth", "access_control"],
        ),
        Phase(
            id="dom_xss",
            title="DOM XSS (Browser-based)",
            enabled=_flag("dom_xss", default=True),
            runner=lambda c: _safe(c, lambda: _runner_dom_xss(c), "dom_xss"),
            tags=["xss", "browser", "dom"],
        ),
        Phase(
            id="open_redirect",
            title="Open Redirect",
            enabled=_flag("open_redirect", default=True),
            runner=lambda c: _safe(c, lambda: _runner_open_redirect(c), "open_redirect"),
            tags=["active", "redirect", "a01"],
        ),
        # ── Yeni tarayıcı fazları ──────────────────────────────────────────
        Phase(
            id="cmdi",
            title="Command Injection (CMDi)",
            enabled=_flag("cmdi", default=True),
            runner=lambda c: _safe(c, lambda: _runner_cmdi(c), "cmdi"),
            tags=["active", "injection", "rce"],
        ),
        Phase(
            id="lfi",
            title="LFI / Directory Traversal",
            enabled=_flag("lfi", default=True),
            runner=lambda c: _safe(c, lambda: _runner_lfi(c), "lfi"),
            tags=["active", "lfi", "traversal", "rce"],
        ),
        Phase(
            id="cors",
            title="CORS Misconfiguration",
            enabled=_flag("cors", default=True),
            runner=lambda c: _safe(c, lambda: _runner_cors(c), "cors"),
            tags=["active", "cors", "config", "a05"],
        ),
        Phase(
            id="subdomain_takeover",
            title="Subdomain Takeover",
            enabled=_flag("subdomain_takeover", default=True),
            runner=lambda c: _safe(c, lambda: _runner_subdomain_takeover(c), "subdomain_takeover"),
            tags=["active", "dns", "takeover", "recon"],
        ),
        Phase(
            id="session_scanner",
            title="Session & Cookie Güvenliği",
            enabled=_flag("session_scanner", default=True),
            runner=lambda c: _safe(c, lambda: _runner_session_scanner(c), "session_scanner"),
            tags=["active", "auth", "session", "cookie"],
        ),
        Phase(
            id="crlf_injection",
            title="CRLF Injection / Header Injection",
            enabled=_flag("crlf_injection", default=True),
            runner=lambda c: _safe(c, lambda: _runner_crlf_injection(c), "crlf_injection"),
            tags=["active", "injection", "header", "a03"],
        ),
        Phase(
            id="server_injection",
            title="XSLT / LDAP / EL / XPath / Deserialization / Type Juggling / ReDoS / Log4Shell / ORM / CSV",
            enabled=_flag("server_injection", default=True),
            runner=lambda c: _safe(c, lambda: _runner_server_injection(c), "server_injection"),
            tags=["active", "injection", "deserialization", "auth", "a03", "a08"],
        ),
        Phase(
            id="web_cache",
            title="Host Header / Web Cache Poisoning / Cache Deception",
            enabled=_flag("web_cache", default=True),
            runner=lambda c: _safe(c, lambda: _runner_web_cache(c), "web_cache"),
            tags=["active", "cache", "header", "a05"],
        ),
        Phase(
            id="plugins",
            title="Yerel Plugin'ler (websecure plugin enable)",
            enabled=_flag("plugins", default=True),
            runner=lambda c: _safe(c, lambda: _runner_plugins(c), "plugins"),
            tags=["active", "plugin"],
        ),
        # ── Faz 20 — eski offensive katmanında vardı, plan'a eklendi ────────
        Phase(
            id="bypass_403",
            title="403 Bypass (Path/Verb/Header)",
            enabled=_flag("bypass_403", default=True),
            runner=lambda c: _safe(c, lambda: _runner_bypass_403(c), "bypass_403"),
            tags=["active", "access_control", "bypass"],
        ),
        Phase(
            id="clickjacking",
            title="Clickjacking / Double-Click Jacking",
            enabled=_flag("clickjacking", default=True),
            runner=lambda c: _safe(c, lambda: _runner_clickjacking(c), "clickjacking"),
            tags=["active", "ui", "clickjacking"],
        ),
        Phase(
            id="param_pollution",
            title="HTTP Parameter Pollution (HPP)",
            enabled=_flag("param_pollution", default=True),
            runner=lambda c: _safe(c, lambda: _runner_param_pollution(c), "param_pollution"),
            tags=["active", "injection", "waf_bypass"],
        ),
        Phase(
            id="business_logic",
            title="Business Logic Flaws",
            enabled=_flag("business_logic", default=True),
            runner=lambda c: _safe(c, lambda: _runner_business_logic(c), "business_logic"),
            tags=["active", "logic", "a04"],
        ),
        # ── Faz 3 — Yeni bağlanan scanner'lar ────────────────────────────────
        Phase(
            id="prototype_pollution",
            title="Prototype Pollution",
            enabled=_flag("prototype_pollution", default=True),
            runner=lambda c: _safe(c, lambda: _runner_prototype_pollution(c), "prototype_pollution"),
            tags=["active", "injection", "js", "api"],
        ),
        Phase(
            id="xxe",
            title="XXE (XML External Entity)",
            enabled=_flag("xxe", default=True),
            runner=lambda c: _safe(c, lambda: _runner_xxe(c), "xxe"),
            tags=["active", "injection", "xml", "oast"],
        ),
        Phase(
            id="ssrf",
            title="SSRF (Server-Side Request Forgery)",
            enabled=_flag("ssrf", default=True),
            runner=lambda c: _safe(c, lambda: _runner_ssrf(c), "ssrf"),
            tags=["active", "ssrf", "oast"],
        ),
        Phase(
            id="headers_scanner",
            title="Security Headers Analizi (Tam)",
            enabled=_flag("headers_scanner", default=True),
            runner=lambda c: _safe(c, lambda: _runner_headers_scanner(c), "headers_scanner"),
            tags=["passive", "headers", "config", "a05"],
        ),
        Phase(
            id="race_condition",
            title="Race Condition (Tam Orchestrator)",
            enabled=_flag("race_condition", default=True),
            runner=lambda c: _safe(c, lambda: _runner_race_condition(c), "race_condition"),
            tags=["active", "race", "concurrency", "logic"],
        ),
        Phase(
            id="waf_fingerprint",
            title="WAF Davranış Parmak İzi",
            enabled=_flag("waf_fingerprint", default=True),
            runner=lambda c: _safe(c, lambda: _runner_waf_fingerprint(c), "waf_fingerprint"),
            tags=["waf", "recon", "fingerprint"],
        ),
        Phase(
            id="waf_bypass_validate",
            title="WAF Bypass Doğrulama",
            enabled=_flag("waf_bypass_validate", default=True),
            runner=lambda c: _safe(c, lambda: _runner_waf_bypass_validate(c), "waf_bypass_validate"),
            tags=["waf", "bypass", "offensive"],
        ),
        Phase(
            id="exploit_orchestrator",
            title="Exploit Orchestrator (Zincir Saldırı)",
            enabled=_flag("exploit_orchestrator", default=True),
            runner=lambda c: _safe(c, lambda: _runner_exploit_orchestrator(c), "exploit_orchestrator"),
            tags=["exploitation", "rce", "post_exploit", "chain"],
        ),
        Phase(
            id="chain_reactor",
            title="Chain Reactor (Çok-Sıçramalı Zincir + Exploit)",
            enabled=_flag("chain_reactor", default=True),
            runner=lambda c: _safe(c, lambda: _runner_chain_reactor(c), "chain_reactor"),
            tags=["exploitation", "chain", "correlation", "post_exploit"],
        ),
        Phase(
            id="oast_active",
            title="Aktif OAST (OOB Enjeksiyon)",
            enabled=_flag("oast_active", default=True),
            runner=lambda c: _safe(c, lambda: _runner_oast_active(c), "oast_active"),
            tags=["oast", "blind", "active", "ssrf"],
        ),
        Phase(
            id="oast_verification",
            title="OAST Callback Doğrulama (Interactsh)",
            enabled=_flag("oast_verification", default=True),
            runner=lambda c: _safe(c, lambda: _runner_oast_verification(c), "oast_verification"),
            tags=["oast", "verify", "blind", "ssrf", "xxe"],
        ),
        Phase(
            id="fuzz_param_discovery",
            title="Fuzz & Parametre Keşfi",
            enabled=_flag("fuzz_param_discovery", default=True),
            runner=lambda c: _safe(c, lambda: _runner_fuzz_and_param_discovery(c), "fuzz_param_discovery"),
            tags=["fuzz", "param", "discovery", "active"],
        ),
        # ── Doğrulama & Raporlama ─────────────────────────────────────────
        Phase(id="active_verification", title="Aktif Yeniden Doğrulama (PoC)", enabled=_flag("active_verification", default=True), runner=lambda c: _safe(c, lambda: _runner_active_verification(c), "active_verification"), tags=["verify", "active", "poc"]),
        Phase(id="llm_verification", title="LLM Doğrulama (Katman 2)", enabled=_flag("llm_verification", default=False), runner=lambda c: _safe(c, lambda: _runner_llm_verification(c), "llm_verification"), tags=["verify", "llm"]),
        Phase(id="correlation", title="Korelasyon & Payload Geri Besleme", enabled=True, runner=lambda c: _safe(c, lambda: _runner_correlation(c), "correlation"), tags=["correlation", "feedback"]),
        Phase(id="reporting", title="Raporlama", enabled=True, runner=lambda c: _safe(c, lambda: _runner_reporting_and_integration(c), "reporting"), tags=["report"])
    ]

    # Görünürlüklerini koru; devre dışı olanlar için reason ekle
    for ph in phases:
        if not ph.enabled and not ph.reason:
            ph.reason = "config.offensive.{}.enabled = false".format(
                ph.id if ph.id != "scanners.graphql_attacks" else "graphql_attacks"
            )
    return phases

def build_plan(ctx) -> List[Dict[str, Any]]:
    """
    Tüm planı döndürür. Mevcut (varsa) `ctx.base_plan` üzerinden genişletme yapar.
    Eğer ctx.base_plan yoksa yalnızca `offensive` fazları döndürür.
    Dönen yapı sade dict'lere dönüştürülür; runner callables korunur.
    """
    # Faz 17: Plugin registry — built-in scanner'ları kaydet + entry point plugin'lerini yükle
    try:
        from websecure.core.plugin_registry import get_registry as _get_registry
        _reg = _get_registry()
        _reg.register_builtins()
        _reg.discover_entry_points()
        _logger.debug(f"[phases] Plugin registry: {len(_reg.list_all())} plugin yüklendi")
    except Exception as _preg_exc:
        _logger.debug(f"[phases] Plugin registry başlatılamadı: {_preg_exc!r}")

    # Quick tech probe before phase selection so tech_trigger flags work correctly
    if not getattr(ctx, "technologies", None):
        try:
            _quick_tech_probe(ctx)
        except Exception as exc:
            _logger.debug(f"[phases] Quick tech probe failed: {exc!r}")

    # Faz 18: LoginDiscovery — giriş sayfalarını bul ve ctx'e kaydet
    try:
        from websecure.core.analysis import discover_login_urls_with_config
        url = (getattr(ctx, "url", "") or getattr(ctx, "base_url", "")
               or getattr(ctx, "target", ""))
        cfg = getattr(ctx, "config", {}) or {}
        if (url and not getattr(ctx, "login_urls", None)
                and (cfg.get("login_discovery") or {}).get("enabled", True)):
            session = getattr(ctx, "session", None)
            login_urls = discover_login_urls_with_config(session, url, cfg=cfg)
            if login_urls:
                try:
                    ctx.login_urls = login_urls
                except AttributeError:
                    pass
                add_result("meta", {"stage": "login_discovery",
                                    "login_urls": login_urls[:10]})
                _logger.info(f"[phases] LoginDiscovery: {len(login_urls)} giriş URL'si bulundu")
    except Exception as _ld_exc:
        _logger.debug(f"[phases] LoginDiscovery hatası: {_ld_exc!r}")

    # Faz 6: PayloadEngine — CMS-aware payload pre-computation after tech probe
    try:
        from websecure.core.payload_engine import get_engine as _get_payload_engine
        _pe = _get_payload_engine()
        _techs = list(getattr(ctx, "technologies", []) or [])
        if _techs:
            _cms_name = _pe.fingerprinter.detect(_techs)
            if _cms_name and not getattr(ctx, "detected_cms", None):
                ctx.detected_cms = _cms_name
                _logger.info(f"[phases] PayloadEngine CMS tespit: {_cms_name}")
            _cms_paths = _pe.get_cms_paths(_techs)
            if _cms_paths and not getattr(ctx, "cms_extra_paths", None):
                ctx.cms_extra_paths = _cms_paths
            _ctx_payloads: dict = {}
            for _cat in ("sqli", "xss", "rce", "lfi"):
                _ctx_payloads[_cat] = _pe.get(category=_cat, tech_tags=_techs, limit=100)
            ctx.cms_payloads = _ctx_payloads
            add_result("meta", {
                "stage": "cms_payload_init",
                "cms": _cms_name,
                "techs": _techs,
                "cms_paths_count": len(_cms_paths),
            })
    except Exception as _pe_exc:
        _logger.debug(f"[phases] PayloadEngine init error: {_pe_exc}")

    base: List[Phase] = []
    existing = getattr(ctx, "base_plan", None)
    if isinstance(existing, list):
    # Plan: discovery -> headers -> tls -> offensive -> finalize
        for item in existing:
            if isinstance(item, Phase):
                base.append(item)
            elif isinstance(item, dict):
                base.append(Phase(
                    id=item.get("id") or item.get("name") or "phase",
                    title=item.get("title") or item.get("name") or item.get("id") or "Phase",
                    enabled=bool(item.get("enabled", True)),
                    reason=item.get("reason"),
                    runner=item.get("runner"),
                    tags=list(item.get("tags", [])),
                    visible=bool(item.get("visible", True))
                ))

    out: List[Dict[str, Any]] = []
    for ph in base + _offensive_phases(ctx):
        out.append({
            "id": ph.id,
            "title": ph.title,
            "enabled": ph.enabled,
            "reason": ph.reason,
            "visible": ph.visible,
            "tags": ph.tags,
            "runner": ph.runner,
        })
        # Akış düzeltmesi: raporlama fazı plan dışı tutulur; final rapor flush_reporting ile yapılır.
    out = [p for p in out if str(p.get('id') or '').lower() not in ('report','reporting') and 'report' not in (p.get('tags') or [])]
    return out


# Faz 5 — CVE sınıfı → onu test eden offensive faz(lar). Bir bileşenin bilinen
# açığı varsa, o saldırı sınıfının scanner'ları önce gönderilsin (yalnız sıra;
# hiçbir faz kapatılmaz/açılmaz). map_cve_to_vuln_type vokabülerine hizalı.
_HINT_TO_PHASES: Dict[str, Tuple[str, ...]] = {
    "sql injection": ("sqli", "sqlmap"),
    "xss": ("xss", "dom_xss", "dalfox_verify"),
    "ssrf": ("ssrf", "scanners.ssrf_xxe"),
    "lfi": ("lfi",),
    "command injection": ("cmdi",),
    "ssti": ("ssti",),
    "xxe": ("xxe", "scanners.ssrf_xxe"),
    "file upload": ("scanners.file_upload",),
}
# Eşleşme güvenine göre boost: kesin (firm/confirmed) güçlü, OSV-tentative ılımlı,
# 'potential' (banner-only/versiyonsuz zayıf) SIFIR → zayıf tahminle saldırı
# sırası bozulmaz (FP önleme kuralıyla tutarlı).
_CVE_CONF_BOOST: Dict[str, int] = {
    "confirmed": 20, "firm": 20, "tentative": 10, "potential": 0}


def _feed_cve_hints(ctx: Any) -> None:
    """Keşif-sonrası / saldırı-öncesi köprü (Faz 5): tespit edilen sürümleri bilinen
    CVE'lerle eşleştirip SONUCUN offensive aşamasını YÖNLENDİRMESİNİ sağlar —
    bilinen-savunmasız bir bileşenin ima ettiği saldırı sınıflarının scanner'ları
    öncelik boost'u alır, böylece havuz slotlarını önce kapar. Tamamen additif:
    hiçbir faz kapatılmaz, yalnız gönderim sırası değişir. offensive.cve.online
    kapalı VE çevrimdışı CVE veritabanı yoksa hiçbir şey yapmaz (cve_lookup_possible).
    """
    try:
        cfg = getattr(ctx, "config", {}) or {}
        if not isinstance(cfg, dict):
            cfg = getattr(cfg, "__dict__", {}) or {}
        cve_cfg = ((cfg.get("offensive") or {}).get("cve") or {}) \
            if isinstance(cfg, dict) else {}
        from websecure.core.cve_matcher import cve_lookup_possible
        if not cve_lookup_possible(cfg):        # etkin VE (çevrimiçi YA DA yerel veritabanı)
            return
        if not cve_cfg.get("feed_payloads", True):
            return
        results = _ensure_results_bucket(ctx)
        from websecure.core.tech_inventory import inventory_from_results
        inv = inventory_from_results(results)
        if inv.is_empty() or not inv.versioned():
            return
        import os as _os
        from websecure.core.cve_matcher import build_matcher
        from websecure.core.cve_verifier import map_cve_to_vuln_type
        cache_dir = _os.path.join(_os.path.expanduser("~"), ".websecure", "cve_cache")
        matcher = build_matcher(cfg, cache_dir=cache_dir)
        matches = matcher.match(inv)
        boost: Dict[str, int] = {}
        hints: set = set()
        for cves in matches.values():
            for c in cves:
                vt = map_cve_to_vuln_type(getattr(c, "summary", "") or "")
                if not vt:
                    continue
                hints.add(vt)
                b = _CVE_CONF_BOOST.get(
                    getattr(c, "match_confidence", "tentative"), 10)
                if b <= 0:
                    continue
                for pid in _HINT_TO_PHASES.get(vt, ()):
                    boost[pid] = max(boost.get(pid, 0), b)
        if hints:
            results["cve_vuln_hints"] = sorted(hints)
        if boost:
            try:
                ctx.cve_phase_boost = boost
            except (AttributeError, TypeError):
                if isinstance(ctx, dict):
                    ctx["cve_phase_boost"] = boost
            _logger.info("[phases] CVE hint → offensive öncelik boost: %s", boost)
    except Exception as exc:
        _logger.debug("[phases] _feed_cve_hints atlandı: %r", exc)


def run_plan_if_needed(ctx: Any):
    """
    Executes the unified scan plan if not already executed.
    Orchestrates discovery, portscan, tls, offensive phases based on config.
    """
    # Reset circuit breaker at scan start so previous scan's OPEN state doesn't bleed in
    try:
        from websecure.core.circuit_breaker import reset_circuit_breaker as _reset_cb
        _reset_cb()
    except Exception as _fix_e:
        _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")

    # Aynı şekilde mid-scan "hedef erişilemez" monitörünü de sıfırla (uzun ömürlü
    # süreçte önceki taramanın 'decided/durduruldu' durumu yeni taramaya sızmasın).
    try:
        from websecure.core.http import reset_target_down_state as _reset_tdn
        _reset_tdn()
    except Exception as _fix_e2:
        _logger.debug(f"[core.phases.__init__] {type(_fix_e2).__name__}: {_fix_e2!r}")

    plan = build_plan(ctx)
    if not plan:
        add_result("meta", {"stage": "plan", "status": "empty_plan"})
        return

    _logger.info(f"[Phases] Executing plan with {len(plan)} steps.")

    results = _ensure_results_bucket(ctx)
    # Mark start
    results.setdefault("meta", {})["scan_start"] = _t.time()

    # ------------------------------------------------------------------
    # Global scan deadline — stops the entire scan after N minutes so
    # aggressive mode never runs for 4+ hours.  Configurable via
    # config.global_timeout_s (default: 90 minutes).
    # ------------------------------------------------------------------
    cfg_obj = (ctx if isinstance(ctx, dict) else vars(ctx) if hasattr(ctx, "__dict__") else {})
    _global_cfg = (cfg_obj.get("config") or {}) if isinstance(cfg_obj, dict) else {}
    if not isinstance(_global_cfg, dict):
        _global_cfg = {}
    _global_timeout_s = int(_global_cfg.get("global_timeout_s", 90 * 60))  # 90 min default
    # Max-power / timeout-free mode: no global deadline — the scan runs every phase
    # to completion. Ctrl+C (_SCAN_CANCEL) remains the single cooperative stop.
    _no_timeout_mode = False
    try:
        from websecure.core.http import no_timeout_enabled as _nt_enabled
        _no_timeout_mode = bool(_nt_enabled())
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._plan.run_plan_if_needed", _swallowed)
        _no_timeout_mode = False
    if _no_timeout_mode:
        _global_deadline = float("inf")
        _logger.info("[phases] Global scan budget: SINIRSIZ (no_timeout aktif — hicbir faz atlanmaz)")
    else:
        _global_deadline = _t.monotonic() + _global_timeout_s
        _logger.info("[phases] Global scan budget: %d min", _global_timeout_s // 60)

    _is_debug = ctx.get("debug") if isinstance(ctx, dict) else getattr(ctx, "debug", False)

    # Canlı terminal paneli (gerçek terminalde tek yerinde güncellenen panel;
    # yönlendirilmiş çıktı / --debug → satır görünümü). Tarayıcı penceresi/ses yok.
    from websecure.core.live_monitor import get_live_monitor, scan_info_from_ctx
    _monitor = get_live_monitor()
    _monitor.begin_scan(
        scan_info_from_ctx(ctx, [(str(i.get("id")), str(i.get("title", i.get("id"))))
                                 for i in plan
                                 if i.get("enabled", False) and i.get("visible", True)
                                 and callable(i.get("runner"))]),
        debug=bool(_is_debug),
    )

    # ------------------------------------------------------------------
    # Helper: run one plan item, used by both serial and parallel paths
    # ------------------------------------------------------------------
    def _run_phase_item(item: Dict[str, Any]) -> None:
        pid     = item.get("id")
        runner  = item.get("runner")
        enabled = item.get("enabled", False)
        if not (enabled and callable(runner)):
            if _is_debug:
                _logger.debug("Skipping phase %s (enabled=%s)", pid, enabled)
            return
        visible = item.get("visible", True)
        if visible:
            _monitor.phase_started(str(pid), str(item.get("title", pid)))
        start_t = _t.time()
        # ÇİFT _safe SARMASI BUG FIX: her Phase.runner zaten kendini _safe ile
        # sarıyor (runner=lambda c: _safe(c, lambda: _runner_X(c), "X")). Burada
        # tekrar _safe(ctx, lambda: runner(ctx), pid) çağırmak fazı İKİ watchdog
        # thread'iyle iç içe çalıştırıyordu → eşzamanlı timeout'ta ÇİFT "Phase X
        # exceeded ... skipped" logu (logda subdomain_takeover/dom_xss/sqlmap 2x)
        # + gereksiz thread/kaynak. runner'ı doğrudan çağır — koruma iç _safe'te.
        try:
            runner(ctx)
        finally:
            if visible:
                try:
                    from websecure.core.http import is_phase_abandoned as _abandoned
                    _st = "timeout" if _abandoned(str(pid)) else "ok"
                except ImportError:
                    _st = "ok"
                _monitor.phase_finished(str(pid), _st)
        if _is_debug:
            print(f"    -> {pid} finished in {_t.time() - start_t:.2f}s")

    # ------------------------------------------------------------------
    # Build lookup: phase_id -> plan item
    # ------------------------------------------------------------------
    _phase_map: Dict[str, Dict[str, Any]] = {
        str(item["id"]): item for item in plan if item.get("id")
    }
    _executed: set = set()  # tracks ids already dispatched

    # ------------------------------------------------------------------
    # STAGED + BACKGROUND execution (Madde 4 — Adım B). Dependent chain runs in
    # ordered stages (waf → discovery → offensive → finalizers); independent
    # work runs in a background lane that overlaps every stage and is joined
    # before the finalizers. Request volume is throttled by the global AIMD gate.
    # ------------------------------------------------------------------
    def _deadline_or_cancel() -> bool:
        if _SCAN_CANCEL.is_set():
            _logger.info("[phases] Scan cancelled — stopping plan execution")
            return True
        if _t.monotonic() > _global_deadline:
            _logger.warning(
                "[phases] Global scan timeout (%d min) — stopping early", _global_timeout_s // 60
            )
            add_result("errors", {
                "type": "global_scan_timeout",
                "timeout_secs": _global_timeout_s,
                "message": f"Scan exceeded {_global_timeout_s // 60}min global deadline",
            })
            return True
        return False

    def _enabled(ids):
        """Plan-ordered, enabled, not-yet-dispatched items for the given ids."""
        idset = set(ids)
        return [
            it for it in plan
            if it.get("id") in idset and it.get("id") not in _executed
            and it.get("enabled", False) and callable(it.get("runner"))
        ]

    def _run_stage(items, label: str) -> None:
        items = [it for it in items if it.get("id") not in _executed]
        for it in items:
            _executed.add(it.get("id"))
        if not items:
            return
        # Madde 4 — Adım D: yüksek-öncelikli (yüksek-değer/severity) fazlar havuz
        # slotlarını ÖNCE kapsın. Stable sort → eşit öncelikte plan sırası korunur.
        # Faz 5: CVE'den gelen offensive öncelik boost'u (bilinen-savunmasız
        # bileşenin saldırı sınıfı) temel önceliğe eklenir — yalnız gönderim sırası.
        _cve_boost = getattr(ctx, "cve_phase_boost", None)
        if _cve_boost is None and isinstance(ctx, dict):
            _cve_boost = ctx.get("cve_phase_boost")
        _cve_boost = _cve_boost or {}
        items.sort(key=lambda it: -(
            _PHASE_PRIORITY.get(it.get("id"), _DEFAULT_PHASE_PRIORITY)
            + _cve_boost.get(it.get("id"), 0)))
        if len(items) == 1:
            _run_phase_item(items[0])
            return
        _logger.info("[phases] %s (%d faz): %s", label, len(items),
                     [it.get("id") for it in items])
        with _cf.ThreadPoolExecutor(max_workers=min(len(items), _STAGE_MAX_WORKERS)) as pool:
            futs = {pool.submit(_run_phase_item, it): it.get("id") for it in items}
            for fut in _cf.as_completed(futs):
                try:
                    fut.result()
                except Exception as exc:
                    _logger.error("[phases] Stage phase error (id=%s): %s", futs[fut], exc)

    # Ön aşama: gerçek tarayıcı keşfi, gürültülü arka plan şeridi hedefi (ve Tor'da
    # ortak çıkış IP'sini) WAF'a yasaklatmadan ÖNCE koşar.
    if not _deadline_or_cancel():
        _run_stage(_enabled(_STAGE_PRE_BACKGROUND), "Ön aşama — tarayıcı keşfi")

    # --- Background lane: independent slow work, started up front (overlaps all stages) ---
    _bg_items = _enabled(_BACKGROUND_PHASES)
    for it in _bg_items:
        _executed.add(it.get("id"))
    _bg_pool = None
    _bg_futs: Dict[Any, str] = {}
    if _bg_items:
        _bg_pool = _cf.ThreadPoolExecutor(
            max_workers=min(len(_bg_items), _BACKGROUND_MAX_WORKERS),
            thread_name_prefix="bg",
        )
        _bg_futs = {_bg_pool.submit(_run_phase_item, it): it.get("id") for it in _bg_items}
        _logger.info("[phases] Arka plan (bağımsız) fazlar başlatıldı: %s",
                     [it.get("id") for it in _bg_items])

    try:
        # Aşama 0 — WAF tespit (profil)
        if not _deadline_or_cancel():
            _run_stage(_enabled(_STAGE_WAF), "Aşama 0 — WAF tespit")
        # Aşama 1 — keşif/crawl (endpoint + forms_meta)
        if not _deadline_or_cancel():
            _run_stage(_enabled(_STAGE_DISCOVERY), "Aşama 1 — Keşif/Crawl")
        # KÖPRÜ: offensive hedeflerini önceliklendir + bütçele (büyük sitede ~23
        # offensive fazın watchdog'a takılıp atlanmasını engeller; statik gürültü
        # elenir, enjekte-edilebilir hedefler öne alınır). Tam liste all_endpoints'te.
        try:
            _prioritize_offensive_targets(ctx)
        except Exception as _pe:
            _logger.debug("[phases] offensive hedef bütçeleme atlandı: %r", _pe)
        # KÖPRÜ (Faz 5): keşif envanteri → CVE korelasyonu → offensive öncelik
        # yönlendirmesi. Bilinen-savunmasız bileşenin saldırı sınıfı scanner'ları
        # Aşama 2'de önce gönderilir (yalnız sıra). online kapalıysa no-op.
        _feed_cve_hints(ctx)
        # Aşama 2 — saldırı (catch-all: sınıflandırılmamış HER etkin faz)
        if not _deadline_or_cancel():
            _mid_items = [
                it for it in plan
                if it.get("id") not in _NON_OFFENSIVE_PHASES
                and it.get("id") not in _executed
                and it.get("enabled", False) and callable(it.get("runner"))
            ]
            _run_stage(_mid_items, "Aşama 2 — Saldırı")
        # Offensive bitti — rapor/finalizer'lar TAM endpoint listesini görsün diye
        # geri yükle (offensive sırasında bulunan yeni endpoint'lerle birleştir).
        try:
            _full = getattr(ctx, "results", {}).get("all_endpoints")
            if isinstance(_full, list) and _full:
                _cur = getattr(ctx, "results", {}).get("endpoints") or []
                _merged = list(dict.fromkeys(list(_full) + list(_cur)))
                ctx.results["endpoints"] = _merged
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._plan.run_plan_if_needed", _swallowed)
    finally:
        # Background'ı finalizer'lardan ÖNCE join et (bulgular tam olmalı).
        if _bg_pool is not None:
            for fut in _cf.as_completed(list(_bg_futs.keys())):
                try:
                    fut.result()
                except Exception as exc:
                    _logger.error("[phases] Background phase error (id=%s): %s",
                                  _bg_futs.get(fut), exc)
            _bg_pool.shutdown(wait=True)

    # Aşama 3 — finalizer'lar: SIRAYLA (exploit → oast → skorla → rapor).
    for pid in _FINALIZER_PHASES:
        if _SCAN_CANCEL.is_set():
            _logger.info("[phases] Scan cancelled — finalizer'lar atlanıyor")
            break
        it = _phase_map.get(pid)
        if (it and it.get("id") not in _executed
                and it.get("enabled", False) and callable(it.get("runner"))):
            _executed.add(pid)
            _run_phase_item(it)

    results["meta"]["scan_end"] = _t.time()
    _monitor.finish()

    # Raporlama fazı plan'dan filtrelendi; burada eksiz çalıştır (SARIF/JUnit/bildirim)
    try:
        run_reporting_and_integration(ctx)
    except Exception as _rep_exc:
        _logger.debug(f"[phases] run_reporting_and_integration hatası: {_rep_exc!r}")


# --------------------------- Context Kurulumu ---------------------------
def _resolve_url_from_target(target, cfg) -> str | None:
    # target içinden url çıkar
    if isinstance(target, str):
        return target
    if isinstance(target, dict):
        return target.get("url") or target.get("base_url") or target.get("target")
    # nesne benzeri
    url = getattr(target, "url", None) or getattr(target, "base_url", None) or getattr(target, "target", None)
    if url:
        return url
    # cfg içinden yedek
    if isinstance(cfg, dict):
        return cfg.get("base_url") or cfg.get("target")
    return getattr(cfg, "base_url", None) or getattr(cfg, "target", None)

def _build_ctx(target, cfg, session=None, debug=False):
    url = _resolve_url_from_target(target, cfg)
    if not url:
        log_warn("hedef URL çıkarılamadı: target/cfg içinde 'url' ya da 'base_url' yok")
    sess = session if session is not None else hardened_session(cfg)
    ctx = SimpleNamespace(url=url, base_url=url, session=sess, config=(cfg or {}), results={}, debug=bool(debug))
    return ctx

def run(target, cfg, *, session=None, debug=False, event_cb=None):
    """Sadece faz planını çalıştırır; mükerrer tarama yok.

    Dönüşte global kill-switch set edilir: watchdog'un terk ettiği (bütçesi dolan)
    faz thread'leri bir sonraki isteklerinde PhaseAbandoned ile hemen sonlanır.
    Aksi halde çağıran süreç kapanırken hâlâ istek atan daemon thread'ler stdout
    kilidinde çöküp başarılı taramayı sıfırdan farklı çıkış koduyla bitirir.
    """
    from websecure.core.http import clear_scan_over, configure_request_rate, signal_scan_over
    from websecure.core.http import set_power_flags as _set_power_flags
    from websecure.core.phases._hprofile import hpm_init_from_config as _hpm_init
    clear_scan_over()            # aynı süreçte ardışık taramalar (queue/API/benchmark)
    # Profil uygulanmış SON config'ten istek hızı (main'de profil, HTTP politika
    # kurulumundan SONRA seçilir → hız burada, config kesinleşince çözülür).
    configure_request_rate(cfg)
    # Etkin profili tüm katmanlara ilan et (araç bütçeleri + adaptif HTTP profili).
    # Eskiden HProfileManager hiç config'ten kurulmuyordu → her taramada 'normal'
    # politikasıyla başlıyor, stealth taramasında bile 60 rps'e yükselebiliyordu.
    _active_prof = str(((cfg or {}).get("settings") or {}).get("scan_profile") or "").lower()
    _set_power_flags(scan_profile=_active_prof)
    _hpm_init(cfg)
    ctx = _build_ctx(target, cfg, session=session, debug=debug)
    _ensure_session(ctx)
    # Yutulan kod hatası sayacı (Python 3.12+; 3.11 exe'de sessizce kapalı).
    from websecure.core.swallow_watch import WATCH as _swallow
    _swallow_on = _swallow.begin()
    try:
        # Authenticated scan: config["auth"] varsa oturum aç
        try:
            from websecure.core.auth_manager import AuthManager as _AM
            _AM.authenticate(ctx)
        except Exception as _auth_err:
            _logger.debug(f"[run] AuthManager skip: {_auth_err}")

        run_plan_if_needed(ctx)          # tüm fazlar

        try:
            run_reporting_and_integration(ctx)
        except Exception as _rep_e:
            _logger.debug(f"[run] reporting error: {_rep_e!r}")
        if _swallow_on:
            _warn_swallowed(_swallow.records())
        return getattr(ctx, "results", None)
    finally:
        signal_scan_over()
        if _swallow_on:
            _swallow.end()


def _warn_swallowed(records) -> None:
    """Yutulan kod hatası varsa terminalde TEK satır; ayrıntı raporda (+ --debug log)."""
    if not records:
        return
    total = sum(r.count for r in records)
    log_warn(f"[!] Tarama sırasında {len(records)} yerde iç kod hatası yutuldu "
             f"(toplam {total} kez). O kısımların sonucu eksik olabilir — ayrıntı "
             f"raporun 'Tarama Faz Hataları' bölümünde (--debug ile log dosyasında da).")
    for r in records:
        _logger.debug("[swallow] %s %s x%d faz=%s kaynak=%s: %s",
                      r.handler, r.exc_type, r.count, r.phase, r.origin, r.message)


# -- Compatibility wrapper: accept (plan, ctx) or (plan, ctx, cfg) --

def _ensure_session(ctx):
    from websecure.core.http import build_session
    if getattr(ctx, "session", None) is None:
        cfg = getattr(ctx, "config", {}) or {}
        ctx.session = build_session(cfg)
    return ctx.session
