"""Saldırı runner'ları: her tarayıcının plan fazı sargısı (ctx → scanner.run/scan).

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import os
import re
import threading
import time as _t
import traceback
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Tuple
from websecure.core.concurrency import ContextThread
from websecure.core.utils.net import is_static_asset
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.core.reporting import redact_sensitive
from websecure.core.phases._common import (
    _call_if_exists,
    _ctx_endpoints,
    _ctx_forms,
    _deep_get,
    _ensure_results_bucket,
    _filter_kwargs,
    _get,
    _logger,
    _merge_results,
    _mk_result,
    _opt_import,
    _report_phase_error,
    _resolve_proxy,
)
from websecure.core.phases._policy import (
    _phase_deadline,
)
from websecure.core.phases._seeding import (
    _param_targets,
    _prioritize_urls,
)
from websecure.core.phases._tools import (
    run_feroxbuster_scan,
    run_ffuf_scan,
    run_js_analysis,
    run_nuclei_scan,
    run_sqli_scan,
    run_sqlmap_scan,
    run_xss_scan,
)
from websecure.core.phases._finalize import (
    _setup_oast_domain,
    run_business_logic_races,
    run_fuzz_and_param_discovery,
    run_oast_verification,
    run_reporting_and_integration,
)


def _runner_fuzz_and_param_discovery(ctx) -> None:
    run_fuzz_and_param_discovery(ctx)

def _runner_oast_active(ctx) -> None:
    """Aktif OAST (OOB) enjeksiyonu — enjekte edilebilir TÜM uçlara query/body/json/
    header/cookie konumlarında out-of-band payload gönderir. oast_verification fazı
    sonrasında callback'leri poll eder. Eski main.py OAST bloğunun port'u; FİRM bütçe
    tavanı (no_timeout'ta bile) korunur. OOB kanalı canlı değilse tüm faz atlanır."""
    cfg = getattr(ctx, "config", {}) or {}
    oast_cfg = dict(cfg.get("oast", {}) or {})
    if not bool(oast_cfg.get("enabled")):
        add_result("meta", {"stage": "oast_active", "status": "disabled"})
        return
    try:
        from websecure.core.oast import OASTClient, run_oast_on_target  # noqa: PLC0415
        from websecure.core.http import no_timeout_enabled as _nt  # noqa: PLC0415
    except ImportError:
        add_result("meta", {"stage": "oast_active", "status": "skipped:module-not-found"})
        return

    session = getattr(ctx, "session", None)
    auth_ctx = getattr(ctx, "auth_ctx", None) or getattr(ctx, "auth", None)
    # OOB yükü (SSRF tetikleyici) görüntü proxy'sinin url= parametresinde anlamlı.
    endpoints = _param_targets(ctx, keep_media_proxy=True) or _ctx_endpoints(ctx) or []
    endpoints = [u for u in endpoints if isinstance(u, str) and not is_static_asset(u)]
    if not endpoints:
        add_result("meta", {"stage": "oast_active", "status": "skipped:no-endpoints"})
        return

    _budget = float(oast_cfg.get("phase_budget_secs", 300) or 300)
    _per_call = float(oast_cfg.get("per_target_timeout_secs", 120) or 120)
    _unlimited = False
    try:
        _unlimited = bool(_nt())
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._offensive._runner_oast_active", _swallowed)
        _unlimited = False
    if _unlimited:
        # no_timeout'ta bile FİRM tavan (Tor 1800s / doğrudan 1200s) — eskiden inf
        # idi → kayıt-ölü/Tor'da OAST fazı saatlerce boşa koşuyordu.
        _tor_active = (os.environ.get("TOR_ACTIVE", "").lower() in ("1", "true", "yes"))
        _budget = float(oast_cfg.get("phase_budget_secs_max", 1800 if _tor_active else 1200))
        _per_call = max(_per_call, 180.0)

    client = OASTClient(session, oast_cfg)
    # OOB kanalı gerçekten canlı mı? Değilse doğrulanamayacak payload'ları salmak israf.
    if hasattr(client, "is_oob_live"):
        try:
            if not bool(client.is_oob_live(timeout=30.0)):
                add_result("meta", {"stage": "oast_active",
                                    "status": "skipped:oob_registration_failed"})
                return
        except Exception:
            add_result("meta", {"stage": "oast_active", "status": "skipped:oob_check_failed"})
            return

    limits = {"max_injections_per_loc": int(oast_cfg.get("max_injections_per_loc", 3))}
    _t0 = _t.time()
    _done = 0
    _targets = endpoints if _unlimited else endpoints[:20]
    for u in _targets:
        _elapsed = _t.time() - _t0
        if _elapsed >= _budget:
            add_result("meta", {"stage": "oast_active",
                                "status": f"budget_exceeded:{int(_budget)}s",
                                "targets_scanned": _done})
            break
        disc: Dict[str, List[Any]] = {"query": [], "body": [], "json": [], "headers": [], "cookies": []}
        try:
            findings = run_oast_on_target(
                session, target={"url": u, "method": "GET"}, oast_client=client,
                discovered=disc, limits=limits, auth_ctx=auth_ctx,
            )
            _done += 1
            for f in (findings or []):
                add_result("oast", redact_sensitive(f))
        except Exception as exc:
            add_result("errors", {"stage": "oast_active", "url": u, "error": str(exc)})
    add_result("meta", {"stage": "oast_active", "targets_scanned": _done})


def _runner_oast_verification(ctx) -> None:
    run_oast_verification(ctx)

def _runner_reporting_and_integration(ctx) -> None:
    run_reporting_and_integration(ctx)

def _runner_feroxbuster(ctx):
    run_feroxbuster_scan(ctx)
    return _mk_result("feroxbuster", "finished", {})

def _runner_nuclei(ctx):
    run_nuclei_scan(ctx)
    return _mk_result("nuclei", "finished", {})

def _runner_js_analysis(ctx) -> None:
    run_js_analysis(ctx)

def _runner_sqlmap(ctx):
    run_sqlmap_scan(ctx)
    return _mk_result("sqlmap", "finished", {})

def _runner_sqli(ctx) -> None:
    run_sqli_scan(ctx)

def _runner_business_logic_races(ctx) -> None:
    run_business_logic_races(ctx)

def _runner_ffuf(ctx) -> None:
    run_ffuf_scan(ctx)

def _runner_xss(ctx) -> None:
    run_xss_scan(ctx)


def _runner_open_redirect(ctx) -> None:
    """Open redirect taraması."""
    try:
        from websecure.scanners.open_redirect import run as _or_run
        target = getattr(ctx, "target", None) or getattr(ctx, "base_url", None) or ""
        if not target:
            return
        cfg = getattr(ctx, "config", {}) or {}
        session = getattr(ctx, "session", None)
        # Crawler'dan gelen URL listesini de gönder (hedef origin'i önce)
        urls = _prioritize_urls(_ctx_endpoints(ctx))
        results = _or_run(target, cfg=cfg, session=session, urls=urls)
        for r in results:
            add_result("offensive", r)
        _logger.info(f"[phases] Open redirect tarama tamamlandı: {len(results)} bulgu")
    except Exception as e:
        _logger.warning(f"[phases] Open redirect tarama hatası: {e}")
        _report_phase_error("open_redirect", "phases._runner_open_redirect", e)
# ----------------------------- Runner sargıları -----------------------------

def _phase_enabled(cfg, phase_id: str) -> bool:
    """offensive.<phase_id>.enabled açıkça False değilse dedike faz koşuyor sayılır
    (_plan._flag varsayılanı True olan fazlar için aynı karar)."""
    off = (cfg.get("offensive") or {}) if isinstance(cfg, dict) else {}
    node = off.get(phase_id) if isinstance(off, dict) else None
    return not (isinstance(node, dict) and node.get("enabled") is False)


def _runner_scanners_ssrf_xxe(ctx) -> None:
    """scanners.ssrf_xxe.scan(...) çağrısı için imza-uyumlu sargı."""
    mod = _opt_import("websecure.scanners.ssrf_xxe")
    if not mod or not hasattr(mod, "scan") or not callable(mod.scan):
        add_result("offensive", {
            "type": "SSRF/XXE",
            "severity": "Informational",
            "reason": "Modül bulunamadı ya da `scan` yok."
        })
        return

    base_url = (getattr(ctx, "url", None)
                or getattr(ctx, "base_url", None)
                or getattr(ctx, "target", None)
                or "")
    if not base_url:
        add_result("meta", {"stage": "ssrf_xxe", "status": "skipped:no-url"})
        return

    # OAST taraması başlamadan interactsh'e kayıt ol -> subdomain al
    oast_domain = _setup_oast_domain(ctx)

    scan = mod.scan
    cfg = getattr(ctx, "config", {}) or {}
    oast_cfg = dict(cfg.get("oast", {}) or {})

    # interactsh subdomain'i scanner'a geçir
    if oast_domain:
        oast_cfg["dns_domain"] = oast_domain
    endpoints = _ctx_endpoints(ctx) or ([base_url] if base_url else [])

    results_bucket = _ensure_results_bucket(ctx)
    auth_ctx = getattr(ctx, "auth", None) or getattr(ctx, "auth_ctx", None)

    # olası param adlarını birlikte sun ve filtrele
    kw_all = {
        "session": getattr(ctx, "session", None),
        "endpoints": endpoints,
        "oast_cfg": oast_cfg,
        "oast": oast_cfg,
        "results": results_bucket,
        "debug": bool(getattr(ctx, "debug", False)),
        "auth_ctx": auth_ctx,
        # Tek sahip: dedike `ssrf` / `xxe` fazları (varsayılan açık) SSRFScanner /
        # XXEScanner'ı zaten koşturuyorsa burada tekrar koşturma — yalnız derin
        # XXE prober'ları kalır (Juice Shop'ta faz süre tavanının bir kökü).
        "run_ssrf": not _phase_enabled(cfg, "ssrf"),
        "run_xxe": not _phase_enabled(cfg, "xxe"),
    }
    scan(ctx, **_filter_kwargs(scan, kw_all))

def _runner_scanners_request_smuggling(ctx) -> None:
    """HTTP Request Smuggling (CL.TE / TE.CL / TE.TE / H2.CL / H2.TE / differential)."""
    # B2/P3 FIX: eski runner `probe_te_cl` vb. metotları arıyordu — bunlar mevcut
    # sınıf tabanlı tarayıcıda YOKTU (yalnız run() vardı).
    # hasattr guard nedeniyle sessizce hiçbir prob çalışmıyordu.
    # Düzeltme: modül-düzeyi run() kullan (tüm CL.TE/TE.CL/differential/H2 probu yapar).
    mod = _opt_import("websecure.scanners.request_smuggling")
    if not mod:
        add_result("meta", {"stage": "request_smuggling", "status": "skipped:module-not-found"})
        return
    base_url = (getattr(ctx, "url", None)
                or getattr(ctx, "base_url", None)
                or getattr(ctx, "target", None)
                or "")
    if not base_url:
        add_result("meta", {"stage": "request_smuggling", "status": "skipped:no-url"})
        return
    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))
    try:
        run_fn = getattr(mod, "run", None)
        if callable(run_fn):
            findings = run_fn(base_url, session=sess, debug=debug) or []
            for f in findings:
                add_result("request_smuggling", f)
                if (f.get("severity") or "") in ("Critical", "High", "Medium"):
                    add_result("offensive", f)
            add_result("meta", {"stage": "request_smuggling", "findings": len(findings)})
    except Exception as e:
        _logger.warning(f"[phases] Request Smuggling runner error: {e}")
        _report_phase_error("request_smuggling", "phases._runner_scanners_request_smuggling", e)

def _runner_mass_assignment(ctx) -> None:
    mod = _opt_import("websecure.scanners.mass_assignment")
    if not mod:
        add_result("offensive", {"type": "Mass Assignment", "severity": "Informational", "reason": "Modül bulunamadı."})
        return
    base_url = (getattr(ctx, "url", None) or getattr(ctx, "target", None) or "")
    if not base_url:
        add_result("meta", {"stage": "mass_assignment", "status": "skipped:no-url"})
        return
    sess = getattr(ctx, "session", None)
    cfg = getattr(ctx, "config", {}) or {}
    # Config uçları + keşfedilen API/hesap uçları (eskiden keşif hiç verilmiyordu →
    # yalnız 12 sabit yol deneniyordu; gerçek /rest/user/… uçları kaçıyordu).
    endpoints = list(_get(cfg, "offensive.mass_assignment.endpoints", None) or [])
    endpoints += _mass_assignment_targets(ctx)
    fields = _get(cfg, "offensive.mass_assignment.fields", None) or []

    run = getattr(mod, "run", None)
    if callable(run):
        findings = run(url=base_url, session=sess, debug=bool(getattr(ctx, "debug", False)),
                       endpoints=endpoints, extra_fields=fields) or []
        add_result("meta", {"stage": "mass_assignment", "endpoints": len(endpoints),
                            "findings": len(findings)})


_MA_PATH_HINTS = ("/api", "/rest", "/user", "/account", "/profile", "/me",
                  "/register", "/signup", "/settings", "/customer", "/member")


def _mass_assignment_targets(ctx, limit: int = 8) -> List[str]:
    """Keşfedilen uçlardan nesne-yazan (API/hesap) olası hedefler, sorgusuz ve
    yol-tekil; statik varlıklar elenir."""
    out: List[str] = []
    seen: set = set()
    for u in _ctx_endpoints(ctx):
        base = u.split("#", 1)[0].split("?", 1)[0].rstrip("/")
        low = base.lower()
        if not base or low in seen or low.endswith(_MA_STATIC_EXT):
            continue
        if any(h in low for h in _MA_PATH_HINTS):
            seen.add(low)
            out.append(base)
            if len(out) >= limit:
                break
    return out


_MA_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                  ".woff", ".woff2", ".ttf", ".map", ".pdf", ".txt", ".xml", ".html")

def _runner_nosqli(ctx) -> None:
    mod = _opt_import("websecure.scanners.nosqli")
    if not mod:
        add_result("offensive", {"type": "NoSQLi", "severity": "Informational", "reason": "Modül bulunamadı."})
        return
    base_url = (getattr(ctx, "url", None) or getattr(ctx, "target", None) or "")
    if not base_url:
        add_result("meta", {"stage": "nosqli", "status": "skipped:no-url"})
        return
    sess = getattr(ctx, "session", None)
    timeout = float(_get(getattr(ctx, "config", {}) or {}, "timeouts.nosqli", 8.0))
    # Config override yoksa keşfedilmiş parametreli uçlar (sqli/lfi ile aynı seçim).
    # Eskiden None → nosqli.run yalnız base URL'yi test ediyordu (query uçları hiç).
    endpoints = (_get(getattr(ctx, "config", {}) or {}, "offensive.nosqli.endpoints", None)
                 or [base_url] + [u for u in _param_targets(ctx) if u != base_url])
    params = _get(getattr(ctx, "config", {}) or {}, "offensive.nosqli.params", None)
    results = _ensure_results_bucket(ctx)

    # Extract HTML forms discovered during the discovery phase
    all_forms: list = _ctx_forms(getattr(ctx, "results", {}) or {})

    run = getattr(mod, "run", None)
    if callable(run):
        kw = _filter_kwargs(run, dict(url=base_url, base_url=base_url, session=sess,
                                      debug=bool(getattr(ctx, "debug", False)),
                                      timeout=timeout, endpoints=endpoints,
                                      params=params, results=results, forms=all_forms,
                                      api_methods=(results or {}).get("api_methods") or {}))
        run(**kw)

def _runner_scanners_file_upload(ctx) -> None:
    """
    scanners.file_upload.{run|scan} için sargı.
    - İmza keşfi ile uyum (TypeError yakalamadan)
    """
    mod = _opt_import("websecure.scanners.file_upload")
    if not mod:
        add_result("offensive", {
            "type": "File Upload",
            "severity": "Informational",
            "reason": "Modül bulunamadı."
        })

        return
    run = getattr(mod, "run", None) or getattr(mod, "scan", None)
    if not callable(run):
        add_result("offensive", {
            "type": "File Upload",
            "severity": "Informational",
            "reason": "`run`/`scan` bulunamadı."
        })
        return
    base_url = (getattr(ctx, "url", None)
                or getattr(ctx, "base_url", None)
                or getattr(ctx, "target", None)
                or "")
    if not base_url:
        add_result("meta", {"stage": "file_upload", "status": "skipped:no-url"})
        return
    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))
    cfg = getattr(ctx, "config", {}) or {}

    endpoints_cfg = _deep_get(cfg, "file_upload.endpoints", None)
    if endpoints_cfg and not isinstance(endpoints_cfg, list):
        endpoints_cfg = [endpoints_cfg]

    disc = (getattr(ctx, "results", {}) or {}).get("discovery", {}) or {}
    endpoints_disc = disc.get("upload") or []

    endpoints = endpoints_cfg or endpoints_disc or ([base_url] if base_url else [])
    results_bucket = _ensure_results_bucket(ctx)

    kw_all = dict(session=sess, endpoints=endpoints, results=results_bucket,
                  base_url=base_url, debug=debug)
    run(**_filter_kwargs(run, kw_all))

    # Olası bulguları rapora yaz
    fb = results_bucket.get("file_upload") if isinstance(results_bucket, dict) else None
    if isinstance(fb, list):
        for item in fb:
            if isinstance(item, dict):
                add_result("vulnerability", {**item, "source": "file_upload"})
    add_result("meta", {"stage": "file_upload", "tested": len(endpoints)})

def _runner_jwt(ctx) -> None:
    mod = _opt_import("websecure.scanners.jwt")
    if not mod or not hasattr(mod, "JWTScanner"):
        add_result("offensive", {"type": "JWT", "severity": "Informational", "reason": "Modül/Sınıf bulunamadı."})
        return

    base_url = (getattr(ctx, "url", None) or getattr(ctx, "target", None) or "")
    if not base_url:
        add_result("meta", {"stage": "jwt", "status": "skipped:no-url"})
        return

    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))

    try:
        scanner = mod.JWTScanner(session=sess, debug=debug)
        vulns = scanner.run(base_url)

        # Merge results
        for bucket, findings in scanner.results.items():
             if bucket.endswith("_summary"): 
                 continue
             if isinstance(findings, list):
                 for item in findings:
                     add_result("jwt", item)
        
        add_result("meta", {"stage": "jwt", "vulns": vulns})
    except Exception as e:
        add_result("errors", {"stage": "jwt", "error": str(e)})

def _runner_scanners_ws_fuzz(ctx) -> None:
    """
    scanners.ws_fuzz.{run|scan} için sargı.
    - İmza keşfi
    - Sonuçları normalize ederek raporla
    """
    mod = _opt_import("websecure.scanners.ws_fuzz")
    if not mod:
        add_result("offensive", {
            "type": "WebSocket",
            "severity": "Informational",
            "reason": "Modül bulunamadı."
        })

        return
    run = getattr(mod, "run", None) or getattr(mod, "scan", None)
    if not callable(run):
        add_result("offensive", {
            "type": "WebSocket",
            "severity": "Informational",
            "reason": "`run`/`scan` bulunamadı."
        })

        return
    base_url = (getattr(ctx, "url", None)
                or getattr(ctx, "base_url", None)
                or getattr(ctx, "target", None)
                or "")
    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))
    cfg = getattr(ctx, "config", {}) or {}

    endpoints_cfg = _deep_get(cfg, "ws.endpoints", None)
    if endpoints_cfg and not isinstance(endpoints_cfg, list):
        endpoints_cfg = [endpoints_cfg]

    disc = (getattr(ctx, "results", {}) or {}).get("discovery", {}) or {}
    endpoints_disc = disc.get("ws") or disc.get("websocket") or []
    endpoints = endpoints_cfg or endpoints_disc or ([base_url] if base_url else [])

    results_bucket = _ensure_results_bucket(ctx)

    # B2 FIX: ws_fuzz.run(url, ...) `url`'i ZORUNLU positional alır; runner sadece
    # `base_url` veriyordu → _filter_kwargs `url`'i bulamayıp düşürüyor, her çağrı
    # `TypeError: run() missing 1 required positional argument: 'url'` ile çöküyordu
    # (scanner hiç çalışmıyordu). Hem `url` hem `base_url` sun — imzaya göre filtrele.
    kw_all = dict(session=sess, endpoints=endpoints, results=results_bucket,
                  url=base_url, base_url=base_url, debug=debug)
    run(**_filter_kwargs(run, kw_all))

    # normalize & rapor
    for key in ("ws_fuzz", "websocket", "ws"):
        val = results_bucket.get(key) if isinstance(results_bucket, dict) else None
        if not val:
            continue
        items: List[Dict[str, Any]] = []
        if isinstance(val, dict):
            items = [val]
        elif isinstance(val, (list, tuple)):
            for x in val:
                if isinstance(x, dict):
                    items.append(x)
                elif isinstance(x, str):
                    items.append({"message": x})
                else:
                    items.append({"value": repr(x)})
        elif isinstance(val, str):
            items = [{"message": val}]
        else:
            items = [{"value": repr(val)}]
        for item in items:
            add_result(key, item)
    add_result("meta", {"stage": "ws_fuzz", "tested": len(endpoints)})

def _runner_graphql(ctx) -> None:
    # 'GraphQL Saldırı Seti' — saldırı probe'ları ARTIK ayrı bir modül değil:
    # websecure.scanners.graphql içindeki probe_* adaptörlerinden gelir
    # (probe_persisted_query_bypass / probe_batch_alias_storm /
    # probe_introspection_bypass). Eskiden var olmayan graphql_attacks aranıp her
    # zaman "Attack module missing" notuyla standart tarayıcıya düşülüyordu.
    att_mod = _opt_import("websecure.scanners.graphql_attacks") or _opt_import("websecure.scanners.graphql")
    rpc_mod = _opt_import("websecure.scanners.graphql_rpc") or att_mod

    # Saldırı adaptörleri yoksa GERÇEK bir hata → standart tarayıcıya düş
    if not att_mod or not hasattr(att_mod, "probe_persisted_query_bypass"):
        mod_base = _opt_import("websecure.scanners.graphql")
        if mod_base and hasattr(mod_base, "GraphQLScanner"):
             add_result("offensive", {"type": "GraphQL Attacks", "severity": "Note", "reason": "Saldırı adaptörü yüklenemedi; standart GraphQL tarayıcı çalıştırılıyor"})
             _runner_scanners_graphql(ctx)
             return

        add_result("offensive", {"type": "GraphQL", "severity": "Info", "reason": "Modüller bulunamadı."})
        return

    gql_url = _get(getattr(ctx, "config", {}) or {}, "graphql.url", None)
    if not gql_url:
        base = (getattr(ctx, "url", "") or "").rstrip("/")
        gql_url = base + "/graphql"

    if rpc_mod and hasattr(rpc_mod, "GraphQLClient") and callable(rpc_mod.GraphQLClient):
        client = rpc_mod.GraphQLClient(getattr(ctx, "session", None),
                                       timeout=float(_get(getattr(ctx, "config", {}) or {}, "timeouts.graphql", 20.0)),
                                       verify_tls=True)
    else:
        # Check if att_mod has Client, if not use base
        client_cls = getattr(att_mod, "GraphQLClient", None)
        if not client_cls:
             # Try base scanner's client if available? Or fail gracefully
             return
        client = client_cls(getattr(ctx, "session", None),
                            timeout=float(_get(getattr(ctx, "config", {}) or {}, "timeouts.graphql", 20.0)))

    # Hedefte GERÇEKTEN GraphQL var mı? Yoksa 100-op batch / alias-bomb gibi AGRESİF
    # probe'ları boşuna salma (non-GraphQL endpoint'te gürültü + sahte-yüzey riski).
    # Standart tarayıcının _discover_endpoints kapısıyla aynı ölçüt.
    try:
        _pc, _pj, _ptext, _ = client.post(gql_url, {"query": "{__typename}"})
        _txt = _ptext or ""
        _is_gql = (
            (_pc == 200 and ("data" in _txt or "errors" in _txt))
            or (_pc == 400 and "graphql" in _txt.lower())
        )
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._offensive._runner_graphql", _swallowed)
        _is_gql = False
    if not _is_gql:
        add_result("offensive", {
            "type": "GraphQL Attacks",
            "severity": "Info",
            "reason": f"GraphQL endpoint doğrulanamadı ({gql_url}); saldırı seti atlandı.",
        })
        return

    probes: List[Tuple[str, Callable]] = []
    if hasattr(att_mod, "probe_persisted_query_bypass") and callable(att_mod.probe_persisted_query_bypass):
        probes.append(("PersistedQuery", att_mod.probe_persisted_query_bypass))
    if hasattr(att_mod, "probe_batch_alias_storm") and callable(att_mod.probe_batch_alias_storm):
        probes.append(("AliasStorm", att_mod.probe_batch_alias_storm))
    if hasattr(att_mod, "probe_introspection_bypass") and callable(att_mod.probe_introspection_bypass):
        probes.append(("IntrospectionBypass", att_mod.probe_introspection_bypass))

    # Hata yakalama her probe thread'inin İÇİNDE yapılır; process-global
    # threading.excepthook KULLANILMAZ (bu fonksiyonun kendisi de offensive
    # paralel grubunda bir _safe thread'inde koşar — global hook'u ezmek
    # kardeş fazların hatalarını yanlış faza atfederdi). list.append CPython'da
    # GIL altında atomiktir, findings_acc gibi errors da kilitsiz toplanır.
    errors: List[Dict[str, Any]] = []
    ts: List[threading.Thread] = []
    findings_acc: List[Dict[str, Any]] = []

    for name, func in probes:
        def _runner(call: Callable = func, label: str = name):
            try:
                # İmza-keşfi ile kwargs filtrele
                kw = _filter_kwargs(call, dict(client=client, url=gql_url, endpoint=gql_url,
                                               session=getattr(ctx, "session", None),
                                               debug=bool(getattr(ctx, "debug", False))))
                out = call(**kw)
                for f in list(out or []):
                    findings_acc.append({
                        "type": f"GraphQL {label}",
                        "severity": f.get("severity", "Informational"),
                        "url": f.get("endpoint", gql_url),
                        "reason": f.get("issue"),
                        "proof": redact_sensitive({
                            "payload": f.get("payload"),
                            "extra": f.get("extra", {}),
                            "body_hint": f.get("body_hint")
                        })
                    })
            except BaseException as e:  # noqa: BLE001 — kasıtlı: probe hatasını izole et
                _logger.debug("%s yutuldu: %r", "core.phases._offensive._runner", e)
                errors.append({
                    "name": f"graphql::{label}",
                    "error": f"{type(e).__name__}: {e}",
                    "trace": "".join(
                        traceback.format_exception(type(e), e, e.__traceback__)
                    )[-1000:]
                })

        # ContextThread: probe thread'i fazın ACTIVE_PHASE'ini devralır (GraphQL
        # probe'ları POST'tur; düz Thread'de "discovery" görüp engelleniyordu).
        t = ContextThread(target=_runner, name=f"graphql::{name}", daemon=True)
        t.start()
        ts.append(t)

    for th in ts:
        th.join()

    for it in findings_acc:
        add_result("offensive", it)
    if errors:
        add_result("errors", {"type": "graphql_probes", "errors": errors})

def _runner_passive_recon(ctx) -> None:
    mod = _opt_import("websecure.scanners.passive_recon")
    if not mod:
        add_result("discovery", {"type": "Passive Recon", "severity": "Info", "reason": "Module not found"})
        return

    base_url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)

    # TÜM pasif keşif paketini çalıştır (passive_recon.run orchestrator'ı):
    # ContentDiscovery + API-şeması + JS-sır + Cloud + Wayback + S3 + **GitHub-dork**
    # + **Shodan** + e-posta + e-posta-güvenliği + cloud-bucket.
    #
    # BUG FIX (2026-06-30): bu runner ÖNCEDEN orchestrator'ı (mod.run) HİÇ çağırmıyor,
    # yalnız ContentDiscovery + PassiveJS'i elle koşuyordu → Shodan/GitHub/Wayback/S3/
    # Cloud/Email tarayıcıları ÖKSÜZ kalıyordu (SHODAN_API_KEY/GITHUB_TOKEN eklense
    # bile HİÇ çalışmıyordu). Orchestrator results['passive']'ı yerinde doldurur;
    # yeni eklenen bulguları merkezî rapora köprüle (ctx.results tek başına rapora
    # düşmeyebilir — subdomain/httpx ile aynı sınıf). Rapor dedup'ı (type,url,param)
    # olası çift kaydı eler.
    if hasattr(mod, "run") and callable(mod.run):
        _before = len(results.get("passive", []) or [])
        try:
            mod.run(base_url, session=sess, results=results)
        except Exception as e:
            _logger.warning(f"[phases] passive_recon orchestrator hatası: {e}")
            _report_phase_error("passive_recon", "phases._runner_passive_recon", e)
        _seen: set = set()
        for f in (results.get("passive", []) or [])[_before:]:
            if not isinstance(f, dict):
                continue
            _k = (str(f.get("type")), str(f.get("url")),
                  str(f.get("parameter") or f.get("param") or ""))
            if _k in _seen:
                continue
            _seen.add(_k)
            add_result("passive", f)
        _logger.info(f"[phases] Pasif keşif tamamlandı: {len(_seen)} bulgu (Shodan/GitHub/Wayback/S3/Cloud/Email dahil)")
        return

    # Fallback (orchestrator yoksa): eski kısmi yol
    if hasattr(mod, "ContentDiscoveryScanner"):
        cds = mod.ContentDiscoveryScanner(sess)
        for f in cds.scan(base_url):
            add_result("discovery", f)
    if hasattr(mod, "PassiveJSScanner"):
        endpoints = results.get("endpoints", [])
        if base_url and base_url not in endpoints:
            endpoints.append(base_url)
        js_urls = [u for u in endpoints if isinstance(u, str) and u.split('?')[0].endswith(".js")]
        if js_urls:
            for f in mod.PassiveJSScanner(sess).scan(js_urls):
                add_result("offensive", f)

def _runner_owasp_nuclei(ctx) -> None:
    mod = _opt_import("websecure.scanners.owasp")
    if not mod:
         add_result("offensive", {"type": "OWASP", "severity": "Info", "reason": "Module not found"})
         return
    run_func = getattr(mod, "run_owasp_and_nuclei", None)
    if not callable(run_func):
         add_result("offensive", {"type": "OWASP", "severity": "Info", "reason": "run function not found"})
         return

    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "")
    session = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    cfg = getattr(ctx, "config", {}) or {}
    debug = bool(getattr(ctx, "debug", False))
    auth_ctx = getattr(ctx, "auth_ctx", None)

    # nuclei'nin TEK sahibi dedike `nuclei` fazıdır (varsayılan açık). Eskiden
    # offensive.nuclei.enabled=False olunca bu faz nuclei'yi KENDİSİ koşturuyordu —
    # kullanıcının "nuclei kapalı" kararını tersine çeviriyordu (O7b tur-2 lab profili).
    # Run — populates results dict with a01_, a02_, etc. OWASP buckets
    _eps = results.get("all_endpoints") or results.get("endpoints") or []
    run_func(url, results, session, config=cfg, debug=debug, auth_ctx=auth_ctx,
             run_nuclei=False,
             endpoints=[e for e in _eps if isinstance(e, str)])

    # Flush OWASP bucket findings into the global reporting system.
    # owasp.py writes to results["a01_broken_access_control"] etc. but never calls
    # add_result() directly, so findings would otherwise be invisible to the reporter.
    _owasp_bucket_keys = [k for k in results if isinstance(k, str) and k.startswith("a0")]
    for _bk in _owasp_bucket_keys:
        for _item in (results.get(_bk) or []):
            if not isinstance(_item, dict):
                continue
            _item.setdefault("source", "owasp")
            _item.setdefault("owasp_bucket", _bk)
            add_result("vulnerability", _item)
            if _item.get("severity") in ("Critical", "High", "Medium"):
                add_result("offensive", _item)

    add_result("meta", {"stage": "owasp_nuclei", "status": "completed"})


def _runner_scanners_graphql(ctx) -> None:
    mod = _opt_import("websecure.scanners.graphql")
    if not mod or not hasattr(mod, "GraphQLScanner"):
        return
    base_url = (getattr(ctx, "url", None) or getattr(ctx, "base_url", None) or "")
    sess = getattr(ctx, "session", None)
    cfg = getattr(ctx, "config", {}) or {}
    # GraphQLScanner.run(url) her çağrıda base'den /graphql common-path keşfi yapar.
    # Ek olarak config.graphql.endpoints'te elle verilen uçları da tara (eski main.py
    # graphql bloğunun tek benzersiz davranışı buydu) — tekrarları ele.
    _cfg_eps = [e for e in ((cfg.get("graphql") or {}).get("endpoints") or []) if isinstance(e, str)]
    targets = list(dict.fromkeys(([base_url] if base_url else []) + _cfg_eps))
    if not targets:
        return
    scanner = mod.GraphQLScanner(sess, debug=bool(getattr(ctx, "debug", False)))
    # It updates ctx.results internally if it inherits keys
    for _gql_ep in targets:
        res = scanner.run(_gql_ep)
        _merge_results(ctx, res)

def _runner_scanners_tls(ctx) -> None:
    # Use scanners.tls if available
    mod = _opt_import("websecure.scanners.tls")
    if not mod or not hasattr(mod, "scan_tls"):
        return
    base_url = (getattr(ctx, "url", None) or getattr(ctx, "base_url", None) or "")
    tls_url = _tls_endpoint(base_url)
    if not tls_url:
        # http:// hedefte TLS paketi düz-HTTP portuna (80/3000…) el sıkışması
        # dener → tüm sertifika/protokol/cipher/BEAST/ROBOT turu boşuna çalışır.
        add_result("meta", {"stage": "tls", "status": "skipped:no-tls-listener"})
        return
    results = getattr(ctx, "results", None)
    out = mod.scan_tls(tls_url, results=results if results is not None else {})
    # Sertifika özeti (CN, veren CA, geçerlilik tarihleri, kalan gün, SAN) raporun
    # "SSL/TLS Sertifikası" kartını besler. Eskiden dönüş değeri atılıyordu → kart
    # yalnız nmap ssl-cert çıktısı varsa görünüyordu (çoğu taramada hiç). Bulgu
    # kovası DEĞİL (sayılmaz); yalnız okunabilen sertifika saklanır — okunamayan
    # (boş CN/tarih) özet "0 gün" gibi yanıltıcı değer basmasın.
    cert = (out or {}).get("certificate") if isinstance(out, dict) else None
    if isinstance(results, dict) and isinstance(cert, dict) and (
            cert.get("subject_CN") or cert.get("not_after")):
        results["tls_certificate"] = cert


def _tls_endpoint(base_url: str, timeout: float = 5.0) -> str:
    """TLS taramasının hedefi: https:// ise kendisi; http:// ise aynı host'ta
    443'te TLS dinliyorsa ``https://host`` (http→https yönlendiren siteler),
    dinlemiyorsa boş (TLS fazı uygulanmaz)."""
    import socket
    import ssl
    from urllib.parse import urlparse as _urlparse
    p = _urlparse(base_url or "")
    if p.scheme == "https":
        return base_url
    host = p.hostname
    if p.scheme != "http" or not host:
        return ""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                pass
    except (OSError, ssl.SSLError, ValueError):
        return ""
    return f"https://{host}" if ":" not in host else f"https://[{host}]"

# ----------------------------- Plan oluşturucu -----------------------------


# ----------------------------- CSRF Runner (NEW) -----------------------------
def _runner_csrf(ctx) -> None:
    mod = _opt_import("websecure.scanners.csrf")
    if not mod:
        add_result("offensive", {"type": "CSRF", "severity": "Info", "reason": "Module not found"})
        return
    
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "")
    session = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    debug = bool(getattr(ctx, "debug", False))
    
    # Run scan
    if hasattr(mod, "run_scan"):
        # run_scan internally adds findings or info notes
        mod.run_scan(url, session, results, debug=debug)
    elif hasattr(mod, "run"):
         mod.run(url, session=session, results=results, debug=debug)
    else:
        add_result("offensive", {"type": "CSRF", "severity": "Info", "reason": "run_scan/run not found"})


# ----------------------------- Phase 4 Runner Functions ---------------------------

def _runner_ssti(ctx) -> None:
    mod = _opt_import("websecure.scanners.ssti")
    if not mod:
        add_result("meta", {"stage": "ssti", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    # Tarayıcı ilk 5 ucu alır: ham (keşif sırası) liste yerine öncelikli
    # parametreli uçlar → sentetik kök şablonları gerçek uçların yerini almaz.
    endpoints = _param_targets(ctx) or [url]
    run_fn = getattr(mod, "run", None) or getattr(mod, "SSTIScanner", None)
    if callable(run_fn):
        try:
            scanner_cls = getattr(mod, "SSTIScanner", None)
            if scanner_cls:
                all_forms = _ctx_forms(results)
                scanner_cls(session=sess, results=results).run(
                    url, endpoints=endpoints, forms=all_forms,
                    deadline=_phase_deadline(),
                )
            else:
                run_fn(url, session=sess, results=results)
        except Exception as e:
            _logger.warning(f"[phases] SSTI runner error: {e}")
            _report_phase_error("ssti", "phases._runner_ssti", e)


def _role_sessions_of(ctx) -> dict:
    """Rol oturumları (cfg.auth.roles): ctx üzerinde ya da smart_login'in
    oturuma iliştirdiği ``session.role_sessions``. Tek okuma noktası."""
    found = getattr(ctx, "role_sessions", None) or getattr(
        getattr(ctx, "session", None), "role_sessions", None)
    return found if isinstance(found, dict) else {}


def _object_ref_endpoints(results, url: str) -> list:
    """IDOR/yetki matrisi uçları: keşfedilen uçlar, çerçeve görüntü proxy'si
    (/_next/image?w=96&q=75) hariç — boyut parametresini artırmak nesne erişimi
    değildir, yalnız boşa istek (circlecoffee 2026-12-13: 16 istek)."""
    from websecure.core.utils.net import is_framework_media_proxy
    eps = (results.get("endpoints") if results else None) or [url]
    return [e for e in eps if not (isinstance(e, str) and is_framework_media_proxy(e))] or [url]


def _runner_idor(ctx) -> None:
    mod = _opt_import("websecure.scanners.idor")
    if not mod:
        add_result("meta", {"stage": "idor", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    endpoints = _object_ref_endpoints(results, url)
    role_sessions = _role_sessions_of(ctx)
    try:
        scanner_cls = getattr(mod, "IDORScanner", None)
        if scanner_cls:
            scanner_cls(session=sess, results=results).run(url, endpoints=endpoints, role_sessions=role_sessions)
        elif hasattr(mod, "run"):
            mod.run(url, session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] IDOR runner error: {e}")
        _report_phase_error("idor", "phases._runner_idor", e)


def _runner_auth_matrix(ctx) -> None:
    """Yetki matrisi + kimlik akışı saldırıları (OAuth2, SAML, 2FA, parola sıfırlama,
    yetki yükseltme). TEK sahip: eski `authorization_matrix` fazı aynı
    auth_scanners.run'ı ikinci kez koşturuyordu (circlecoffee: 432 + 240 istek)."""
    cfg = getattr(ctx, "config", {}) or {}
    if not ((cfg.get("auth") or {}) if isinstance(cfg, dict) else {}).get("matrix_enabled", True):
        add_result("meta", {"stage": "auth_matrix", "status": "skipped:disabled"})
        return
    mod = _opt_import("websecure.scanners.auth_scanners")
    if not mod:
        add_result("meta", {"stage": "auth_matrix", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    endpoints = _object_ref_endpoints(results, url)
    role_sessions = _role_sessions_of(ctx)

    try:
        # Multi-role auth matrix (sadece role_sessions varsa)
        if role_sessions:
            scanner_cls = getattr(mod, "AuthMatrixScanner", None)
            if scanner_cls:
                scanner_cls(session=sess, results=results, role_sessions=role_sessions).run(
                    url, endpoints=endpoints, role_sessions=role_sessions
                )
        else:
            # role_sessions yoksa: module-level run() çağır — OAuth2, SAML, 2FA bypass, PasswordReset tarar
            _logger.info("[phases] auth_matrix: role_sessions yok, temel auth taraması başlatılıyor")
            if hasattr(mod, "run"):
                mod.run(url, session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] AuthMatrix runner error: {e}")
        _report_phase_error("auth_matrix", "phases._runner_auth_matrix", e)


def _runner_bypass_403(ctx) -> None:
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    try:
        _call_if_exists("websecure.scanners.bypass_403", ("run", "scan"), url,
                        session=sess, results=results, cfg=getattr(ctx, "config", {}))
    except Exception as e:
        _logger.warning(f"[phases] bypass_403 runner error: {e}")
        _report_phase_error("bypass_403", "phases._runner_bypass_403", e)


def _runner_clickjacking(ctx) -> None:
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    try:
        _call_if_exists("websecure.scanners.clickjacking", ("run", "scan"), url,
                        session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] clickjacking runner error: {e}")
        _report_phase_error("clickjacking", "phases._runner_clickjacking", e)


def _runner_param_pollution(ctx) -> None:
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    try:
        _call_if_exists("websecure.scanners.param_pollution", ("run", "scan"), url,
                        session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] param_pollution runner error: {e}")
        _report_phase_error("param_pollution", "phases._runner_param_pollution", e)


def _runner_business_logic(ctx) -> None:
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    cfg = getattr(ctx, "config", {}) or {}
    debug = bool(getattr(ctx, "debug", False))
    try:
        _call_if_exists("websecure.scanners.business_logic", ("run", "scan"), url,
                        session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] business_logic runner error: {e}")
        _report_phase_error("business_logic", "phases._runner_business_logic", e)

    # Config-sürümlü çok-adımlı iş akışı + idempotensi testleri (core.flows).
    # scanners.business_logic'ten AYRI bir yetenek: kullanıcının config'te tanımladığı
    # business_logic.flows/idempotency dizilerini çalıştırır. Tanımlı değilse erken
    # "skipped" döner (gate-safe). Eski main.py bizlogic_flows/idempotency blokları buydu.
    try:
        from websecure.core.flows import run_business_logic_flows, run_idempotency_checks  # noqa: PLC0415
        run_business_logic_flows(sess, url, cfg, results, debug=debug)
        run_idempotency_checks(sess, url, cfg, results, debug=debug)
    except Exception as e:
        _logger.warning(f"[phases] business_logic flows/idempotency error: {e}")
        _report_phase_error("business_logic_flows", "phases._runner_business_logic", e)


_DOM_NON_PAGE_RX = re.compile(r"/(?:api|rest|graphql|socket\.io|ws)(?:/|$|\?)", re.I)


def _dom_xss_order(urls: List[str]) -> List[str]:
    """DOM XSS hedef sırası (tarayıcı ilk 20'yi alır): istemci rotası + parametre
    (#/search?q=) önce, sonra diğer sayfalar, en sonda JSON API/taşıma yolları.

    Sunucu-tarafı _prioritize_urls sırası korunur (kararlı sıralama). Eskiden /rest/admin
    gibi JSON uçları ilk 20'yi dolduruyordu; DOM kaynağı taşıyan istemci rotası
    listeden düşüyordu (O7b kimlikli Juice: /#/search?q DOM XSS tam taramada kaçtı).
    """
    def _rank(u: str) -> int:
        frag = u.partition("#")[2]
        if frag.startswith("/") and "?" in frag:
            return 0
        path = u.partition("#")[0]
        return 2 if _DOM_NON_PAGE_RX.search(path) else 1
    return sorted(urls, key=_rank)


def _runner_dom_xss(ctx) -> None:
    mod = _opt_import("websecure.scanners.dom_xss")
    if not mod:
        add_result("meta", {"stage": "dom_xss", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    _raw_eps = results.get("endpoints", [url]) if results else [url]
    # Statik asset'leri (JS/CSS/medya/Next.js chunk'ları) ele — DOM XSS yalnız
    # HTML sayfalarına uygulanır. Eşlenik gerçek bir HTML hedef kalmazsa ana url'e düş.
    # Tarayıcı aşamaları ilk 20 sayfayı alır → bütçe önce parametreli/ilginç sayfalara.
    endpoints = _dom_xss_order(
        _prioritize_urls([e for e in _raw_eps if isinstance(e, str) and e and not is_static_asset(e)])
    ) or [url]
    _skipped = len(_raw_eps) - len(endpoints)
    if _skipped > 0:
        _logger.info(f"[dom_xss] {_skipped} statik asset (JS/CSS/medya) DOM XSS hedefinden elendi")
    try:
        scanner_cls = getattr(mod, "DOMXSSScanner", None)
        if scanner_cls:
            scanner_cls(session=sess, results=results).run(url, endpoints=endpoints)
        elif hasattr(mod, "run"):
            mod.run(url, session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] DOMXSSScanner runner error: {e}")
        _report_phase_error("dom_xss", "phases._runner_dom_xss", e)


def _runner_cmdi(ctx) -> None:
    """Command Injection (CMDi) taraması."""
    mod = _opt_import("websecure.scanners.cmdi")
    if not mod:
        add_result("meta", {"stage": "cmdi", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    # CMDi önceden YALNIZ base url'yi alıyordu — ne keşfedilen endpoint'ler ne de
    # formlar geçiliyordu. Artık prioritize edilmiş endpoint listesi + form alanları
    # (login/feedback/search) da test edilir.
    _eps = results.get("endpoints", [url]) if results else [url]
    try:
        _eps = _prioritize_urls(_eps)[:40] or [url]
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._offensive._runner_cmdi", _swallowed)
        _eps = list(_eps)[:40] or [url]
    _forms = _ctx_forms(results)
    try:
        run_fn = getattr(mod, "run", None)
        if callable(run_fn):
            run_fn(url, session=sess, results=results, debug=False, urls=_eps, forms=_forms)
    except Exception as e:
        _logger.warning(f"[phases] CMDi runner error: {e}")
        _report_phase_error("cmdi", "phases._runner_cmdi", e)


def _runner_lfi(ctx) -> None:
    """LFI / Directory Traversal taraması."""
    mod = _opt_import("websecure.scanners.lfi")
    if not mod:
        add_result("meta", {"stage": "lfi", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    run_fn = getattr(mod, "run", None)
    if not callable(run_fn):
        return
    # Eskiden YALNIZ kök URL geçiliyordu → keşfedilen /download?file= gibi gerçek
    # dosya parametreleri pipeline'da hiç test edilmiyordu. Kök bir kez (tahmini
    # file/path/page param'ları + nginx alias), ardından parametreli uç noktalar.
    # Gerçek parametreli uçlar ÖNCE (kök şablon kotası _param_targets'ta), kök
    # URL (tahmini param + nginx alias) en sona; işbirlikçi son anla sınırlı.
    _targets = _param_targets(ctx) + [url]
    _deadline = _phase_deadline()
    for _i, _lfi_t in enumerate(dict.fromkeys(_targets)):
        if _deadline is not None and _t.monotonic() >= _deadline:
            _logger.info("[phases] LFI süre bütçesi: %d/%d hedef tarandı, kalanlar atlandı",
                         _i, len(_targets))
            break
        try:
            # nginx alias traversal host-düzeyidir: hedef başına değil bir kez.
            run_fn(_lfi_t, session=sess, results=results, debug=False,
                   skip_host_probes=_i > 0)
        except Exception as e:
            _logger.warning(f"[phases] LFI runner error ({_lfi_t}): {e}")
            _report_phase_error("lfi", "phases._runner_lfi", e)


def _runner_cors(ctx) -> None:
    """CORS Misconfiguration taraması."""
    mod = _opt_import("websecure.scanners.cors")
    if not mod:
        add_result("meta", {"stage": "cors", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    try:
        run_fn = getattr(mod, "run", None)
        if callable(run_fn):
            run_fn(url, session=sess, results=results, debug=False)
    except Exception as e:
        _logger.warning(f"[phases] CORS runner error: {e}")
        _report_phase_error("cors", "phases._runner_cors", e)


def _runner_subdomain_takeover(ctx) -> None:
    """Subdomain Takeover taraması."""
    mod = _opt_import("websecure.scanners.subdomain_takeover")
    if not mod:
        add_result("meta", {"stage": "subdomain_takeover", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    from urllib.parse import urlparse as _urlparse
    from websecure.core.utils.net import is_public_dns_name
    if not is_public_dns_name(_urlparse(url if "://" in url else f"//{url}").hostname or ""):
        add_result("meta", {"stage": "subdomain_takeover", "status": "skipped:not-public-dns-name"})
        return
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    try:
        # Keşif fazının ('subdomain') gerçekten bulduğu alt alanlar: eskiden hiç
        # geçirilmiyordu → takeover yalnız tahmini önekleri deniyordu.
        from websecure.core.reporting import get_results as _get_results
        subs = [str(it.get("subdomain") or "").strip()
                for it in (_get_results().get("subdomains") or []) if isinstance(it, dict)]
        subs = [s for s in subs if s]
        run_fn = getattr(mod, "run", None)
        if callable(run_fn):
            run_fn(url, session=sess, results=results, debug=False, subdomains=subs)
    except Exception as e:
        _logger.warning(f"[phases] Subdomain Takeover runner error: {e}")
        _report_phase_error("subdomain_takeover", "phases._runner_subdomain_takeover", e)


def _runner_session_scanner(ctx) -> None:
    """Session & Cookie güvenlik taraması."""
    mod = _opt_import("websecure.scanners.session_scanner")
    if not mod:
        add_result("meta", {"stage": "session_scanner", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    try:
        scanner_cls = getattr(mod, "SessionScanner", None)
        if scanner_cls:
            _cfg = getattr(ctx, "config", {}) or {}
            # ENTEGRASYON: oturum-sabitleme / eşzamanlı-oturum prober'ları davranışı
            # görmek için KENDİLERİ giriş yapar; kimlik verilmezse test/test deniyordu
            # (kullanıcının hesabı hiç kullanılmıyordu). Yapılandırılmış GERÇEK kimliği
            # geçir; yoksa prober'lar zayıf-kimlik denemesine döner.
            _run_kw = {"config": _cfg}
            try:
                from websecure.core.auth_flow import scan_credentials as _scan_creds
                _creds = _scan_creds(_cfg)
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.phases._offensive._runner_session_scanner", _swallowed)
                _creds = {}
            if _creds.get("username") and _creds.get("password"):
                _run_kw["credentials"] = {"username": _creds["username"],
                                          "password": _creds["password"]}
                if _creds.get("login_url"):
                    _run_kw["login_url"] = _creds["login_url"]
            scanner_cls(session=sess, results=results, debug=False).run(url, **_run_kw)
        else:
            run_fn = getattr(mod, "run", None)
            if callable(run_fn):
                run_fn(url, session=sess, results=results)
    except Exception as e:
        _logger.warning(f"[phases] Session scanner error: {e}")
        _report_phase_error("session_scanner", "phases._runner_session_scanner", e)


def _runner_crlf_injection(ctx) -> None:
    """CRLF Injection ve header injection taraması."""
    mod = _opt_import("websecure.scanners.crlf_injection")
    if not mod:
        add_result("meta", {"stage": "crlf_injection", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    auth_ctx = getattr(ctx, "auth_ctx", None)
    try:
        run_fn = getattr(mod, "run", None)
        if callable(run_fn):
            # Formlar: e-posta gönderen formların alanlarına SMTP başlık enjeksiyonu.
            run_fn(url, session=sess, debug=False, auth_ctx=auth_ctx,
                   forms=_ctx_forms(getattr(ctx, "results", {}) or {}))
    except Exception as e:
        _logger.warning(f"[phases] CRLF Injection runner error: {e}")
        _report_phase_error("crlf_injection", "phases._runner_crlf_injection", e)


def _runner_server_injection(ctx) -> None:
    """XSLT / LDAP / EL / Insecure Deserialization / PHP Type Juggling (Madde 6).

    Hedefler sqli/lfi ile aynı parametreli uç seçimi + keşfedilen formlar
    (giriş formları type juggling'e, serileştirilmiş gizli alanlar
    deserialization'a). İç bütçe faz watchdog'undan önce biter.
    """
    mod = _opt_import("websecure.scanners.server_injection")
    if not mod:
        add_result("meta", {"stage": "server_injection", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    if not url:
        add_result("meta", {"stage": "server_injection", "status": "skipped:no-url"})
        return
    cfg = getattr(ctx, "config", {}) or {}
    endpoints = [url] + [u for u in _param_targets(ctx) if u != url]
    # ORM filtre sızıntısı / CSV dışa aktarım parametresiz uçlarda da aranır.
    collections = _prioritize_urls([e for e in _ctx_endpoints(ctx)
                                    if isinstance(e, str) and e and not is_static_asset(e)])[:40]
    try:
        mod.run(url, session=getattr(ctx, "session", None),
                results=_ensure_results_bucket(ctx),
                debug=bool(getattr(ctx, "debug", False)),
                endpoints=endpoints,
                collections=collections,
                oast_domain=_setup_oast_domain(ctx),
                forms=_ctx_forms(getattr(ctx, "results", {}) or {}),
                timeout=float(_get(cfg, "timeouts.server_injection", 10.0)),
                budget_seconds=float(_get(cfg, "offensive.server_injection.budget_seconds", 260.0)))
    except Exception as e:
        _logger.warning(f"[phases] server_injection runner error: {e}")
        _report_phase_error("server_injection", "phases._runner_server_injection", e)


def _runner_web_cache(ctx) -> None:
    """Host başlığı / web önbellek zehirleme / önbellek aldatma (Madde 4).

    Kanıt yalnız temiz istekle (başka istemci, aynı benzersiz URL) alınır; aldatma
    testi yalnız kimlikli oturumda koşar."""
    mod = _opt_import("websecure.scanners.web_cache")
    if not mod:
        add_result("meta", {"stage": "web_cache", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    if not url:
        add_result("meta", {"stage": "web_cache", "status": "skipped:no-url"})
        return
    cfg = getattr(ctx, "config", {}) or {}
    endpoints = _prioritize_urls([e for e in _ctx_endpoints(ctx)
                                  if isinstance(e, str) and e and not is_static_asset(e)])[:40]
    try:
        mod.run(url, session=getattr(ctx, "session", None),
                results=_ensure_results_bucket(ctx),
                debug=bool(getattr(ctx, "debug", False)),
                endpoints=endpoints,
                timeout=float(_get(cfg, "timeouts.web_cache", 10.0)),
                budget_seconds=float(_get(cfg, "offensive.web_cache.budget_seconds", 150.0)))
    except Exception as e:
        _logger.warning(f"[phases] web_cache runner error: {e}")
        _report_phase_error("web_cache", "phases._runner_web_cache", e)


_PLUGIN_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


def _normalize_plugin_finding(raw: Any, plugin: str, target: str) -> Dict[str, Any] | None:
    """Plugin bulgusunu rapor şemasına indir (type/severity/url/source). Etiketsiz → None."""
    if not isinstance(raw, dict):
        return None
    vtype = str(raw.get("type") or raw.get("vuln_type") or raw.get("title") or "").strip()
    if not vtype:
        return None
    from websecure.reporters import normalize_severity
    out = dict(raw)
    out["type"] = vtype
    out["severity"] = normalize_severity(raw.get("severity"))
    out["url"] = str(raw.get("url") or raw.get("endpoint") or target)
    out["source"] = f"plugin:{plugin}"
    out.setdefault("scanner", f"plugin:{plugin}")
    return out


def _runner_plugins(ctx) -> None:
    """Kullanıcının ``~/.websecure/plugins`` altına koyup ``websecure plugin enable``
    ile AÇTIĞI plugin'leri hedefe karşı koşturur (eskiden yalnız REST API'den erişilirdi).

    Her plugin kendi thread'inde, plugin başına süre tavanıyla koşar — asılı kalan bir
    plugin fazı kilitlemez. Bulgular rapor şemasına normalize edilip ``plugins`` kovasına
    yazılır (kaynak: ``plugin:<ad>``). Etkin plugin yoksa faz sessizce biter.
    """
    from websecure.core.plugin_marketplace import get_marketplace
    cfg = getattr(ctx, "config", {}) or {}
    target = str(getattr(ctx, "url", None) or getattr(ctx, "target", None)
                 or getattr(ctx, "base_url", None) or "")
    market = get_marketplace()
    enabled = [p.name for p in market.list_plugins(enabled_only=True)]
    if not enabled or not target:
        add_result("meta", {"stage": "plugins", "status": "skipped:no-enabled-plugin"})
        return
    pc = ((cfg.get("offensive") or {}).get("plugins") or {}) if isinstance(cfg, dict) else {}
    budget = float(pc.get("budget_seconds", 120) or 120)
    # Faz tavanı (_policy: 600s) altında kalan TOPLAM bütçe — çok plugin fazı aşmasın.
    deadline = _t.monotonic() + float(pc.get("total_budget_seconds", 540) or 540)
    results = _ensure_results_bucket(ctx)
    options = {
        "session": getattr(ctx, "session", None),
        "proxy": _resolve_proxy(ctx),
        "endpoints": list(_param_targets(ctx) or [target])[:200],
        "forms": _ctx_forms(results),
        "timeout": int((cfg.get("timeouts") or {}).get("http", 10) or 10)
        if isinstance(cfg, dict) else 10,
    }
    total = 0
    for name in enabled:
        left = deadline - _t.monotonic()
        if left <= 5:
            _logger.warning(f"[plugins] toplam bütçe doldu — {name} ve sonrakiler atlandı")
            add_result("meta", {"stage": "plugins", "plugin": name, "status": "skipped:budget"})
            continue
        box: Dict[str, Any] = {}

        def _run(_n: str = name, _box: Dict[str, Any] = box) -> None:
            _box["findings"] = market.run(_n, target, dict(options))

        th = ContextThread(target=_run, name=f"plugin::{name}", daemon=True)
        th.start()
        th.join(min(budget, left))
        if th.is_alive():
            _logger.warning(f"[plugins] {name} süre tavanını aştı — sonucu beklenmiyor")
            add_result("meta", {"stage": "plugins", "plugin": name, "status": "timeout"})
            continue
        for raw in box.get("findings") or []:
            f = _normalize_plugin_finding(raw, name, target)
            if f:
                add_result("plugins", f)
                total += 1
    add_result("meta", {"stage": "plugins", "plugins": enabled, "findings": total})
    _logger.info(f"[phases] Plugin fazı: {len(enabled)} plugin, {total} bulgu")


def _known_waf_state(ctx) -> Dict[str, Any]:
    """Bu hedef için TEK DOĞRULUK KAYNAĞI WAF verdiği.

    WAF fazları (waf_fingerprint, waf_bypass_validate) kendi tek-atışlık prob'larıyla
    `phase_waf_detect`'in zaten bulduğu kesin verdiği EZMESİN diye var. 403/429
    fırtınasında fingerprint 'unknown' döner; aksi halde "No WAF" yanılgısı üretir.

    Üç kaynağı birleştirir: (1) ctx.waf_profile, (2) global "waf" kovasındaki önceki
    tespit kayıtları, (3) davranışsal 403/429 seli. Döner:
    {"detected": bool, "vendor": str, "confidence": float}.
    """
    detected = False
    vendor = ""
    confidence = 0.0

    # 1) phase_waf_detect'in ctx'e yazdığı WAFProfile
    wp = getattr(ctx, "waf_profile", None)
    if wp is None and isinstance(ctx, dict):
        wp = ctx.get("waf_profile")
    if wp is not None and getattr(wp, "detected", False):
        detected = True
        vendor = getattr(wp, "vendor", "") or vendor
        try:
            confidence = max(confidence, float(getattr(wp, "confidence", 0.0) or 0.0))
        except (TypeError, ValueError):
            pass

    # 2) Global "waf" kovasındaki önceki tespit kayıtları
    try:
        from websecure.core.reporting import get_global_results
        for entry in (get_global_results().get("waf") or []):
            if isinstance(entry, dict) and entry.get("detected"):
                detected = True
                _v = entry.get("vendor")
                if _v and str(_v).lower() not in ("unknown", "none", "") and not vendor:
                    vendor = _v
                try:
                    confidence = max(confidence, float(entry.get("confidence") or 0.0))
                except (TypeError, ValueError):
                    pass
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._offensive._known_waf_state", _swallowed)

    # 3) Davranışsal sinyal: 403/429 seli = WAF bloğu (imza kaçsa bile)
    try:
        from websecure.core.http import HTTP_METRICS as _M
        blocked = (int(_M.get("403", 0) or 0)
                   + int(_M.get("429", 0) or 0)
                   + int(_M.get("ban_403", 0) or 0))
        if blocked >= 5:
            detected = True
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._offensive._known_waf_state", _swallowed)

    if not vendor or vendor.lower() in ("unknown", "none", ""):
        vendor = "unknown"
    return {"detected": detected, "vendor": vendor, "confidence": confidence}


def _runner_waf_bypass_validate(ctx) -> None:
    """WAFBypassScanner — WAF bypass doğrulama ve bypass mümkünlüğü testi."""
    from websecure.core.waf_bypass import WAFBypassScanner as _WAFBypassScanner
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    if not url:
        return
    sess = getattr(ctx, "session", None) or hardened_session({})
    results = _ensure_results_bucket(ctx)
    debug = getattr(ctx, "debug", False)
    try:
        scanner = _WAFBypassScanner(session=sess, results=results, debug=debug)
        # Önceki fazın WAF verdiğini ilet — tarayıcı kendi prob'u 'unknown' dönse
        # bile bilinen WAF'ı "No WAF Detected" ile ezmesin.
        scanner.run(url, known_waf=_known_waf_state(ctx))
    except Exception as e:
        _logger.warning(f"[phases] WAF bypass validate runner error: {e}")
        _report_phase_error("waf_bypass_validate", "phases._runner_waf_bypass_validate", e)


def _runner_waf_fingerprint(ctx) -> None:
    """WAF davranış parmak izi analizi (waf_fingerprint modülü)."""
    mod = _opt_import("websecure.core.waf_fingerprint") or _opt_import("core.waf_fingerprint")
    if not mod:
        add_result("meta", {"stage": "waf_fingerprint", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None) or hardened_session({})
    try:
        fingerprinter_cls = getattr(mod, "WAFFingerprinter", None)
        if fingerprinter_cls:
            fp = fingerprinter_cls()
            report = fp.fingerprint(url, session=sess)
            if report:
                _v = getattr(report, "vendor", "unknown")
                _det = bool(getattr(report, "detected", False))
                _conf = float(getattr(report, "confidence", 0.0) or 0.0)
                # Önceki faz WAF tespit ettiyse bu faz onu 'unknown'/'yok' ile EZMESİN
                # (403 fırtınasında davranışsal fingerprint körleşir). Vendor'ı taşı,
                # varlık verdiğini düşürme.
                _known = _known_waf_state(ctx)
                if _known["detected"]:
                    _det = True
                    if (not _v) or str(_v).lower() in ("unknown", "none", ""):
                        _v = _known["vendor"]
                    _conf = max(_conf, _known["confidence"])
                add_result("waf", {
                    "url": url,
                    "vendor": _v,
                    "confidence": _conf,
                    "bypass_hints": getattr(report, "bypass_strategies", []),
                    "rate_limit": getattr(report, "rate_limit", {}),
                    "detected": _det,
                    "message": f"WAF parmak izi: {_v}",
                })
    except Exception as e:
        _logger.warning(f"[phases] WAF fingerprint runner error: {e}")
        _report_phase_error("waf_fingerprint", "phases._runner_waf_fingerprint", e)


def _chain_result_has_proof(result: Dict[str, Any]) -> bool:
    """Zincir exploit sonucu GERÇEK kanıt taşıyor mu (yalnız PoC/adım değil)?

    ChainExploitRunner executor'larının bir kısmı (XSS→CSRF→ATO, FileUpload→RCE)
    hedefe dokunmadan yalnız örnek payload/adım üretir — tip adı "(PoC)" /
    "unverified" içerir. Bunları "confirmed" bulgu olarak sürmek sahte doğrulanmış
    exploit demektir. Gerçek kanıt: çekilmiş kimlik bilgisi, bulut anahtarı/token,
    RCE komut çıktısı, doğrulanmış ATO/oturum.
    """
    _t = str(result.get("type") or "").lower()
    if "poc" in _t or "unverified" in _t or "unconfirmed" in _t:
        return False
    # Sayısal/boolean kanıt alanları
    if result.get("credentials_extracted") or result.get("ato_confirmed"):
        return True
    # Dolu liste/değer kanıtları
    for _k in ("credentials", "session_tokens", "admin_panels_accessed",
               "access_key", "access_token", "secret_key", "rce_output"):
        _v = result.get(_k)
        if _v:
            return True
    return False


def publish_exploit_successes(exploit_results: Any) -> int:
    """exploit_from_results çıktısındaki BAŞARILI exploit'leri rapora gerçek bulgu
    olarak yazar; yazılan sayıyı döner.

    Eskiden yalnız tipsiz sarmalayıcı ({"results": …}) 'exploitation' kovasına
    yazılıyordu (CVE yolunda dönüş tamamen atılıyordu) → is_reportable_finding
    tip/severity görmediği için kanıtlanmış exploit (shell / cred dump / ATO)
    rapora HİÇ girmiyordu. report_to_findings çıktısı vuln_type+severity taşır;
    yalnız exploit_success=True olanlar eklenir — başarısız deneme sahte bulgu olmaz.
    """
    enriched = exploit_results.get("enriched_findings") if isinstance(exploit_results, dict) else None
    n = 0
    for ef in enriched if isinstance(enriched, list) else []:
        if isinstance(ef, dict) and ef.get("exploit_success") and (ef.get("vuln_type") or ef.get("type")):
            add_result("exploitation", {**ef, "confidence": "confirmed"})
            n += 1
    return n


def _runner_exploit_orchestrator(ctx) -> None:
    """Exploit Orchestrator — zafiyet bulgularını zincirleyerek gerçek saldırı dener."""
    try:
        from websecure.core.exploit_orchestrator import exploit_from_results  # noqa: PLC0415
        results = _ensure_results_bucket(ctx)
        cfg = getattr(ctx, "config", {}) or {}
        exploit_cfg = (cfg.get("exploitation") or {})
        if exploit_cfg.get("enabled", True) is False:
            add_result("meta", {"stage": "exploit_orchestrator", "status": "skipped:disabled"})
            return
        url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
        # Bulguları TÜM global kovalardan topla (eski main.py exploit bloğu böyle
        # yapıyordu; sabit kova listesi nmap-NSE/jwt/cors/... bulgularını kaçırıyordu).
        all_findings: list = []
        try:
            from websecure.core.reporting import get_global_results as _get_gr
            _buckets = _get_gr()
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._offensive._runner_exploit_orchestrator", _swallowed)
            _buckets = results
        for _bk, bucket_items in (_buckets or {}).items():
            if _bk in ("meta", "errors"):
                continue
            if isinstance(bucket_items, list):
                all_findings.extend([i for i in bucket_items if isinstance(i, dict)])
        if not all_findings:
            add_result("meta", {"stage": "exploit_orchestrator", "status": "skipped:no-findings"})
            return
        exploit_results = exploit_from_results(
            scan_results={"findings": all_findings, "target": url},
            cfg=cfg,
            lhost=exploit_cfg.get("lhost", ""),
            lport=int(exploit_cfg.get("lport", 4444)),
        )
        if exploit_results:
            _summary = exploit_results.get("exploit_summary", {}) if isinstance(exploit_results, dict) else {}
            n = _summary.get("total_exploited", 0) if _summary else (
                len(exploit_results) if isinstance(exploit_results, list) else 1)
            add_result("exploitation", {"results": exploit_results, "total": n, "target": url})
            _n_surfaced = publish_exploit_successes(exploit_results)
            _logger.info(f"[phases] Exploit orchestrator: {n} exploit tamamlandı "
                         f"({_n_surfaced} başarılı exploit rapora eklendi)")
    except ImportError:
        add_result("meta", {"stage": "exploit_orchestrator", "status": "skipped:module-not-found"})
    except Exception as e:
        _logger.warning(f"[phases] Exploit orchestrator runner error: {e}")
        _report_phase_error("exploit_orchestrator", "phases._runner_exploit_orchestrator", e)


def _runner_chain_reactor(ctx) -> None:
    """Chain Reactor — biriken TÜM bulguları çok-sıçramalı exploit zincirlerine
    bağlar ve en güçlü zincirleri gerçekten exploit etmeyi dener.

    Eski main.py bloğu bunu YEREL `results` dict'iyle çağırıyordu — oysa bulgular
    global kovalarda birikir, yerel dict değil → çoğu koşuda "zincirlenecek bulgu
    yok" ile boşa dönüyordu. Burada global kovalar beslenir.
    """
    try:
        from websecure.core.chain_reactor import phase_chain_reactor  # noqa: PLC0415
        from websecure.core.reporting import get_global_results  # noqa: PLC0415
    except ImportError:
        add_result("meta", {"stage": "chain_reactor", "status": "skipped:module-not-found"})
        return
    try:
        g_res = get_global_results()  # tüm kovalardan bulguları gören anlık kopya
        cr_ctx: Dict[str, Any] = {"results": g_res, "session": getattr(ctx, "session", None)}
        phase_chain_reactor(cr_ctx)
        _cd = g_res.get("chain_detection") or []
        _cx = g_res.get("chain_exploitation") or []
        base_url = (getattr(ctx, "url", None) or getattr(ctx, "base_url", None)
                    or getattr(ctx, "target", None) or "")
        # chain_detection graftan TÜRETİLEN spekülatif çok-hop zincirleridir
        # (confidence="Medium", sentetik düğümler): kanıtlanmış exploit DEĞİL. Bunları
        # Critical bulgu olarak sürmek kanıtsız-severity FP seli üretir (e2e'de 7 FP) ve
        # korelasyon fazı da yalnız bilgi ("correlation" raporu) üretir.
        # Yalnız bilgi amaçlı meta'ya say; bulgu kovasına GİRMEZ.
        # chain_exploitation sonuçları İKİ sınıftır: (a) gerçekten kanıt çıkaranlar
        # (SQLi→cred dump, cloud→IAM anahtarı, LFI→RCE çıktısı) ve (b) yalnız PoC/
        # adım üreten spekülatif olanlar (XSS→CSRF→ATO, FileUpload→RCE "(PoC)" —
        # executor hedefe dokunmadan örnek payload döndürür). (b)'yi "confirmed"
        # sürmek SAHTE doğrulanmış exploit üretir (projenin en çok kaçındığı FP türü).
        # Ham liste bilgi olarak saklanır; bulgu kovasına YALNIZ kanıt taşıyanlar girer.
        if _cx:
            add_result("exploitation", {"chain_exploitation": _cx, "total": len(_cx),
                                        "target": base_url})
            _n_proven = 0
            for _cxr in _cx if isinstance(_cx, list) else []:
                if not isinstance(_cxr, dict) or not _cxr.get("type"):
                    continue
                if not _chain_result_has_proof(_cxr):
                    continue  # PoC/doğrulanmamış → bulgu değil (meta hipotezinde kalır)
                add_result("exploitation", {
                    **_cxr,
                    "severity": _cxr.get("severity", "Critical"),
                    "url": _cxr.get("url") or _cxr.get("sqli_url") or _cxr.get("lfi_url") or base_url,
                    "confidence": "confirmed",
                    "scanner": "ChainReactor",
                })
                _n_proven += 1
            if _n_proven:
                _logger.info(f"[phases] Chain Reactor: {_n_proven} kanıtlı zincir rapora eklendi")
        add_result("meta", {"stage": "chain_reactor",
                            "chains_detected": len(_cd), "chains_exploited": len(_cx),
                            # Hipotezler kaybolmasın: başlık + bileşen türleri bilgi olarak
                            "chain_hypotheses": [
                                {"title": c.get("title"), "node_types": c.get("node_types"),
                                 "url": c.get("url")}
                                for c in _cd if isinstance(c, dict)][:20]})
        if _cd or _cx:
            _logger.info(f"[phases] Chain Reactor: {len(_cd)} spekülatif zincir (bilgi), "
                         f"{len(_cx)} kanıtlı exploit")
    except Exception as e:
        _logger.warning(f"[phases] Chain Reactor runner error: {e}")
        _report_phase_error("chain_reactor", "phases._runner_chain_reactor", e)


_ACTIVE_VERIFY_SKIP = {"final", "meta", "oast_callbacks", "summary"}


def _collect_verifiable(g_res: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Kovalardaki bulgu dict'leri (sarmalayıcı ``{"findings": [...]}`` açılır).
    Aynı nesne iki kez dönmez — yerinde güncellenen nesneler raporu da besler."""
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for bucket, items in (g_res or {}).items():
        if bucket in _ACTIVE_VERIFY_SKIP or not isinstance(items, list):
            continue
        for it in items:
            if not isinstance(it, dict):
                continue
            nested = it.get("findings")
            for f in (nested if isinstance(nested, list) else [it]):
                if isinstance(f, dict) and id(f) not in seen:
                    seen.add(id(f))
                    out.append(f)
    return out


def _runner_active_verification(ctx) -> None:
    """Derin doğrulama katman 1: bulguları bağımsız kanıtla yeniden üret
    (core.active_verifier). Tarama-sonu skorlamasından ÖNCE koşar ki CVSS/rapor hükmü görsün."""
    from websecure.core.active_verifier import run_active_verification
    from websecure.core.reporting import get_global_results
    cfg = getattr(ctx, "config", {}) or {}
    target = str(getattr(ctx, "url", None) or getattr(ctx, "target", None)
                 or getattr(ctx, "base_url", None) or "")
    # Rapor/results.json ctx.results'tan, tarama-sonu skorlaması global sonuçlardan beslenir
    # ve ikisi AYRI kopyalardır → hüküm ikisine de yazılmalı (motor önbelleği aynı
    # noktayı tek kez doğrular, ikinci kopya istek atmadan aynı hükmü alır).
    _ctx_res = getattr(ctx, "results", {}) or {}
    findings = _collect_verifiable(get_global_results())
    _seen = {id(f) for f in findings}
    findings += [f for f in _collect_verifiable(_ctx_res if isinstance(_ctx_res, dict) else {})
                 if id(f) not in _seen]
    if not findings or not target:
        _logger.info(f"[phases] Aktif doğrulama atlandı (bulgu={len(findings)}, hedef={target!r})")
        return
    session = getattr(ctx, "session", None) or hardened_session()
    stats = run_active_verification(
        findings, session, target, _ctx_forms(getattr(ctx, "results", {}) or {}), cfg)
    add_result("meta", {"stage": "active_verification", **stats})
    _logger.info(f"[phases] Aktif doğrulama: {stats}")


def _runner_llm_verification(ctx) -> None:
    """Derin doğrulama katman 2: katman 1'in belirsiz bıraktığı ve doğrulayıcısı
    olmayan bulguları LLM yargıcına verir (core.llm_verifier). Varsayılan KAPALI;
    kimlik bilgisi/kredi yoksa katman kendini kapatır, tarama düşmez."""
    from websecure.core.llm_verifier import run_llm_verification
    from websecure.core.reporting import get_global_results
    cfg = getattr(ctx, "config", {}) or {}
    target = str(getattr(ctx, "url", None) or getattr(ctx, "target", None)
                 or getattr(ctx, "base_url", None) or "")
    _ctx_res = getattr(ctx, "results", {}) or {}
    findings = _collect_verifiable(get_global_results())
    _seen = {id(f) for f in findings}
    findings += [f for f in _collect_verifiable(_ctx_res if isinstance(_ctx_res, dict) else {})
                 if id(f) not in _seen]
    if not findings or not target:
        _logger.info(f"[phases] LLM doğrulama atlandı (bulgu={len(findings)}, hedef={target!r})")
        return
    session = getattr(ctx, "session", None) or hardened_session()
    stats = run_llm_verification(findings, session, target, _ctx_forms(_ctx_res), cfg)
    add_result("meta", {"stage": "llm_verification", **stats})
    _logger.info(f"[phases] LLM doğrulama: {stats}")


def _runner_correlation(ctx) -> None:
    """Tarama içi korelasyon (zincir hipotezleri) + PayloadScorer geri beslemesi.

    Doğrulama + CVSS skorlaması burada YAPILMAZ: tarama sonunda main tek seferde,
    TÜM kovalar (CVE fazları dahil) ve gerçek kimlik/WAF bağlamıyla yapar. Eski
    `verify_and_score` fazı aynı işi bağlamla burada yapıp `final`e yazıyor, main
    ise baştan BAĞLAMSIZ yeniden skorluyordu; rapordaki skor bağlamsız olandı.
    """

    # --- Correlation Engine: exploit zinciri + tekrar eden bulgular ---
    try:
        from websecure.core.reporting import get_global_results as _get_global_results
        from websecure.core.correlation_engine import get_correlation_engine, ChainCorrelation
        g_res = _get_global_results()

        # Tüm anlamlı bulgular
        corr_findings: list = []
        for bucket, items in g_res.items():
            if isinstance(items, list) and bucket not in ("meta", "errors", "final", "oast_callbacks"):
                corr_findings.extend([i for i in items if isinstance(i, dict) and i.get("type")])

        if len(corr_findings) >= 2:
            scan_id = str(getattr(ctx, "scan_id", "current"))

            # Within-scan: sadece ChainCorrelation — FingerprintCorrelation/Escalation aynı liste için anlamsız
            # P12 fix: mutating _strategies on the global singleton stripped all other
            # strategies for every subsequent caller (e.g. api/server.py). Use fork()
            # to get a scoped copy instead of polluting the singleton.
            chain_engine = get_correlation_engine().fork(strategies=[ChainCorrelation()])
            matches = chain_engine.correlate(
                corr_findings, corr_findings,
                scan1_id=scan_id, scan2_id=scan_id,
                min_confidence=0.5,
            )

            if matches:
                report = chain_engine.report(matches)
                add_result("correlation", report)
                _logger.info(
                    f"[phases] Korelasyon: {len(matches)} zincir tespit edildi — "
                    + ", ".join(report.get("chains", []))
                )
                # Eşleşmeler offensive kovasına "Exploit Chain"/High bulgu olarak
                # SÜRÜLMEZ: ChainCorrelation iki bulgunun metninde anahtar-kelime çifti
                # arar (_CHAIN_PAIRS) — zincir HİPOTEZİDİR, exploit edilmedi ve tek
                # locus'u yok (taban URL'e yapıştırılıyordu). e2e'de hedefte olmayan
                # sınıf olarak her koşuda 1 FP veriyordu. Bilgi 'correlation' raporunda
                # (zincir adları + eşleşmeler; type/severity yok → bulgu sayılmaz) kalır;
                # kanıtlı zincir yalnız chain_reactor'ın chain_exploitation'ıdır.
    except Exception as e:
        _logger.warning(f"[phases] correlation_engine error: {e}")

    # Faz 6: PayloadScorer feedback — başarılı bulgular Bayesian scorer'a kaydet
    try:
        from websecure.core.payload_engine import get_engine as _get_payload_engine
        from websecure.core.reporting import get_global_results as _get_global_results_ps
        _pe_scorer = _get_payload_engine()
        _g_ps = _get_global_results_ps()
        _bucket_cat_map = {
            "offensive": "generic", "sqli": "sqli", "xss": "xss",
            "rce": "rce", "lfi": "lfi", "ssrf": "ssrf", "ssti": "ssti",
            "nosqli": "nosql", "cmdi": "rce",
        }
        for _bucket_ps, _cat_ps in _bucket_cat_map.items():
            for _f_ps in _g_ps.get(_bucket_ps, []):
                if not isinstance(_f_ps, dict):
                    continue
                if _f_ps.get("severity") in ("Critical", "High"):
                    _payload_ps = _f_ps.get("payload") or _f_ps.get("evidence") or ""
                    if _payload_ps and isinstance(_payload_ps, str) and len(_payload_ps) < 512:
                        _pe_scorer.record_result(_payload_ps, _cat_ps, success=True)
        _pe_scorer.save_scores()
        _logger.debug("[phases] PayloadScorer güncellendi.")
    except Exception as _ps_exc:
        _logger.debug(f"[phases] PayloadScorer feedback error: {_ps_exc}")


# ----------------------------- Faz 3 — Yeni Runner'lar ---------------------------

def _runner_prototype_pollution(ctx) -> None:
    """Prototype Pollution taraması (JSON body / query string / constructor)."""
    mod = _opt_import("websecure.scanners.prototype_pollution")
    if not mod:
        add_result("meta", {"stage": "prototype_pollution", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))
    auth_ctx = getattr(ctx, "auth_ctx", None)
    # İstemci tarafı PP tarayıcıda HTML sayfalarına uygulanır (statik varlıklar hariç).
    _res = getattr(ctx, "results", {}) or {}
    pages = _prioritize_urls([e for e in (_res.get("endpoints") or [])
                              if isinstance(e, str) and e and not is_static_asset(e)])[:10]
    try:
        findings = mod.run(url, session=sess, debug=debug, auth_ctx=auth_ctx, pages=pages) or []
        for f in findings:
            add_result("prototype_pollution", f)
            if f.get("severity") in ("Critical", "High", "Medium"):
                add_result("offensive", f)
        add_result("meta", {"stage": "prototype_pollution", "findings": len(findings)})
    except Exception as e:
        _logger.warning(f"[phases] Prototype Pollution runner error: {e}")
        _report_phase_error("prototype_pollution", "phases._runner_prototype_pollution", e)


def _runner_headers_scanner(ctx) -> None:
    """Security headers tam analizi (CSP, HSTS, email security, DNS CAA, vb.)."""
    mod = _opt_import("websecure.scanners.headers")
    if not mod:
        add_result("meta", {"stage": "headers_scanner", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))
    try:
        findings = mod.run(url, session=sess, debug=debug) or []
        if isinstance(findings, list):
            for f in findings:
                add_result("security_headers", f)
        elif isinstance(findings, dict):
            add_result("security_headers", findings)
        add_result("meta", {"stage": "headers_scanner", "status": "completed"})
    except Exception as e:
        _logger.warning(f"[phases] Headers Scanner runner error: {e}")
        _report_phase_error("headers_scanner", "phases._runner_headers_scanner", e)


def _runner_race_condition(ctx) -> None:
    """Race Condition taraması — RaceConditionScanner orchestrator kullanır."""
    mod = _opt_import("websecure.scanners.race_condition")
    if not mod:
        add_result("meta", {"stage": "race_condition", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    sess = getattr(ctx, "session", None)
    debug = bool(getattr(ctx, "debug", False))
    results = _ensure_results_bucket(ctx)
    try:
        scanner_cls = getattr(mod, "RaceConditionScanner", None)
        if scanner_cls:
            findings = scanner_cls(session=sess, results=results, debug=debug).run(url) or []
        else:
            findings = mod.run(url, session=sess, debug=debug) or []
        # Prober'lar bulguyu zaten report_finding ile "offensive"e yazıyor; ham
        # dict'i oraya tekrar eklemek aynı açığı 2-3 kez (ve `type`sız → başlıksız
        # "offensive"/"race_condition" satırı olarak) gösteriyordu.
        for f in findings:
            add_result("race_condition", f)
        add_result("meta", {"stage": "race_condition", "findings": len(findings)})
    except Exception as e:
        _logger.warning(f"[phases] Race Condition runner error: {e}")
        _report_phase_error("race_condition", "phases._runner_race_condition", e)


# ---- Faz 7: httpx probe + dalfox verify runners -------------------------

def _runner_httpx_probe(ctx) -> None:
    """httpx ile hızlı HTTP prob — teknoloji tespiti, HTTP/2, TLS, status kodu."""
    try:
        from websecure.integrations.httpx_runner import HttpxWrapper
        _hx = ((getattr(ctx, "config", {}) or {}).get("httpx") or {})
        wrapper = HttpxWrapper(
            threads=int(_hx.get("threads") or 50),
            rate_limit=int(_hx.get("rate_limit") or 150),
            timeout_s=int(_hx.get("timeout") or 10),
            follow_redirects=bool(_hx.get("follow_redirects", True)),
            http2=bool(_hx.get("http2", True)),
            # Tor modunda httpx de Tor'dan çıkmalı (eskiden proxy'siz → gerçek IP).
            proxy=_resolve_proxy(ctx) or "",
        )
        if not wrapper.is_available():
            add_result("meta", {"stage": "httpx_probe", "status": "skipped:not-installed"})
            return
        url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
        if not url:
            return
        result = wrapper.probe_bulk([url], tech_detect=bool(_hx.get("tech_detect", True)),
                                    tls_probe=bool(_hx.get("tls_probe", True)))
        # Teknoloji zenginleştirme: httpx tespitlerini ctx.technologies'e ekle
        all_techs = set(getattr(ctx, "technologies", []) or [])
        for pr_dict in result.extra.get("probe_results", []):
            for t in (pr_dict.get("tech") or []):
                if t:
                    all_techs.add(t)
        if all_techs:
            ctx.technologies = sorted(all_techs)
        # Probe host verisini 'httpx' kovasına yaz → rapordaki "HTTP Probe Sonuçları
        # — httpx" tablosu YALNIZ results['httpx']/'http_probe'i okur. Eskiden bu
        # veri HİÇBİR kovaya yazılmıyordu (yalnız meta'ya status özeti) → tablo HİÇ
        # render edilmiyordu (kullanıcı "httpx görmedim" şikâyeti). probe_results
        # dict'leri url/status_code/title/tech/content_length taşır = renderer'ın
        # beklediği şekil. 'httpx' recon kovasıdır (bkz reporting._NON_FINDING_BUCKETS)
        # → bulgu/severity sayısını şişirmez; html zaten type'sız öğeyi bulgudan eler.
        for _pr in result.extra.get("probe_results", []):
            if isinstance(_pr, dict) and (_pr.get("url") or _pr.get("input")):
                add_result("httpx", _pr)
        # httpx bulguları (teknoloji tespiti, ilginç durum kodu) keşif kaydıdır →
        # 'passive' kovası: raporda Info olarak görünür, canlı panelde açık sayılmaz.
        # Eskiden 'meta'ya yazılıyordu; meta artık bulgu listesine girmez.
        for f in result.findings:
            add_result("passive", f.to_dict())
        add_result("meta", {
            "stage": "httpx_probe",
            "status": "ok",
            "probed": len(result.extra.get("probe_results", [])),
            "findings": result.finding_count,
        })
        _logger.info(f"[phases] httpx_probe: {result.finding_count} bulgu, techs={len(all_techs)}")
    except Exception as e:
        _logger.warning(f"[phases] httpx_probe runner error: {e}")
        _report_phase_error("httpx_probe", "phases._runner_httpx_probe", e)


def _runner_dalfox_verify(ctx) -> None:
    """Dalfox ile XSS bulgularını doğrula — yalnızca dalfox kuruluysa çalışır."""
    try:
        from websecure.integrations.dalfox import DalfoxWrapper
        _dx = ((getattr(ctx, "config", {}) or {}).get("dalfox") or {})
        wrapper = DalfoxWrapper(
            timeout_s=int(_dx.get("timeout") or 10),
            waf_evasion=bool(_dx.get("waf_evasion", True)),
            delay_ms=int(_dx.get("delay") or 0),
            # Tor modunda dalfox da Tor'dan çıkmalı (eskiden proxy'siz → gerçek IP).
            proxy=_resolve_proxy(ctx) or "",
        )
        if not wrapper.is_available():
            add_result("meta", {"stage": "dalfox_verify", "status": "skipped:not-installed"})
            return
        from websecure.core.reporting import get_global_results as _get_gr_df
        g_res = _get_gr_df()
        # XSS bulgularını topla
        xss_findings: list = []
        for bucket in ("xss", "dom_xss", "offensive"):
            for f in g_res.get(bucket, []):
                if not isinstance(f, dict) or not f.get("url"):
                    continue
                t = (f.get("type") or "").lower()
                if "xss" in t or bucket == "xss":
                    xss_findings.append(f)
        # Tekrarları url+type bazında deduplicate et
        seen_keys: set = set()
        unique_xss: list = []
        for f in xss_findings:
            k = f"{f.get('url', '')}|{f.get('type', '')}"
            if k not in seen_keys:
                seen_keys.add(k)
                unique_xss.append(f)
        if not unique_xss:
            add_result("meta", {"stage": "dalfox_verify", "status": "skipped:no-xss-findings"})
            return
        # Cookie + blind callback al
        cookie = ""
        auth_ctx = getattr(ctx, "auth_ctx", None)
        if isinstance(auth_ctx, dict):
            cookie = auth_ctx.get("cookie") or auth_ctx.get("session_cookie") or ""
        blind_callback = ""
        cfg = getattr(ctx, "config", {}) or {}
        oast_cfg = (cfg.get("oast") or {}) if isinstance(cfg, dict) else {}
        if isinstance(oast_cfg, dict):
            blind_callback = oast_cfg.get("interactsh_url") or oast_cfg.get("blind_callback") or ""
        wrapper.blind_callback = blind_callback
        result = wrapper.verify_xss_findings(unique_xss, cookie=cookie)
        for f in result.findings:
            d = f.to_dict()
            add_result("xss", d)
            add_result("offensive", d)
        add_result("meta", {
            "stage": "dalfox_verify",
            "status": "ok",
            "input_findings": len(unique_xss),
            "confirmed": result.finding_count,
        })
        _logger.info(
            f"[phases] dalfox_verify: {len(unique_xss)} XSS → "
            f"{result.finding_count} doğrulandı"
        )
    except Exception as e:
        _logger.warning(f"[phases] dalfox_verify runner error: {e}")
        _report_phase_error("dalfox_verify", "phases._runner_dalfox_verify", e)


def _runner_xxe(ctx) -> None:
    """XXE (XML External Entity) taraması — XXEScanner sınıfını doğrudan kullanır.
    OAST domain kurulursa XXEScanner'a geçirilir; out-of-band konfirmasyonu sağlar.
    """
    mod = _opt_import("websecure.scanners.ssrf_xxe")
    if not mod:
        add_result("meta", {"stage": "xxe", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    if not url:
        add_result("meta", {"stage": "xxe", "status": "skipped:no-url"})
        return
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    debug = bool(getattr(ctx, "debug", False))
    # OAST domain for out-of-band detection
    oast_domain = _setup_oast_domain(ctx)
    try:
        xxe_cls = getattr(mod, "XXEScanner", None)
        if xxe_cls:
            cfg = getattr(ctx, "config", {}) or {}
            oast_cfg = dict(cfg.get("oast", {}) or {})
            if oast_domain:
                oast_cfg["dns_domain"] = oast_domain
            init_kw = dict(session=sess, results=results, debug=debug)
            kw = _filter_kwargs(xxe_cls.__init__, init_kw)
            scanner = xxe_cls(**kw)
            endpoints = results.get("endpoints", [url]) or [url]
            run_fn = getattr(scanner, "run", None) or getattr(scanner, "scan", None)
            if callable(run_fn):
                run_kw = dict(url=url, endpoints=endpoints, oast_cfg=oast_cfg)
                run_fn(**_filter_kwargs(run_fn, run_kw))
            # Flush findings
            for item in (results.get("xxe") or []):
                if isinstance(item, dict):
                    add_result("xxe", item)
                    if item.get("severity") in ("Critical", "High"):
                        add_result("offensive", item)
        else:
            # Fallback: delegate to combined ssrf_xxe runner
            _runner_scanners_ssrf_xxe(ctx)
    except Exception as e:
        _logger.warning(f"[phases] XXE runner error: {e}")
        _report_phase_error("xxe", "phases._runner_xxe", e)


def _runner_ssrf(ctx) -> None:
    """SSRF (Server-Side Request Forgery) taraması — SSRFScanner sınıfını doğrudan kullanır.
    OAST domain kurulursa out-of-band SSRF tespiti sağlanır.
    """
    mod = _opt_import("websecure.scanners.ssrf_xxe")
    if not mod:
        add_result("meta", {"stage": "ssrf", "status": "skipped:module-not-found"})
        return
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
    if not url:
        add_result("meta", {"stage": "ssrf", "status": "skipped:no-url"})
        return
    sess = getattr(ctx, "session", None)
    results = _ensure_results_bucket(ctx)
    debug = bool(getattr(ctx, "debug", False))
    # OAST domain for out-of-band detection
    oast_domain = _setup_oast_domain(ctx)
    try:
        ssrf_cls = getattr(mod, "SSRFScanner", None)
        if ssrf_cls:
            endpoints = results.get("endpoints", [url]) or [url]
            cfg = getattr(ctx, "config", {}) or {}
            oast_cfg = dict(cfg.get("oast", {}) or {})
            if oast_domain:
                oast_cfg["dns_domain"] = oast_domain
            # SSRFScanner(session, endpoints) — imzaya uyum
            try:
                scanner = ssrf_cls(sess, endpoints)
            except TypeError:
                init_kw = dict(session=sess, results=results, debug=debug)
                scanner = ssrf_cls(**_filter_kwargs(ssrf_cls.__init__, init_kw))
            if results is not None and not hasattr(scanner, "results"):
                scanner.results = results
            elif results is not None:
                scanner.results = results
            run_fn = getattr(scanner, "run", None)
            if callable(run_fn):
                # SSRFScanner.run(self, url, **kwargs) — `url` ZORUNLU.
                # Eskiden run_kw'de url yoktu → "missing 1 required positional
                # argument: 'url'" ile SSRF taraması tamamen çöküyordu (XXE runner
                # ise url'i doğru geçiyordu). endpoints/oast_cfg run imzasında
                # **kwargs altında olduğundan _filter_kwargs onları eler; url ise
                # adlandırılmış parametre olduğu için korunur.
                run_kw = dict(url=url, endpoints=endpoints, oast_cfg=oast_cfg)
                try:
                    run_fn(**_filter_kwargs(run_fn, run_kw))
                except TypeError:
                    run_fn(url)
            # Flush findings from scanner.results
            for bucket_key in ("ssrf", "offensive"):
                for item in (getattr(scanner, "results", {}) or {}).get(bucket_key) or []:
                    if isinstance(item, dict):
                        add_result(bucket_key, item)
        else:
            # Fallback: combined ssrf_xxe runner
            _runner_scanners_ssrf_xxe(ctx)
    except Exception as e:
        _logger.warning(f"[phases] SSRF runner error: {e}")
        _report_phase_error("ssrf", "phases._runner_ssrf", e)
