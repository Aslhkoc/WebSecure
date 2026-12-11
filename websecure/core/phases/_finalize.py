"""Sonlandırma fazları: raporlama/entegrasyon, OAST doğrulama, fuzz+param, yetki matrisi, yarış koşulları.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.core.phases._common import (
    _filter_kwargs,
    _get_config,
    _logger,
    _opt_import,
)


def run_reporting_and_integration(ctx) -> None:
    from websecure.core.reporting import perform_reporting
    from websecure.core.reporting._pipeline import apply_report_secret_policy

    results = getattr(ctx, "results", {}) or {}
    cfg = getattr(ctx, "config", {}) or {}
    session = getattr(ctx, "session", None)

    _logger.info("Generating Final Reports...")
    perform_reporting(session, cfg, results)

    # Always-on SARIF + JUnit — CI/CD pipeline'ı için yapılandırmadan bağımsız üret
    _rep_cfg = (cfg.get("reporting") or {}) if isinstance(cfg, dict) else {}
    _formats = list(_rep_cfg.get("formats") or [])
    try:
        from websecure.core import paths as _ws_paths
        _default_out = str(_ws_paths.output_dir()) if _ws_paths.is_frozen() else "output"
    except Exception:
        _default_out = "output"
    _out_dir = str(_rep_cfg.get("output_dir") or cfg.get("output_dir") or _default_out)
    try:
        import os as _os
        _os.makedirs(_out_dir, exist_ok=True)
    except Exception as _fix_e:
        _logger.debug(f"[core.phases.__init__] {type(_fix_e).__name__}: {_fix_e!r}")

    if "sarif" not in _formats:
        try:
            from websecure.core.report_generator import export_sarif as _export_sarif
            from websecure.core.reporting import (
                get_global_results as _get_gr,
                _canonical_report_findings as _canon_findings,
            )
            # SAYIM BİRLİĞİ: report.sarif.json / summary.json / report.html ile AYNI
            # kanonik bulgu kümesi. Eskiden TÜM kovalar ham düzleştiriliyordu (recon:
            # nmap port / discovery / subdomain / httpx + tekrarlar) → websecure.sarif
            # şişiyordu (FAZ14 report.sarif fix'inin atladığı ikinci, always-on yol).
            _all_findings: List[Dict] = _canon_findings(_get_gr())
            import os as _os2
            _sarif_path = _os2.path.join(_out_dir, "websecure.sarif")
            _export_sarif(apply_report_secret_policy(cfg, {"findings": _all_findings}), _sarif_path)
            _logger.info(f"[run_reporting] SARIF always-on yazıldı: {_sarif_path}")
        except Exception as _sarif_exc:
            _logger.debug(f"[run_reporting] SARIF always-on hatası: {_sarif_exc!r}")

    if "junit" not in _formats:
        try:
            from websecure.core.report_generator import export_junit as _export_junit
            from websecure.core.reporting import (
                get_global_results as _get_gr2,
                _canonical_report_findings as _canon_findings2,
            )
            # SAYIM BİRLİĞİ: diğer formatlarla AYNI kanonik küme (recon + tekrar elenmiş).
            _all_findings2: List[Dict] = _canon_findings2(_get_gr2())
            import os as _os3
            _junit_path = _os3.path.join(_out_dir, "websecure.junit.xml")
            _export_junit(apply_report_secret_policy(cfg, {"findings": _all_findings2}), _junit_path)
            _logger.info(f"[run_reporting] JUnit always-on yazıldı: {_junit_path}")
        except Exception as _junit_exc:
            _logger.debug(f"[run_reporting] JUnit always-on hatası: {_junit_exc!r}")

    # Faz 12: NotificationDispatcher — scan tamamlandığında webhook/email/Slack bildir
    try:
        from websecure.core.notification import NotificationDispatcher, NotificationConfig
        # Notifications config varsa dispatcher kur
        _notif_cfg_raw = (cfg.get("notifications") or cfg.get("notification") or {})
        if _notif_cfg_raw and isinstance(_notif_cfg_raw, dict):
            _notif_cfg = NotificationConfig.from_dict(_notif_cfg_raw)
            dispatcher = NotificationDispatcher(config=_notif_cfg)
            # Sadece notifier konfigürasyonu varsa gönder
            if dispatcher._notifiers:
                from websecure.core.reporting import get_global_results as _get_gr3
                _all_f3: List[Dict] = []
                for _b3 in _get_gr3().values():
                    if isinstance(_b3, list):
                        _all_f3.extend(
                            [i for i in _b3 if isinstance(i, dict)
                             and i.get("severity") in ("Critical", "High", "Medium", "Low", "Info")]
                        )
                totals = dispatcher.notify_batch(_all_f3, deduplicate=True)
                _logger.info(f"[run_reporting] Bildirim: {totals}")
    except Exception as _notif_exc:
        _logger.debug(f"[run_reporting] Bildirim hatası: {_notif_exc!r}")


def _setup_oast_domain(ctx) -> Optional[str]:
    """
    SSRF/XXE taraması başlamadan önce interactsh'e kayıt olur,
    dönen subdomain'i ctx.oast_domain olarak kaydeder.
    Döndürülen subdomain SSRF scanner'ın dns_domain alanına geçirilir.
    """
    cfg = getattr(ctx, "config", {}) or {}
    oast_cfg = cfg.get("oast", {}) or {}
    if not oast_cfg.get("enabled", False):
        return None

    interactsh_cfg = oast_cfg.get("interactsh", {}) or {}
    server = (interactsh_cfg.get("server") or "").rstrip("/")
    token  = interactsh_cfg.get("token", "")
    if not server or not token:
        return None

    try:
        import requests as _requests
        reg_resp = _requests.post(
            f"{server}/register",
            json={"public-key": "", "secret-key": token, "correlation-id": "websecure"},
            timeout=10,
        )
        data = reg_resp.json()
        # interactsh yanıtı: {"correlation-id": "...", "domain": "abc123.oast.pro"}
        domain = data.get("domain") or data.get("correlation-id", "")
        if domain:
            ctx.oast_domain = domain
            # Payload yükleyiciye canlı OOB domain'ini bildir → wordlist'lerdeki
            # {{OOB}} token'ı (xss/sqli/graphql/lfi/nosqli/ssti…) bu domain'le
            # çözülür; statik attacker.com imzası kalkar + OOB callback doğrulanabilir.
            try:
                from websecure.core.payloads import set_active_oob_domain
                set_active_oob_domain(domain)
            except Exception as _oe:
                _logger.debug(f"[OAST] set_active_oob_domain atlandı: {_oe!r}")
            _logger.info(f"[OAST] interactsh subdomain alındı: {domain}")
            return domain
    except Exception as exc:
        _logger.debug(f"[OAST] Subdomain alma hatası: {exc!r}")
    return None


def run_oast_verification(ctx) -> None:
    """interactsh'e poll ederek DNS/HTTP callback'lerini toplar ve eşleşen bulguları verified=True yapar."""
    cfg = getattr(ctx, "config", {}) or {}
    oast_cfg = cfg.get("oast", {}) or {}
    if not oast_cfg.get("enabled", False):
        add_result("meta", {"stage": "oast", "status": "disabled"})
        return

    interactsh_cfg = oast_cfg.get("interactsh", {}) or {}
    server = (interactsh_cfg.get("server") or "").rstrip("/")
    token  = interactsh_cfg.get("token", "")
    poll_interval = float(oast_cfg.get("poll_interval", 5.0))
    wait_seconds  = float(oast_cfg.get("wait_seconds", 45))

    if not server or not token:
        add_result("meta", {"stage": "oast", "status": "no_server_or_token"})
        _logger.warning("[OAST] interactsh server/token yapılandırılmamış. oast.interactsh.server ve .token ayarlayın.")
        return

    import time as _time
    import requests as _requests

    # interactsh'e kayıt ol -> benzersiz correlation ID al
    try:
        reg_resp = _requests.post(
            f"{server}/register",
            json={"public-key": "", "secret-key": token, "correlation-id": "websecure"},
            timeout=10,
        )
        reg_data = reg_resp.json()
        correlation_id = reg_data.get("correlation-id", "")
        _logger.info(f"[OAST] interactsh kaydı tamam, correlation-id: {correlation_id}")
    except Exception as exc:
        _logger.warning(f"[OAST] interactsh kayıt hatası: {exc!r}")
        add_result("meta", {"stage": "oast", "status": f"registration_failed: {exc}"})
        return

    # wait_seconds süresince poll et
    deadline = _time.time() + wait_seconds
    all_events: List[Any] = []
    _logger.info(f"[OAST] {wait_seconds}s boyunca callback bekleniyor (her {poll_interval}s)...")
    while _time.time() < deadline:
        try:
            poll_resp = _requests.get(
                f"{server}/poll",
                params={"id": correlation_id, "secret": token},
                timeout=10,
            )
            data = poll_resp.json()
            interactions = data.get("data") or []
            if interactions:
                all_events.extend(interactions)
                _logger.info(f"[OAST] {len(interactions)} callback alındı!")
        except Exception as exc:
            _logger.debug(f"[OAST] Poll hatası: {exc!r}")
        _time.sleep(poll_interval)

    # OOB callback'leri RAPORLANAN "oast" kovasına yaz. Eskiden orphan "oast_callbacks"
    # kovasına yazılıyordu; oysa html_dashboard._FINDING_BUCKETS ve reporting (proofs
    # korelasyonu) HEP "oast" okur → toplanan callback'ler rapora HİÇ düşmüyordu = sessiz
    # veri kaybı (subdomain/httpx ile aynı kova-adı uyumsuzluğu sınıfı). Poll, token +
    # correlation-id ile bizim altyapımıza scope'ludur → gelen her benzersiz callback,
    # enjekte ettiğimiz payload'ın tetiklediği ONAYLI bir OOB etkileşimidir (kör
    # SSRF/RCE/XXE'nin altın-standart doğrulaması) → High + verified.
    for ev in all_events:
        _e = ev or {}
        proto = str(_e.get("protocol") or _e.get("type") or "dns").upper()
        remote = _e.get("remote-address") or _e.get("remote_address") or "?"
        uniq = _e.get("unique-id") or _e.get("full-id") or ""
        add_result("oast", {
            "type": f"OAST/OOB Interaction ({proto})",
            "severity": "High",
            "confidence": "high",
            "verified": True,
            "location": uniq,   # benzersiz id → farklı etkileşimler dedup'ta korunur
            "message": f"Out-of-band {proto} callback alındı (kaynak: {remote}) — kör SSRF/RCE/XXE onayı",
            "evidence": {"interactsh_event": _e},
            "source": "interactsh",
            "tags": ["oast", "oob", proto.lower()],
        })

    add_result("meta", {
        "stage": "oast",
        "status": "ok",
        "callbacks_received": len(all_events),
    })
    _logger.info(f"[OAST] Tamamlandı. Toplam {len(all_events)} callback.")


def run_fuzz_and_param_discovery(ctx) -> None:
    """
    Parametre keşfi ve fuzzing fazı.
    ParamDiscoveryPipeline (ffuf-based) ile parametre mining yapar.
    """
    url = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or ""
    if not url:
        add_result("meta", {"stage": "fuzz_param_discovery", "status": "skipped:no-url"})
        return
    try:
        from websecure.integrations.ffuf import ParamDiscoveryPipeline
        # Oturum cookie'lerini ffuf'a aktar; aksi halde kimlik-doğrulamalı
        # hedeflerde parametre keşfi anonim çalışıp auth-arkası parametreleri
        # kaçırıyordu (session alınıyor ama discover'a HİÇ geçilmiyordu — kopuk).
        session = getattr(ctx, "session", None)
        cookie_str = ""
        _cookies = getattr(session, "cookies", None)
        if _cookies:
            try:
                cookie_str = "; ".join(f"{c.name}={c.value}" for c in _cookies)
            except Exception as _ck_exc:
                _logger.debug("[phases] cookie serialize failed: %r", _ck_exc)
        pipeline = ParamDiscoveryPipeline()
        result = pipeline.discover(url, method="GET", cookie=cookie_str)
        if result and result.params:
            add_result("discovery", {
                "url": url,
                "params_found": result.params,
                "total": len(result.params),
                "source": "ParamDiscoveryPipeline",
            })
            # Inject discovered params into ctx for downstream scanners
            existing = getattr(ctx, "discovered_params", []) or []
            ctx.discovered_params = list(dict.fromkeys(existing + result.params))
            _logger.info(
                "[phases] ParamDiscoveryPipeline: %d params discovered at %s",
                len(result.params), url,
            )
        else:
            add_result("meta", {"stage": "fuzz_param_discovery", "status": "no_params_found"})
    except Exception as exc:
        _logger.debug("[phases] ParamDiscoveryPipeline error: %r", exc)
        add_result("meta", {"stage": "fuzz_param_discovery", "status": "delegated_to_main_loop"})

def run_authorization_matrix(ctx) -> None:
    """
    Yetkilendirme matrisi (IDOR/PrivEsc) testi.
    scanners.auth modülünü kullanır.
    """
    mod = _opt_import("websecure.scanners.auth_scanners")
    if not mod:
        add_result("auth_matrix", {"status": "skipped", "reason": "Module not found"})
        return

    # run(session, base_url, users=[...]) imzasına uyum sağla
    run_fn = getattr(mod, "run", None)
    if not callable(run_fn):
        add_result("auth_matrix", {"status": "skipped", "reason": "run() function missing"})
        return

    # Config'den kullanıcıları al
    cfg = getattr(ctx, "config", {}) or {}
    auth_cfg = cfg.get("auth", {}) or {}
    if not auth_cfg.get("matrix_enabled", True):
        return

    users = auth_cfg.get("users", []) # [{"user": "admin", "pass": "123"}, ...]
    
    _logger.info("Launching Authorization Matrix Scan...")
    
    # Session ve URL
    sess = getattr(ctx, "session", None) or hardened_session()
    url = getattr(ctx, "base_url", "")
    
    try:
        # Modülün run fonksiyonunu çağır.
        # BUG FIX ("run() missing 1 required positional argument: 'target'"):
        # auth_scanners.run imzası (target, session, results, debug) — ilk ZORUNLU
        # param 'target'. Eski kod yalnız url/base_url veriyordu, _filter_kwargs
        # 'target'ı eşleştiremeyip düşürünce çağrı patlıyordu. 'target' anahtarını
        # ekle (url/base_url da uyumlu imzalar için kalsın).
        kw = _filter_kwargs(run_fn, {
            "target": url, "url": url, "base_url": url,
            "session": sess, "config": cfg, "users": users,
        })
        findings = run_fn(**kw)
        
        if findings:
            for f in findings:
                add_result("auth_matrix", f)
        add_result("meta", {"stage": "auth_matrix", "findings": len(findings) if findings else 0})

    except Exception as e:
        _logger.error(f"Auth Matrix Error: {e}")
        add_result("errors", {"stage": "auth_matrix", "error": str(e)})


def run_business_logic_races(ctx) -> None:
    """
    Business Logic Race Condition testlerini çalıştırır.
    websecure.core.bl_concurrency modülünü kullanır.
    """
    from websecure.core.bl_concurrency import run_race_conditions

    sess = getattr(ctx, "session", None) or hardened_session()
    url = getattr(ctx, "base_url", "")
    cfg = getattr(ctx, "config", {}) or {}
    results_bucket = getattr(ctx, "results", {}) or {}
    debug = bool(getattr(ctx, "debug", False))

    if not _get_config(ctx, "business_logic.enabled", True):
        return

    _logger.info("Launching Business Logic Race Conditions Scan...")
    
    # Raporlama callback
    def _cb(evt, data):
        if debug:
            _logger.debug(f"[Race] {evt}: {data}")

    try:
        stats = run_race_conditions(sess, url, cfg, results_bucket, debug=debug, event_cb=_cb)
        _logger.info(f"Race Scan Finished: {stats}")
    except Exception as e:
        _logger.error(f"Race Scan Failed: {e}")
        add_result("errors", {"stage": "races", "error": str(e)})
