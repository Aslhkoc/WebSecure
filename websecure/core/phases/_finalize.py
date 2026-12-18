"""Sonlandırma fazları: raporlama/entegrasyon, OAST doğrulama, fuzz+param, yetki matrisi, yarış koşulları.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import re
from typing import Dict
from typing import List
from typing import Optional
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.core.phases._common import (
    _get_config,
    _logger,
)


def _publish_swallowed_errors(results: Dict) -> None:
    """Taramada geniş except'te yutulan kod hatalarını rapora işle.

    Kayıtlar ``results["errors"]``'a ``type="internal_error"`` olarak eklenir →
    raporun "Tarama Faz Hataları" bölümünde görünür. Rapor bu fonksiyonla aynı
    ``results`` sözlüğünden üretildiği için doğrudan oraya yazılır; aynı kayıt
    ikinci raporlama çağrısında tekrar eklenmez (WATCH.publish yayımlananı hatırlar).
    """
    if not isinstance(results, dict):
        return
    try:
        from websecure.core.swallow_watch import WATCH
        errors = results.setdefault("errors", [])
        if isinstance(errors, list):
            WATCH.publish(lambda _bucket, item: errors.append(item))
    except Exception as exc:  # noqa: BLE001 — sayaç raporlamayı asla engellemez
        _logger.debug("[finalize] yutulan-hata sayacı rapora işlenemedi: %r", exc)


def run_reporting_and_integration(ctx) -> None:
    from websecure.core.reporting import perform_reporting
    from websecure.core.reporting._pipeline import apply_report_secret_policy

    results = getattr(ctx, "results", {}) or {}
    cfg = getattr(ctx, "config", {}) or {}
    session = getattr(ctx, "session", None)

    _publish_swallowed_errors(results)
    _logger.info("Generating Final Reports...")
    perform_reporting(session, cfg, results)

    # Always-on SARIF + JUnit — CI/CD pipeline'ı için yapılandırmadan bağımsız üret
    _rep_cfg = (cfg.get("reporting") or {}) if isinstance(cfg, dict) else {}
    _formats = list(_rep_cfg.get("formats") or [])
    try:
        from websecure.core import paths as _ws_paths
        _default_out = str(_ws_paths.output_dir()) if _ws_paths.is_frozen() else "output"
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._finalize.run_reporting_and_integration", _swallowed)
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
            # Takım adı istenen-format yoluyla AYNI kaynaktan (reporting.junit.suite_name);
            # eskiden bu her-zaman-açık yol config'i yok sayıp sabit adı yazıyordu.
            _suite = str((_rep_cfg.get("junit") or {}).get("suite_name") or "WebSecure")
            _export_junit(apply_report_secret_policy(cfg, {"findings": _all_findings2}), _junit_path,
                          suite_name=_suite)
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


def _interactsh_session(cfg: dict) -> tuple[str, str]:
    """interactsh-client oturumu: (kayıtlı alan, etkileşim JSONL dosyası).

    Tek kaynak ``startup.ensure_interactsh``'tir (protokolü ikili konuşur). Biri
    eksikse ("", "") → OOB kanalı yok."""
    oast_cfg = (cfg or {}).get("oast", {}) or {}
    if not oast_cfg.get("enabled", False):
        return "", ""
    out = str((oast_cfg.get("interactsh", {}) or {}).get("output_file") or "")
    domain = str(oast_cfg.get("dns_domain") or oast_cfg.get("root_domain") or "").strip(".")
    return (domain, out) if (domain and out) else ("", "")


def _setup_oast_domain(ctx) -> Optional[str]:
    """SSRF/XXE taramasından önce canlı OOB alanını ``ctx.oast_domain``'e yazar ve
    yük yükleyicisinin ``{{OOB}}`` token'ını ona çözer.

    Eskiden sunucuya kendi başına kayıt deniyordu ama protokol yanlıştı (boş
    public-key, 9 karakterli correlation-id) → hep None dönüyordu; SSRF/XXE canlı
    alan almıyordu. Artık interactsh-client oturumunun alanı kullanılır."""
    domain, _out = _interactsh_session(getattr(ctx, "config", {}) or {})
    if not domain:
        return None
    ctx.oast_domain = domain
    try:
        from websecure.core.payloads import set_active_oob_domain
        set_active_oob_domain(domain)
    except Exception as _oe:
        _logger.debug(f"[OAST] set_active_oob_domain atlandı: {_oe!r}")
    _logger.info(f"[OAST] OOB alanı: {domain}")
    return domain


# DNS çözümlemesi uygulamanın kendisinden değil ara katmandan (WAF, log/analiz
# hattı, güvenlik tarayıcısı) da gelebilir → tek başına kör SSRF/RCE kanıtı değil.
_OAST_STRONG_PROTOCOLS = frozenset({"http", "https", "smtp", "ldap", "smb", "ftp"})


# crlf_injection.MAIL_INJECTION_LOCALPART ile aynı önek: "<önek>-<alan>@<oast>".
_MAIL_HDR_RX = re.compile(r"ws-mailhdr(?:-([a-z0-9]+))?@", re.I)


def _registered_finding(event: dict, proto_l: str, remote: str, uniq: str) -> Optional[dict]:
    """Etkileşim, bir tarayıcının kaydettiği jetona aitse bulguyu o kaydın adıyla
    (tür / uç / parametre / yük) üret; değilse None (genel OOB bulgusu)."""
    try:
        from websecure.core.oast import match_oast_token, registered_oob_tokens
        reg = registered_oob_tokens()
        tok = match_oast_token(event, reg.keys()) if reg else None
    except Exception as exc:  # noqa: BLE001 — kayıt okunamazsa genel bulguya düş
        _logger.debug(f"[OAST] jeton kaydı okunamadı: {exc!r}")
        return None
    if not tok:
        return None
    meta = reg[tok]
    strong = proto_l in _OAST_STRONG_PROTOCOLS
    sev = meta.get("severity_strong", "Critical") if strong else meta.get("severity_dns", "High")
    return {
        "type": str(meta.get("type") or "OAST/OOB Interaction"),
        "severity": sev, "confidence": "high", "verified": True,
        "url": meta.get("url", ""), "param": meta.get("param", ""),
        "payload": meta.get("payload", ""),
        "location": uniq,
        "message": (f"{meta.get('type')}: '{meta.get('param', '?')}' ile gönderilen yük hedefin "
                    f"dışarıya {proto_l.upper()} isteği yapmasına yol açtı (kaynak: {remote}, "
                    f"jeton {tok})."),
        "evidence": {"interactsh_event": event, "token": tok},
        "source": "interactsh",
        "tags": ["oast", "oob", proto_l] + list(meta.get("tags") or []),
    }


def _oast_finding(event: dict) -> dict:
    proto_l = str(event.get("protocol") or event.get("type") or "dns").lower()
    proto = proto_l.upper()
    remote = event.get("remote-address") or event.get("remote_address") or "?"
    uniq = event.get("full-id") or event.get("unique-id") or ""
    named = _registered_finding(event, proto_l, str(remote), str(uniq))
    if named is not None:
        return named
    strong = proto_l in _OAST_STRONG_PROTOCOLS
    mail_hdr = _MAIL_HDR_RX.search(str(event.get("raw-request") or event.get("raw") or ""))
    if proto_l == "smtp" and mail_hdr:
        field = mail_hdr.group(1) or "?"
        return {
            "type": "Email Header Injection (SMTP OOB)",
            "severity": "High", "confidence": "high", "verified": True,
            "location": uniq,
            "param": field,
            "message": (f"'{field}' form alanına enjekte edilen 'Bcc:' satırı ayrı e-posta "
                        f"başlığı oldu: sunucu iletiyi bizim OAST adresimize de gönderdi "
                        f"(kaynak MTA: {remote}). Saldırgan siteden istediği alıcıya "
                        "e-posta yollatabilir (spam/oltalama aktarımı)."),
            "evidence": {"interactsh_event": event},
            "source": "interactsh",
            "tags": ["oast", "oob", "smtp", "email_header_injection"],
        }
    msg = (f"Out-of-band {proto} callback alındı (kaynak: {remote}) — kör SSRF/RCE/XXE onayı"
           if strong else
           f"Out-of-band {proto} sorgusu alındı (kaynak: {remote}) — çözümleme ara katmandan "
           "(WAF/log hattı) da gelebilir; uygulamanın isteği olduğunu elle doğrulayın")
    return {
        "type": f"OAST/OOB Interaction ({proto})",
        "severity": "High" if strong else "Medium",
        "confidence": "high" if strong else "medium",
        "verified": strong,
        "location": uniq,   # benzersiz id → farklı etkileşimler dedup'ta korunur
        "message": msg,
        "evidence": {"interactsh_event": event},
        "source": "interactsh",
        "tags": ["oast", "oob", proto_l],
    }


def run_oast_verification(ctx) -> None:
    """Geç gelen geri çağrılar için bekler, sonra interactsh-client oturumunun TÜM
    etkileşimlerini "oast" kovasına yazar.

    Dosya yalnız bizim oturumumuza (correlation-id) ait etkileşimleri içerir → her
    kayıt, enjekte ettiğimiz bir yükün tetiklediği OOB etkileşimidir. Eskiden kendi
    başına bozuk protokolle kayıt deniyordu → hiç callback alınamadı."""
    cfg = getattr(ctx, "config", {}) or {}
    oast_cfg = cfg.get("oast", {}) or {}
    if not oast_cfg.get("enabled", False):
        add_result("meta", {"stage": "oast", "status": "disabled"})
        return
    domain, out = _interactsh_session(cfg)
    if not domain:
        add_result("meta", {"stage": "oast", "status": "no_interactsh_session"})
        _logger.warning("[OAST] interactsh-client oturumu yok — OOB geri çağrı doğrulaması atlandı.")
        return

    import time as _time
    from websecure.core.oast import read_interactsh_events

    wait_seconds = float(oast_cfg.get("wait_seconds", 45))
    _logger.info(f"[OAST] Geç geri çağrılar için {wait_seconds:.0f}s bekleniyor ({domain})...")
    _time.sleep(max(0.0, wait_seconds))

    events = read_interactsh_events(out)
    seen: set = set()
    # Kayıtlı (adlandırılmış) bulgular aynı enjeksiyon noktası için TEK bulgu: Log4Shell
    # başlığı her uca gönderildiğinden aynı açık (User-Agent loglanıyor) uç başına ayrı
    # bulgu olurdu → diğer uçlar kanıta eklenir.
    named: Dict[tuple, dict] = {}
    for ev in events:
        key = (ev.get("unique-id") or ev.get("full-id"), ev.get("protocol"), ev.get("timestamp"))
        if key in seen:
            continue
        seen.add(key)
        finding = _oast_finding(ev)
        if "token" not in (finding.get("evidence") or {}):
            add_result("oast", finding)
            continue
        nkey = (finding["type"], finding.get("param"))
        prev = named.get(nkey)
        if prev is None:
            named[nkey] = finding
            continue
        also = prev["evidence"].setdefault("also_urls", [])
        if finding.get("url") and finding["url"] != prev.get("url") and finding["url"] not in also:
            also.append(finding["url"])
        if prev["severity"] != "Critical" and finding["severity"] == "Critical":
            prev.update(severity="Critical", message=finding["message"])
    for finding in named.values():
        add_result("oast", finding)

    add_result("meta", {"stage": "oast", "status": "ok", "callbacks_received": len(seen)})
    # Jeton kaydı bu taramanındı; sonraki hedefin taramasına taşınmasın (bellek + yanlış ad).
    from websecure.core.oast import clear_oob_registry
    clear_oob_registry()
    _logger.info(f"[OAST] Tamamlandı. Toplam {len(seen)} geri çağrı.")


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
