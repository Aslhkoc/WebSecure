# Bismillahirrahmanirrahim
from __future__ import annotations
import sys
import pathlib

# [CRITICAL] Path patching MUST happen before local imports
# This ensures running from 'websecure/' subdirectory works in PyCharm/CLI
_p = pathlib.Path(__file__).resolve()
_pkg_root = str(_p.parent.parent)
if _pkg_root not in sys.path:
    sys.path.insert(0, _pkg_root)

from websecure import __version__
from websecure.core.http import verify_for_phase
import inspect
from websecure.core.auth_flow import (
    run_auto_signup, run_device_code_flow, smart_login,
    run_auth_flow, install_auth_retry_adapter,
)
import argparse
import json
import time


from websecure.core.phases import build_plan, run_plan_if_needed
from websecure.core.utils.helpers import as_int
from websecure.core.reporting import verify_and_score

# Plan B — Nessus-style response behaviour analysis components
from websecure.core.tech_fingerprint import TechFingerprinter as _TechFingerprinter
from websecure.core.tech_inventory import (
    inventory_from_results as _inventory_from_results,
)
from websecure.core.cve_matcher import build_matcher as _build_cve_matcher
from websecure.core.endpoint_prioritizer import EndpointPrioritizer as _EndpointPrioritizer
from websecure.core.evidence_chain import EvidenceChainBuilder as _EvidenceChainBuilder
_PLAN_B_AVAILABLE = True


import logging as _logging

# Startup dependency helpers — implementation lives in core/startup.py
from websecure.core.startup import (
    ensure_playwright_chromium as _ensure_playwright_chromium,
    ensure_curl_cffi as _ensure_curl_cffi,
    ensure_nuclei as _ensure_nuclei,
    ensure_interactsh as _ensure_interactsh,
)


import sys as _sys
import os as _os

_logger = _logging.getLogger(__name__)

import requests

# [WS3-ANCHOR] New Module Imports
if not globals().get("__package__"):
    _pkg_dir = _os.path.dirname(_os.path.abspath(__file__))
    _parent = _os.path.dirname(_pkg_dir)
    if _parent not in _sys.path:
        _sys.path.insert(0, _parent)
    __package__ = "websecure"
# _load_config kaldırıldı — load_config (core/utils) kullanılıyor


# FAZ-EK: URL normalizasyon -> core/url_utils.py'e taşındı
# noinspection PyProtectedMember
from websecure.core.url_utils import _detect_final_url_and_scheme_robust


def _session_priming(session, base_url, cfg):
    # Kimliksiz mod priming kapalıysa geç
    if not (((cfg or {}).get("kimliksiz_mod") or {}).get("priming") or {}).get("enabled"):
        return

    url = (base_url or "").strip() or "http://localhost"

    u = url if "://" in url else ("http://" + url)

    # Priming EN İYİ-ÇABA bir optimizasyondur: hedefin CSRF token'ını önceden
    # yakalamak içindir. Hedef erişilemezse (Tor yavaş/timeout, DNS, bağlantı
    # reddi, hedefin Tor exit node'larını engellemesi) TÜM taramayı çökertmemeli.
    # Tor üzerinden gecikme yüksek olduğundan timeout'u genişlet.
    _proxies = getattr(session, "proxies", {}) or {}
    _via_tor = "socks" in str(_proxies.get("https") or _proxies.get("http") or "").lower()
    _timeout = 30 if _via_tor else 8

    # Doğrulama kararı merkezî verify_for_phase() ile verilir.
    try:
        r = session.get(u, timeout=_timeout, allow_redirects=True,
                        verify=verify_for_phase(cfg, 'egress', u))
    except Exception as exc:
        _logger.warning(
            f"[Priming] Hedef ön-istek başarısız ({type(exc).__name__}: "
            f"{str(exc)[:140]}) — atlanıyor, tarama devam ediyor."
        )
        if _via_tor:
            _logger.warning(
                "[Priming] İpucu: Tor aktif. Hedef Tor exit node'larını engelliyor "
                "veya çok yavaş olabilir. Tor'suz deneyin ya da timeout'u artırın."
            )
        return

    hdr_token = r.headers.get("x-csrf-token") or r.headers.get("x-xsrf-token")
    if hdr_token:
        session.headers.update({"X-CSRF-Token": hdr_token})


def _target_reachability_gate(session, base_url, cfg, results) -> bool:
    """
    Hızlı HEDEF erişilebilirlik kapısı — fail-fast.

    `_egress_health_check` yalnız BİZİM çıkışımızın (api.ipify vb. IP-echo uçları)
    çalıştığını doğrular; HEDEFE hiç dokunmaz. Hedef tamamen erişilemezse (host
    kapalı, port filtreli/kapalı, DNS yok) tarama yine de başlıyor ve HER endpoint
    için bağlantı timeout'una giriyordu. Devre kesici (circuit_breaker) varsayılan
    `no_timeout`/Tor "tolerant" modunda 30 ARDIŞIK hata ister; istek başına ~90sn
    retry × 30 ≈ ~45 dakikalık BOŞ öğütme. Bu kapı, çıkış sağlıklıyken hedef birkaç
    HIZLI denemede yanıt vermezse taramayı ERKENDEN durdurur.

    Dönüş: True → devam et, False → taramayı iptal et.
    """
    url = (base_url or "").strip()
    if not url:
        return True  # hedef yoksa kontrol edemeyiz → eski davranış (devam)
    u = url if "://" in url else ("http://" + url)

    _proxies = getattr(session, "proxies", {}) or {}
    _via_tor = "socks" in str(_proxies.get("https") or _proxies.get("http") or "").lower()

    # Çıkışımız sağlıklı mı? (en az bir IP-echo ucu 'code' döndürdüyse internet VAR)
    egress_ok = any(
        isinstance(o, dict) and o.get("code")
        for o in ((results.get("egress_health") or {}).get("observations") or [])
    )

    # Tor: gecikme + exit-node engellemesi rutindir → daha çok deneme, uzun timeout.
    attempts = 4 if _via_tor else 3
    timeout = 25 if _via_tor else 6

    # Probe SIRASINDA retry çarpanını KAPAT: aksi halde her deneme 5× urllib3 retry
    # yapar (kapının kendisi dakikalarca sürer). Tek-thread startup'ta (fazlar henüz
    # başlamadı) adapter.max_retries'i geçici sıfırla, finally'de GERİ YÜKLE.
    try:
        from urllib3.util.retry import Retry as _Retry  # noqa: PLC0415
        _no_retry = _Retry(total=0, connect=0, read=0, redirect=0, status=0)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._target_reachability_gate", _swallowed)
        _no_retry = 0
    _saved = []
    for _scheme in ("http://", "https://"):
        try:
            _ad = session.get_adapter(_scheme)
            _saved.append((_ad, _ad.max_retries))
            _ad.max_retries = _no_retry
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "main._target_reachability_gate", _swallowed)

    alive = False
    last_err = ""
    try:
        for _ in range(attempts):
            try:
                r = session.get(u, timeout=timeout, allow_redirects=True,
                                verify=verify_for_phase(cfg, 'egress', u))
                # HERHANGİ bir HTTP yanıtı (4xx/5xx dâhil) host'un AYAKTA olduğunu
                # gösterir → kapı geçilir.
                if getattr(r, "status_code", None) is not None:
                    alive = True
                    break
            except Exception as exc:
                _logger.debug("%s yutuldu: %r", "main._target_reachability_gate", exc)
                last_err = f"{type(exc).__name__}: {str(exc)[:120]}"
    finally:
        for _ad, _orig in _saved:
            try:
                _ad.max_retries = _orig
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "main._target_reachability_gate", _swallowed)

    if alive:
        return True

    # --- Hedef erişilemez: kullanıcıyı NET bilgilendir ---
    from urllib.parse import urlparse as _urlparse  # noqa: PLC0415
    _hostport = (_urlparse(u).netloc or u)

    print("\n" + "=" * 60)
    print("  [!] HEDEF ERISILEMIYOR")
    print(f"      {_hostport} -> {attempts} denemede yanit vermedi.")
    if last_err:
        print(f"      Son hata: {last_err}")
    if egress_ok:
        print("      Internet baglantiniz CALISIYOR (IP-echo uclari yanitladi).")
        print("      Sorun HEDEFTE: host kapali, port filtreli ya da sizi engelliyor.")
    else:
        print("      DIKKAT: cikis saglik kontrolu de basarisiz - internet/proxy sorunu olabilir.")
    if _via_tor:
        print("      Tor aktif: hedef Tor exit node'larini engelliyor olabilir ->")
        print("      Tor'suz deneyin ya da baska bir identity/exit ile tekrarlayin.")
    print("=" * 60)

    try:
        _interactive = bool(sys.stdin) and sys.stdin.isatty()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._target_reachability_gate", _swallowed)
        _interactive = False

    if _interactive:
        try:
            _ans = input(
                "  Yine de devam edilsin mi? Tum istekler timeout olur, tarama bos doner. (e/H): "
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            _ans = ""
        if _ans in ("e", "evet", "y", "yes"):
            print("  [i] Devam ediliyor (hedef erisilemez olsa da).")
            return True
        print("  [i] Tarama iptal edildi - hedef erisilemez.\n")
        return False

    # Etkileşimsiz: Tor'da exit-node engellemesi YANLIŞ-NEGATİF olabilir → uyar+devam;
    # Tor yokken hedef ölü demektir → iptal (CI'da 45 dk boş öğütmeyi önle).
    if _via_tor:
        print("  [i] Etkilesimsiz + Tor: uyari verildi, tarama DEVAM ediyor (Tor toleransi).")
        return True
    print("  [i] Etkilesimsiz: hedef erisilemez - tarama iptal edildi.\n")
    return False


from websecure.core.utils import (
    current_identity,
    load_config,
    apply_active_profile,
    setup_logging,
    setup_webdriver,
    quit_driver,
    silence_insecure_request_warnings,
    validate_url,
)
from websecure.core.phases._context import ScanContext, ScanMode
from websecure.core.reporting import (
    add_result,
    coerce_meta,
    configure_logging,
    get_bucket_results,
    is_reportable_finding,
    perform_reporting,
)


# ------------------ Yardımcılar ------------------

# ------------------ Tarama yoğunluğu (Agresif/Normal) teklifi ------------------
# FAZ-EK: Profil seçme/uygulama helpers -> core/scan_profile.py'e taşındı
# noinspection PyProtectedMember
from websecure.core.scan_profile import (
    _offer_scan_profile_and_confirm,
    _choose_mode_from_config,
)


# FAZ-EK: Proxy/session helpers + ensure_session -> core/session_factory.py'e taşındı
# noinspection PyProtectedMember
from websecure.core.session_factory import (
    ensure_session,
    _setup_session_from_config,
)


def _build_auth_ctx(session: requests.Session, cfg: dict) -> dict | None:
    """
    Config + session'dan kimlik bağlamını (headers/cookies) üretir.

    """
    config = cfg if isinstance(cfg, dict) else {}
    auth = config.get("auth")
    auth = auth if isinstance(auth, dict) else {}

    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}

    # Bearer / Token
    tok = auth.get("bearer") or auth.get("bearer_token") or auth.get("token")
    if isinstance(tok, (str, bytes)):
        token_s = tok.decode() if isinstance(tok, bytes) else tok
        if token_s.strip():
            headers["Authorization"] = f"Bearer {token_s.strip()}"

    # API key header
    api_hdr = auth.get("api_key_header")
    api_val = auth.get("api_key")
    if isinstance(api_hdr, (str, bytes)) and isinstance(api_val, (str, bytes)):
        h = api_hdr.decode() if isinstance(api_hdr, bytes) else api_hdr
        v = api_val.decode() if isinstance(api_val, bytes) else api_val
        if h.strip() and v.strip():
            headers[h.strip()] = v

    # Extra auth headers
    extra_hdrs = auth.get("headers")
    if isinstance(extra_hdrs, dict):
        for k, v in extra_hdrs.items():
            ks = str(k)
            vs = str(v)
            if ks:
                headers[ks] = vs

    # Cookies from config
    ck = auth.get("cookie") or auth.get("cookies")
    if isinstance(ck, dict):
        for k, v in ck.items():
            cookies[str(k)] = str(v)

    if isinstance(auth.get("cookie_name"), (str, bytes)) and isinstance(auth.get("cookie_value"), (str, bytes)):
        cn = auth["cookie_name"].decode() if isinstance(auth["cookie_name"], bytes) else auth["cookie_name"]
        cv = auth["cookie_value"].decode() if isinstance(auth["cookie_value"], bytes) else auth["cookie_value"]
        if cn:
            cookies[str(cn)] = str(cv)

    # Session-derived Authorization (override only if not already set)
    sess_headers = getattr(session, "headers", None)
    if isinstance(sess_headers, dict) or hasattr(sess_headers, "get"):
        auth_in_sess = sess_headers.get("Authorization") if hasattr(sess_headers,
                                                                    "get") else None  # type: ignore[func-returns-value]
        if ("Authorization" not in headers) and isinstance(auth_in_sess, (str, bytes)):
            headers["Authorization"] = auth_in_sess.decode() if isinstance(auth_in_sess, bytes) else auth_in_sess

    # Session cookies
    sess_cj = getattr(session, "cookies", None)
    if sess_cj is not None:
        get_dict = getattr(sess_cj, "get_dict", None)
        if callable(get_dict):
            for k, v in get_dict().items():
                cookies[str(k)] = str(v)

    if not headers and not cookies:
        return None
    return {"headers": headers, "cookies": cookies}


# Not: _auth_cov_note ve _public_surface_seeds kaldırıldı — ikisi de hiç çağrılmayan
# ölü yardımcılardı. (Eski _phase_rec köprü bloğu da kaldırıldı: _phase_rec main içinde
# hiç okunmuyordu ve elif dalı 'reporting' kontrol edip yanlışlıkla websecure.core.reporting'i
# import ediyordu — kopuk mantık.)


# Not: _passive_js_analyze kaldırıldı — hiç çağrılmayan ölü yardımcıydı.
# JS anahtar/secret taraması crawler.harvest_js_keys() ve passive_recon/js_analyzer
# scanner'ları tarafından yapılır.


# ------------------ Ana akış ------------------
# FAZ-EK: Egress policy helpers -> core/egress.py'e taşındı
# noinspection PyProtectedMember
from websecure.core.egress import (
    _enforce_egress_policy,
    _egress_health_check,
)


def _build_arg_parser() -> argparse.ArgumentParser:
    """CLI argüman tanımları — main()'den bağımsız, test edilebilir."""
    try:
        from websecure.cli.commands import subcommand_names
        _subs = ", ".join(sorted(subcommand_names()))
    except Exception as _swallowed:  # noqa: BLE001 — yardım metni opsiyonel
        _logger.debug("%s yutuldu: %r", "main._build_arg_parser", _swallowed)
        _subs = ""
    p = argparse.ArgumentParser(
        description="WebSecure hedef seçimi",
        epilog=(f"Alt komutlar: {_subs}  (ör. 'websecure diff eski.json yeni.json', "
                f"'websecure serve', 'websecure plugin list'; ayrıntı: '<komut> --help')"
                if _subs else None))
    p.add_argument("--version", "-V", action="version", version=f"WebSecure {__version__}")
    p.add_argument("--waf", action="store_true", help="WAF bypass modunu etkinleştir")
    p.add_argument("--target", "-t", help="Hedef domain veya URL")
    p.add_argument("--attack", action="store_true", help="Offensive D-fazını etkinleştir (güvenli mod)")
    p.add_argument("--attack-unsafe", action="store_true",
                   help="Offensive fazı güvenli olmayan modda çalıştır (dikkat!)")
    p.add_argument("--verify-only", action="store_true", help="Yalnız bulguları doğrula & skorla")
    p.add_argument("--oast-domain", help="OAST için kök domain (DNS tabanlı callback)")
    p.add_argument("--oast-url", help="OAST HTTP callback tabanı (örn. https://oast.example)")
    p.add_argument("--dry-run", action="store_true",
                   help="Etkileşimli soruları atla ve sadece yapılandırmayı doğrula")
    p.add_argument("--batch", action="store_true",
                   help="Etkileşimli soruları atla ve varsayılanlarla devam et (Non-interactive)")
    p.add_argument("--profile",
                   help="Tarama profili: aggressive, stealth, cicd, bug_bounty, "
                        "compliance, api_only, authenticated (+ YAML özel profiller)")
    p.add_argument("--debug", action="store_true",
                   help="Detaylı hata ayıklama çıktılarını (DEBUG logs) göster")
    p.add_argument("--monitor", action="store_true",
                   help="Terminale EK olarak masaüstü canlı izleme penceresi aç "
                        "(arka planda akan kod, önde fazlar/denenen payload'lar/bulgular)")
    p.add_argument("--wizard", action="store_true", help="Kurulum sihirbazını çalıştır")
    return p


# --- Phase helper functions (extracted from main()) --------------------------

def _print_banner() -> None:
    """Print the WebSecure ASCII art startup banner."""
    print("=== Bu program Zemheri tarafından web sitesi ve web uygulamaları zaafiyet keşfi için oluşturuldu ===\n")
    print(r"""
  ______  ______  __  __   _____  ______   _____
 |___  / |  ____||  \/  | / ____||  ____| / ____|
O====|_______________________________________________________>  1   1 0
  / /__  | |____ | |  | | ____) || |____ | |____               0 0 1 1
 /_____| |______||_|  |_||_____/ |______| \_____|               011 0 0
                                                               0 1 1
                                                                1 0
                                                                 1
    """)
    print("[!] UYARI / ETHICS: Bu aracı yalnızca yazılı izinli ortamlarda ve yasal çerçevede kullanın.")
    print("    Tarama, hedef sistemlerde kayıt bırakabilir. Gizlilik/uyumluluk ve hız sınırlarını gözetin.")
    print("")


def _startup_phase(cfg: dict) -> None:
    """
    Run all pre-scan startup tasks:
      - profile resolution and logging config
      - dependency checks (playwright, curl_cffi, nuclei, interactsh, OAST poller)
      - optional interactive tool manager prompts
      - profile-based Tor rotation init
    """
    # Resolve scan profile
    _profiles = (cfg.get("settings") or {}).get("profiles") or {}
    _active = (cfg.get("settings") or {}).get("scan_profile") or "stealth"
    cfg.setdefault("_resolved_profile", _profiles.get(_active, {}))
    configure_logging(level=str(((cfg or {}).get("settings") or {}).get("logging", {}).get("level", "INFO")))

    # HTTP politika + CAPTCHA config'ini config.json'dan HTTP katmanına uygula.
    # ÖNEMLİ: Bu iki fonksiyon tanımlıydı ama HİÇBİR YERDEN ÇAĞRILMIYORDU —
    # bu yüzden config.http.identity_pools (UA/Accept-Language rotasyonu),
    # http.rate_limit, http.idempotent_first, http.phase_profiles ve
    # settings.captcha ayarları okunmuyordu. Artık startup'ta uygulanıyor.
    try:
        from websecure.core.http import (
            install_http_phase_policies as _ihpp,
            install_captcha_config as _icc,
        )
        _ihpp(cfg)
        _icc(cfg)
    except Exception as _httpcfg_e:
        _logger.debug(f"[startup] HTTP policy/captcha install başarısız: {_httpcfg_e!r}")

    # Dependency checks
    _ensure_playwright_chromium()
    _ensure_curl_cffi()
    _ensure_nuclei(cfg)

    # Interactive tool manager (skipped in --dry-run / --batch / --help)
    is_dry_run_pre = "--dry-run" in sys.argv
    is_wizard = "--wizard" in sys.argv
    if is_wizard:
        try:
            from websecure.cli.wizard import run_wizard  # noqa: PLC0415
            from websecure.core.utils.config import deep_merge  # noqa: PLC0415
            _answers = run_wizard()
            if not _answers:
                sys.exit(0)
            # Kaydedilen cevaplar bu çalışmada da geçerli olsun (cfg yerinde güncellenir).
            cfg.update(deep_merge(cfg, _answers))
        except ImportError:
            print("[!] Wizard module not found.")
            sys.exit(1)

    is_batch_pre = "--batch" in sys.argv
    if "--help" not in sys.argv and "-h" not in sys.argv and not is_dry_run_pre and not is_batch_pre:
        from websecure.core.tool_manager import ToolManager  # noqa: PLC0415
        tm = ToolManager(cfg)
        tool_choices = tm.ask_user_interactive()
        if tool_choices.get("sqlmap"):
            tm.prepare_sqlmap()
        if "ffuf" in tool_choices:
            cfg.setdefault("offensive", {}).setdefault("ffuf", {})["enabled"] = tool_choices["ffuf"]
        if "feroxbuster" in tool_choices:
            cfg.setdefault("offensive", {}).setdefault("feroxbuster", {})["enabled"] = tool_choices["feroxbuster"]
        if "nmap" in tool_choices:
            cfg.setdefault("nmap", {})["enabled"] = tool_choices["nmap"]
        import atexit  # noqa: PLC0415
        atexit.register(tm.stop_all)

    silence_insecure_request_warnings()


def _start_oast(cfg: dict) -> None:
    """OAST / interactsh oturumunu başlat — Tor/proxy kurulduktan SONRA çağrılır.

    Eskiden açılış aşamasında (Tor seçilmeden önce) başlıyordu → Tor seçilse bile
    interactsh-client ortak OAST sunucusuna GERÇEK IP ile kayıt oluyordu. Artık Tor
    açıksa ikili HTTP(S)_PROXY ile Tor'dan geçer (startup.ensure_interactsh)."""
    print("\n" + "=" * 60)
    print("  [*] OAST / interactsh kurulumu kontrol ediliyor...")
    _ensure_interactsh(cfg)
    _oast_cfg2 = cfg.get("oast", {}) or {}
    _ic2 = _oast_cfg2.get("interactsh", {}) or {}
    if (_oast_cfg2.get("enabled") and _ic2.get("enabled")
            and _ic2.get("token") and "BURAYA" not in _ic2.get("token", "")):
        print("  [+] OAST / interactsh aktif.")
        try:
            from websecure.core.oast import start_global_oast_poller, stop_global_oast_poller
            import atexit as _atexit_oast
            start_global_oast_poller(cfg)
            print("  [+] OAST global poller baslatildi (arka plan dogrulama aktif).")
            _atexit_oast.register(stop_global_oast_poller)
        except Exception as _oast_ex:
            print(f"  [!] OAST poller baslanamadi: {_oast_ex}")
    else:
        print("  [i] OAST kullanilamiyor — SSRF/XXE/blind bulgular DOGRULANMADAN raporlanir.")
        print("      Etkinlestirmek icin: config'de oast.interactsh.server + .token doldurun")
        print("      ya da agdan oast.pro/interact.sh erisimini acin.")
    print("=" * 60 + "\n")


def _setup_tor_control(cfg: dict) -> None:
    """Tor çıkışının kontrol portunu kur: WAF ban'ında IP değiştirmek için.

    Tor sihirbazı (setup_tor) ve profil seçiminden SONRA çağrılır — çıkış kararı
    ancak o zaman bellidir. Eskiden _startup_phase'te, hiçbir profilde olmayan
    ``tor_control_port`` anahtarıyla kuruluyordu → circlecoffee'de 5029 ban'a
    rağmen 0 rotasyon. Kontrol portu kapalıysa tarama sürer, yalnız uyarılır."""
    try:
        from websecure.core.waf_bypass import setup_tor_control, tor_control_port_for  # noqa: PLC0415
        ok = setup_tor_control(cfg)
    except Exception as _e:  # noqa: BLE001 — Tor kontrolü taramayı asla durdurmaz
        _logger.debug("[main] Tor kontrol kurulumu: %r", _e)
        return
    if ok is None:
        return
    port = tor_control_port_for(cfg)
    if ok:
        print(f"[+] Tor kontrol portu {port}: WAF engelinde çıkış IP'si yenilenecek.")
    else:
        print(f"[!] Tor kontrol portuna ({port}) bağlanılamadı/doğrulanamadı — "
              "engel gelirse IP değiştirilemez. (Tor Browser açık mı? "
              "Parola gerekiyorsa config proxy.tor_control.password)")


def _apply_cli_args(cfg: dict, args) -> None:
    """Apply parsed CLI flags to the config dict (headless, attack mode, OAST, etc.)."""
    # Masaüstü izleme penceresi (live_monitor.monitor_window_requested okur)
    if getattr(args, "monitor", False):
        _os.environ["WEBSECURE_MONITOR_WINDOW"] = "1"
    # Offensive mode
    off = cfg.setdefault("offensive", {}) if isinstance(cfg, dict) else {}
    if args.attack or args.attack_unsafe or off.get("enabled") is True:
        off["enabled"] = True
        off.setdefault("safe", True)
        if args.attack_unsafe:
            off["safe"] = False
    if args.verify_only:
        off["enabled"] = True
        off["verify"] = {"enabled": True}

    # OAST overrides
    if args.oast_domain or args.oast_url:
        oast = cfg.setdefault("oast", {})
        if args.oast_domain:
            oast["dns_domain"] = args.oast_domain
        if args.oast_url:
            oast["http_base"] = args.oast_url

    # Misc flags
    if args.waf:
        cfg.setdefault("waf", {})["enabled"] = True


def _resolve_target_url(cfg: dict, args) -> tuple[str, str]:
    """
    Prompt for or read the target URL from args, then validate and normalise it.
    Returns (canonical_url, scheme).
    """
    if args.target:
        raw_input_url = args.target.strip()
    else:
        try:
            raw_input_url = input("Hedef (domain veya URL) gir: ").strip()
        except EOFError:
            raw_input_url = ""
        raw_input_url = (raw_input_url if isinstance(raw_input_url, str) else "").strip() or str(
            cfg.get("base_url") or "")

    temp_session = ensure_session({})
    temp_session.verify = True

    final_url, scheme = _detect_final_url_and_scheme_robust(raw_input_url, timeout_s=6.0)
    if final_url:
        ok, valid_url, scheme_checked = validate_url(final_url)
    else:
        ok, valid_url, scheme_checked = (False, None, None)

    if ok and valid_url:
        url = valid_url
        scheme = scheme_checked or scheme or "https"
    elif final_url:
        print("[WARN] validate_url başarısız; normalize edilmiş URL ile devam ediliyor.")
        url = final_url
        scheme = scheme or "https"
    else:
        print(f"[HATA] URL çözümlenemedi; http ile devam deneniyor. Girdi: {raw_input_url!r}")
        host = (raw_input_url or "").strip()
        if "://" not in host and host:
            url = "http://" + host
        else:
            url = host or "http://localhost"
        scheme = ("http" if url.lower().startswith("http://") else
                  "https" if url.lower().startswith("https://") else
                  (url.split(":", 1)[0].lower() if ":" in url else "http"))

    _close = getattr(temp_session, "close", None)
    if callable(_close):
        _close()

    print(f"[URL] Kanonik erişim: {url}  (Mod: {scheme.upper()})")
    return url, scheme


def _select_profile(cfg: dict, args) -> tuple[str, dict]:
    """
    Interactively (or automatically) choose and apply the scan profile.
    Returns (profile_name, updated_cfg).
    """
    if not args.dry_run and not args.batch and not args.profile:
        profile, cfg = _offer_scan_profile_and_confirm(cfg)
    else:
        profile = args.profile or (cfg.get("settings") or {}).get("scan_profile") or "aggressive"
        # Tüm yerleşik profiller (aggressive, stealth, cicd, bug_bounty, compliance,
        # api_only, authenticated) + YAML özel profiller komut satırından da seçilebilmeli.
        # Önceki kod yalnız 'stealth'i tanıyıp diğer 5 profili SESSİZCE 'aggressive'e
        # düşürüyordu (README/interaktif menü 7 profil sunarken CLI 2 profil işliyordu).
        # apply_profile_by_name ProfileRegistry'ye köprüdür ve tüm profilleri uygular;
        # bilinmeyen adda güvenli stealth/aggressive fallback yapar.
        from websecure.core.scan_profile import apply_profile_by_name  # noqa: PLC0415
        try:
            from websecure.core.profiles import get_registry as _get_reg  # noqa: PLC0415
            from websecure.core.profiles import normalize_profile_name as _norm_prof  # noqa: PLC0415
            _valid_profiles = set(_get_reg().list())
            profile = _norm_prof(profile)  # 'bugbounty'/'api-only'/'default' → kayıtlı ad
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "main._select_profile", _swallowed)
            _valid_profiles = {"aggressive", "stealth"}
        if profile not in _valid_profiles:
            print(f"[!] Bilinmeyen profil '{profile}'. Geçerli profiller: "
                  f"{', '.join(sorted(_valid_profiles))}. 'aggressive' kullanılıyor.")
            profile = "aggressive"
        cfg = apply_profile_by_name(profile, cfg)
        cfg = apply_active_profile(cfg)
        if args.dry_run:
            print(f"[Dry-Run] Profil uygulandı: {profile}.")
        elif args.batch:
            print(f"[Batch] Profil otomatik uygulandı: {profile}")

    # Attack mode forces aggressive profile
    if args.attack or args.attack_unsafe:
        if profile not in ("aggressive", "deep"):
            print(f"[WARN] Saldırı modu seçildi ancak profil ‘{profile}’. ‘AGGRESSIVE’ olarak zorlanıyor.")
        profile = "aggressive"
        from websecure.core.scan_profile import apply_profile_by_name  # noqa: PLC0415
        cfg = apply_profile_by_name("aggressive", cfg)
        cfg = apply_active_profile(cfg)

    return profile, cfg


# --- Slim main entry point ----------------------------------------------------

def main() -> None:
    """
    WebSecure entry point — intentionally slim.
    Each phase is delegated to a focused helper function.
    """
    # Windows konsolu (cp1252) Unicode çıktıda (↓ ✓ ✗ … ş) UnicodeEncodeError
    # fırlatıp araç indirmeyi/çıktıyı çökertebilir. `python -m websecure` ile
    # çalıştırıldığında frozen entry point'in (run_websecure.py) reconfigure'ı
    # devreye girmez; bu yüzden burada da UTF-8 + errors=replace uygula.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "main.main", _swallowed)

    _print_banner()
    cfg = load_config()

    # Ctrl+C handler
    try:
        # noinspection PyProtectedMember
        from websecure.core.phases import _install_sigint_handler  # noqa: PLC0415
        _install_sigint_handler()
    except Exception as _fix_e:
        _logger.debug(f"[main] {type(_fix_e).__name__}: {_fix_e!r}")

    results: dict = {"phase_timings": {}, "sections": []}

    # CLI argümanlarını AĞIR startup'tan ÖNCE ayrıştır: argparse `--help`/`-h` (ve
    # geçersiz argüman) burada sys.exit eder → araç indirme, OAST/interactsh ağ
    # çağrısı ve Tor rotasyonu TETİKLENMEZ. Yeni kullanıcı 'python -m websecure
    # --help' yazınca ağa çıkılmaz/araç kurulmaz. Argümanlar yine _startup_phase'den
    # SONRA uygulanır → normal koşuda davranış birebir korunur.
    args = _build_arg_parser().parse_args()

    # Phase 1 — startup checks + tool manager + Tor rotation
    _startup_phase(cfg)

    # Phase 2 — CLI argument config override
    _apply_cli_args(cfg, args)

    # Phase 3 — target URL resolution
    url, scheme = _resolve_target_url(cfg, args)
    cfg["target"] = url
    cfg["base_url"] = url

    # Phase 4 — interactive wizard (Tor / auth / izleme penceresi / proxy)
    from websecure.core.cli.interactive import (  # noqa: PLC0415
        setup_tor, setup_auth, setup_proxy, setup_monitor,
    )
    setup_tor(cfg, args)
    setup_auth(cfg, args)
    setup_monitor(cfg, args)
    setup_proxy(cfg, args)

    # Phase 5 — profile selection
    profile, cfg = _select_profile(cfg, args)

    # Phase 5b — Tor kontrol portu (çıkış kararı artık belli)
    _setup_tor_control(cfg)

    # Phase 5c — OAST/interactsh (Tor/proxy kararı belli → gerçek IP sızmaz)
    _start_oast(cfg)

    # Gizlilik: kullanıcının GERÇEK config sırlarını (auth.password, token,
    # cookie, api_key …) kaydet ki canlı izleme (panel + log + masaüstü pencere)
    # onları maskelesin — denenen payload'lar görünür kalır. cfg tam kurulduktan
    # sonra tek sefer; en iyi çaba, hata taramayı durdurmaz.
    try:
        from websecure.core.redaction import register_config_secrets  # noqa: PLC0415
        _n_secrets = register_config_secrets(cfg)
        if _n_secrets:
            _logger.info("[gizlilik] %d gerçek config sırrı canlı izlemede maskelenecek",
                         _n_secrets)
    except Exception as _rs_exc:
        _logger.debug("[gizlilik] config sır kaydı atlandı: %r", _rs_exc)

    # Phase 6 — full scan execution
    _run_scan_phases(cfg, args, url, scheme, profile, results)


# --- Scan execution (extracted from main) ------------------------------------

def _run_scan_phases(
    cfg: dict,
    args,
    url: str,
    scheme: str,
    profile: str,
    results: dict,
) -> None:
    """
    Execute all scan phases in order:
      session setup -> auth flow -> context -> unified plan -> reporting -> fuzzing.

    All scanner module globals are accessible because this function lives in
    the same module where they are dynamically loaded at import time.
    """
    debug, detailed, logger, mode = _resolve_scan_mode(cfg, profile)
    driver, session = _setup_driver_and_session(cfg)
    _playwright_prelogin(cfg, session)
    _check_egress(cfg, results, session)
    # Hedef erişilebilirlik kapısı: çıkış sağlıklıyken hedef tamamen erişilemezse
    # 30+ dk boş timeout öğütmesi yerine ERKENDEN dur (devre kesici no_timeout/Tor
    # tolerant modunda 30 ardışık hata bekler → çok geç). Kullanıcı isterse devam
    # edebilir; aksi halde sürücüyü kapat ve temiz çık.
    if not _target_reachability_gate(session, url, cfg, results):
        _abort_unreachable_scan(driver, session)
        return
    _record_scan_meta(cfg, url, profile, results, session)
    _run_auth_flow(cfg, url, debug, driver, session)
    # [Defensive] Ensure url is defined (e.g. if curl failed or logic skipped)
    if 'url' not in locals() or url is None:
        print("[WARN] 'url' variable resolved to None. Recovering from args...")
        url = (args.target or "").strip()
        if not url and isinstance(cfg, dict):
            url = str(cfg.get("target") or "")
        if not url:
            url = "http://localhost"
        scheme = "https" if url.startswith("https") else "http"
    ctx = _build_scan_context(
        cfg,
        url,
        scheme,
        results,
        debug,
        detailed,
        logger,
        driver,
        session,
    )
    _prime_target_session(cfg, url, session)
    _run_smart_login(cfg, url, debug, driver, session)
    _run_hunter(cfg, url, session)
    _prepare_auth_context(cfg, session, ctx)

    def mark(phase_name, start_t=None):
        if 'phase_timings' not in results or not isinstance(results.get('phase_timings'), dict):
            results['phase_timings'] = {}
        if start_t is None:
            return time.time()
        results["phase_timings"][phase_name] = round(time.time() - start_t, 2)

    print("[*] Standart tarama başlatılıyor…")

    print("[*] Gelismis tarama plani calistiriliyor (Unified Framework)...")
    run_plan_if_needed(ctx)
    _record_coverage(results)
    _fingerprint_technology(url, results, session)
    _correlate_cve(url, results, session, cfg)
    _verify_and_exploit_cve(url, results, session, cfg)
    _prioritize_endpoints(url, results)
    # ===================== SKORLAMA + RAPORLAMA (EN SON) =====================
    # Tüm taramalar (pasif/aktif/offensive/fuzz/OAST) bittikten SONRA tek
    # seferde skorla + raporla. Böylece rapor HER bulguyu kapsar ve program
    # "Tamamlandı" dediğinde gerçekten bitmiş olur.
    print("[•] Skorlama/Doğrulama (MD)…")
    t = mark("reporting")
    buckets, final = _collect_and_verify_findings(results, ctx)
    written = _write_reports(cfg, url, results, detailed, mode, session, buckets, final)
    mark("reporting", t)

    # Rapor başarıyla üretildi → finally safety-net'in İKİNCİ kez raporlamasını
    # engelle (çift "Raporlama süreci" çıktısını önler).
    globals()["_REPORTING_DONE"] = True

    if driver is not None:
        quit_driver(driver)  # kapat + reaper kaydından düş
    s = session
    if s is not None:
        getattr(s, 'close', lambda: None)()
    print("\n[i] Tamamlandı.")
    print(
        # yazılan dosyalar ve webhook sonucunu içerir
        f"[i] Üretilen dosyalar: {json.dumps(written, ensure_ascii=False)}")


def _abort_unreachable_scan(driver, session):
    """Hedef erisilemez: surucu/oturumu kapat, tarama-bitti sinyali ver, safety-net raporlamasini bastir."""
    try:
        if driver is not None:
            quit_driver(driver)
    except Exception as _q_exc:
        _logger.debug(f"[gate] driver kapatma: {_q_exc!r}")
    try:
        getattr(session, "close", lambda: None)()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._abort_unreachable_scan", _swallowed)
    try:
        from websecure.core.http import signal_scan_over as _sso  # noqa: PLC0415
        _sso()
    except Exception as _sso_exc:
        _logger.debug(f"[gate] signal_scan_over: {_sso_exc!r}")
    # Safety-net raporlamasını bastır: iptal edilen taramanın bulgusu yok.
    globals()["_REPORTING_DONE"] = True


def _resolve_scan_mode(cfg, profile):
    """Tarama modu (hizli/detayli), debug bayragi ve logger kurulumu."""
    mode = _choose_mode_from_config(cfg)
    detailed = (ScanMode is not None and mode == ScanMode.DETAILED) or bool(
        (cfg.get("settings") or {}).get("detailed", False))
    print(f"[MOD] {mode.upper()}  |  Detay: {'EVET' if detailed else 'HAYIR'}  |  Profil: {profile.upper()}")

    debug = str((cfg.get("settings") or {}).get("logging", {}).get("level", "")).upper() == "DEBUG"
    logger = setup_logging(level='DEBUG' if debug else 'INFO')
    return debug, detailed, logger, mode


def _setup_driver_and_session(cfg):
    """Selenium surucusu (headless) ve konfigurasyondan HTTP oturumu."""
    driver = setup_webdriver()  # daima headless
    if not driver:
        print("[i] WebDriver açılamadı; dinamik gezinme olmadan devam edilecek.")

    session = _setup_session_from_config(cfg)
    return driver, session


def _playwright_prelogin(cfg, session):
    """Gercek (yer tutucu olmayan) authenticated.auth_profiles[0] varsa Playwright ile on-giris ve cookie aktarimi."""
    # --- Otomatik Playwright login (auth_profiles yapılandırılmışsa) ---
    # config.json varsayılan olarak PLACEHOLDER auth_profile içerir
    # (KULLANICI_ADI / SIFRE / https://hedef-site.com/login). Eski koşul yalnız
    # "username ve password dolu mu" diye baktığından, kullanıcı interaktif
    # olarak auth'u reddetse bile placeholder'lar dolu sayılıp Playwright login
    # SAHTE 'hedef-site.com' domain'ine bağlanmaya çalışıyor, zaman kaybediyor
    # ve "Mevcut URL: https://hedef-site.com/login" gibi yanıltıcı log basıyordu.
    # Çözüm: placeholder değerleri (ve hedefle alakasız login_url'i) ele.
    _PLACEHOLDER_AUTH = {
        "KULLANICI_ADI", "SIFRE", "KULLANICI", "PAROLA",
        "USERNAME", "PASSWORD", "user", "pass", "", None,
    }
    _run_auth_profiles = ((cfg.get("authenticated") or {}).get("auth_profiles") or [])
    _ap0 = _run_auth_profiles[0] if _run_auth_profiles else {}
    _ap_user = (_ap0.get("username") or "").strip()
    _ap_pass = (_ap0.get("password") or "").strip()
    _ap_login = (_ap0.get("login_url") or "").strip().lower()
    _auth_is_real = (
        _ap_user and _ap_pass
        and _ap_user not in _PLACEHOLDER_AUTH
        and _ap_pass not in _PLACEHOLDER_AUTH
        and "hedef-site.com" not in _ap_login  # placeholder domain
    )
    if _auth_is_real:
        try:
            from websecure.core.auth_flow import playwright_login as _pw_login
            print("[*] Playwright ile otomatik giris yapiliyor...")
            _pw_result = _pw_login(cfg, session_path="session.json")
            if _pw_result and _pw_result.get("login_successful"):
                for _cn, _cv in (_pw_result.get("cookies") or {}).items():
                    session.cookies.set(_cn, _cv)
                cfg.setdefault("browser", {})["auth_storage_state"] = \
                    _pw_result.get("storage_state_path", "session.json")
                print("[+] Giris basarili. Oturum hazir.")
            elif _pw_result:
                print("[!] Giris basarisiz olabilir. Scan devam ediyor.")
        except Exception as _pw_exc:
            print(f"[!] Otomatik login hatasi: {_pw_exc}. Scan devam ediyor.")


def _check_egress(cfg, results, session):
    """Cikis politikasi zorlamasi + cikis sagligi kontrolu."""
    _enforce_egress_policy(cfg)
    _egress_health_check(session, cfg, results)


def _record_scan_meta(cfg, url, profile, results, session):
    """Kimlik yeniden-deneme adaptoru, faz zamanlamalari ve meta (egress kimligi, profil, hedef)."""
    # Not: eski 'prime_session' çağrısı kaldırıldı — bu sembol hiçbir yerde
    # tanımlanmıyordu (detect.py yok, core.http'de de yok) → globals().get hep None,
    # blok hiç çalışmıyordu. Aktif oturum priming'i _session_priming() (aşağıda) yapar.

    if callable(install_auth_retry_adapter):
        install_auth_retry_adapter(session, cfg)

    results.setdefault("phase_timings", {})

    meta = results.setdefault("meta", {})
    ci = current_identity(cfg)
    meta["egress"] = ci if isinstance(ci, (dict, list, str)) else str(ci)

    meta["scan_profile"] = profile
    # Hedefi meta'ya YAZ — kesintiye uğrayan (Ctrl+C) taramalarda emergency rapor
    # yolu yalnız bu meta'yı görüyordu; target yoksa rapor "Unknown Target" basıyordu.
    if url:
        meta["target"] = url
    if callable(globals().get("add_result")):
        add_result("meta", {"scan_profile": profile, **({"target": url} if url else {})})


def _run_auth_flow(cfg, url, debug, driver, session):
    """Kimlik akisi; auth.strict_required ise basarisiz/eksik kimlikte RuntimeError."""
    auth_ok = False
    if callable(run_auth_flow):
        auth_ok = bool(run_auth_flow(session, cfg, driver=driver, base_url=url, debug=debug))

    def _auth_is_configured(_cfg: dict) -> bool:
        a = (_cfg.get('auth') or {}) if isinstance(_cfg, dict) else {}
        if a.get('bearer') or a.get('bearer_token') or a.get('token'):
            return True
        if a.get('api_key_header') and a.get('api_key'):
            return True
        if a.get('headers'):
            return True
        if a.get('cookie') or a.get('cookies'):
            return True
        if a.get('login_url') and (a.get('creds') or {}).get('username') and (a.get('creds') or {}).get('password'):
            return True
        return False

    _auth_node = (cfg.get('auth') or {}) if isinstance(cfg, dict) else {}
    if _auth_node.get('enabled') and _auth_node.get('strict_required'):
        if _auth_is_configured(cfg) and not auth_ok:
            raise RuntimeError(
                'Kimlikli tarama başarısız (strict_required). Kimlik bilgileri var ama login kalıcı olmadı.')
        if not _auth_is_configured(cfg):
            raise RuntimeError(
                'strict_required=true fakat kullanılabilir kimlik yöntemi yapılandırılmamış '
                '(bearer/api_key/cookie veya login_url+creds eksik).')


def _build_scan_context(cfg, url, scheme, results, debug, detailed, logger, driver, session):
    """Faz plani icin tarama baglami (ctx) kurar."""
    def _build_ctx():
        required = {"url", "scheme", "config", "driver", "session", "results", "detailed", "save_report", "debug",
                    "logger"}
        if callable(ScanContext):
            sig = inspect.signature(ScanContext)  # Python sınıfıysa bu güvenli; C-extension değilse istisna atmaz
            params = set(sig.parameters.keys())
            if required.issubset(params):
                return ScanContext(
                    url=url, scheme=scheme, config=cfg, driver=driver,
                    session=session, results=results, detailed=detailed,
                    save_report=True, debug=debug, logger=logger
                )

        class _Ctx:
            __slots__ = (
                "url", "scheme", "config", "driver", "session", "results", "detailed",
                "save_report", "debug", "logger", "base_plan",
                # Faz 19 fix: faz runner'ların ihtiyaç duyduğu ek alanlar
                "_plan_ran", "target", "waf_profile",
                "bypass_session", "technologies", "authenticated",
                "base_url",
                "auth_ctx", "auth",
            )

            @property
            def endpoints(self):
                return self.results.get("endpoints", [])

            def get(self, key, default=None):
                if hasattr(self, key):
                    return getattr(self, key)
                if isinstance(self.config, dict):
                    return self.config.get(key, default)
                return default

        ctx = _Ctx()
        ctx.url, ctx.scheme, ctx.config, ctx.driver = url, scheme, cfg, driver
        ctx.target = url  # Faz 19 fix: faz runner'larının beklediği .target alanı
        ctx.base_url = url  # Fix: base_url olmadan ffuf/feroxbuster/sqlmap/js_analysis atlıyordu
        ctx.session, ctx.results, ctx.detailed = session, results, detailed
        ctx.save_report, ctx.debug, ctx.logger = True, debug, logger
        # [WS3] Inject manual phases for correct reporting
        manual_plan = [
            {"id": "discovery", "title": "Keşif", "enabled": True, "visible": True},
            {"id": "portscan", "title": "Port Taraması", "enabled": True, "visible": True},
            {"id": "tls", "title": "TLS Analizi", "enabled": True, "visible": True},
            {"id": "headers", "title": "Güvenlik Başlıkları", "enabled": True, "visible": True},
            {"id": "crawl", "title": "Gezinme (Crawl)", "enabled": True, "visible": True},
        ]

        # [WS3] INJECT FIX: Do NOT set base_plan manually.
        # phases.py provides a complete default plan with functioning runners.
        # Setting manual_plan without runners caused Discovery to be skipped.
        # try:
        #     ctx.base_plan = manual_plan
        # except Exception:
        #     pass

        if callable(build_plan):
            # Get the plan (which might be just offensive if base_plan failed)
            raw_plan = build_plan(ctx)

            # [WS3] ANTI-GHOST PROTOCOL: Never allow empty plan
            if not raw_plan:
                print("\n[!] UYARI: Otomatik plan oluşturulamadı, acil plan devreye giriyor...")
                from websecure.core.phases import (
                    phase_waf_detect,
                    phase_discovery,
                    run_portscan,
                    run_reporting_and_integration,
                )
                raw_plan = [
                    {"id": "waf_detect", "title": "WAF Tespiti", "runner": phase_waf_detect, "enabled": True},
                    {"id": "discovery", "title": "Keşif", "runner": phase_discovery, "enabled": True},
                    {"id": "port_scan", "title": "Port Taraması", "runner": run_portscan, "enabled": True},
                    {"id": "reporting", "title": "Raporlama",
                     "runner": run_reporting_and_integration, "enabled": True},
                ]

            # Merge manually if needed
            plan_map = {p["id"]: p for p in manual_plan}
            for p in raw_plan:
                plan_map[p["id"]] = p

            results["phase_plan"] = list(plan_map.values())
        else:
            results["phase_plan"] = manual_plan

        return ctx

    ctx = _build_ctx()
    return ctx


def _prime_target_session(cfg, url, session):
    """Yerel hedef uyarisi, oturum priming ve sinif-adi geri donusu."""
    # [WS3] SAFETY CHECK: Localhost Warning
    _turl = (url or "").lower()
    if "localhost" in _turl or "127.0.0.1" in _turl:
        print("\n" + "!" * 60)
        print(" [DİKKAT] HEDEF LOCALHOST (KENDİ BİLGİSAYARINIZ)")
        print(" Bu tarama güvenlidir çünkü sadece çalışan servise istek atar.")
        print(" DOSYA SİSTEMİNİZE VEYA DİĞER PROGRAMLARA ZARAR VERMEZ.")
        print("!" * 60 + "\n")

    if callable(globals().get("_session_priming")):
        _session_priming(session, url, cfg)

    # Soft-404/catch-all baseline cache is per-origin and MUST be cleared per
    # scan (queue/API/multi-target mode reuses the process) — otherwise a stale
    # baseline from a previous target would gate the next one.
    try:
        from websecure.core.fp_reducer import SoftNotFoundBaseline as _SNFB
        _SNFB.reset()
    except Exception as _snfb_exc:
        _logger.debug(f"[PlanB] SoftNotFoundBaseline reset error: {_snfb_exc!r}")


def _run_smart_login(cfg, url, debug, driver, session):
    """Akilli giris (kimlik olaylari canli izleyiciye)."""
    # NOT: istek hızı http.configure_request_rate(cfg) ile (phases.run başında,
    # profil uygulanmış config'ten) çözülür.

    # [WS3] ROBUST AUTHENTICATION & SESSION CAPTURE
    def _on_auth_event(evt: str, data: dict):
        if not data.get("ok", True) and "final" not in evt:
            return

        if evt == "auth.webdriver_login" and data.get("ok"):
            print("\n" + "=" * 65)
            print(" [KILL CAM] SESSION CAPTURED (BROWSER) ")
            print("=" * 65)
            print(" [+] Strategy: WebDriver Injection")
            print(f" [+] Origin:   {url}")
            print(" [+] Cookies:  Synced to Session")
            print("=" * 65 + "\n")
        elif evt == "auth.requests_login" and data.get("ok"):
            print("\n" + "=" * 65)
            print(" [KILL CAM] SESSION CAPTURED (API) ")
            print("=" * 65)
            print(" [+] Strategy: API/Form Login")
            print(" [+] Status:   Authorized")
            print("=" * 65 + "\n")
        elif evt == "auth.final":
            if data.get("authenticated"):
                print("[+] Auth Flow Complete: Authenticated = TRUE")
            else:
                pass  # Silent failure to allow fallback

    # Invoke Smart Login with Event Callback
    if callable(smart_login):
        print("[*] Akıllı Oturum Yönetimi başlatılıyor (Smart Auth)...")
        smart_login(session, cfg, driver=driver, base_url=url, debug=debug, event_cb=_on_auth_event)


def _run_hunter(cfg, url, session):
    """aggressive/safe_full profillerinde hunter on-taramasi."""
    # [WS3] SESSION SCANNER — weak session brute-force + timestamp prediction
    # Runs on aggressive/safe_full profiles (already wired into phases runner;
    # this block provides a direct call path for standalone main.py invocations)
    _prof = (cfg.get("settings") or {}).get("scan_profile")
    if _prof in ["aggressive", "safe_full"]:
        try:
            from websecure.scanners.session_scanner import run
            print("\n[*] Session Scanner Başlatılıyor (Brute Force + Tahmin)...")
            hunter_res = run(url, session=session, threads=20)
            if hunter_res:
                print(f"[!] DİKKAT: {len(hunter_res)} adet oturum güvenlik bulgusu!")
                if callable(globals().get("add_result")):
                    add_result("vulnerability", {"session_findings": hunter_res})
        except ImportError:
            print("[!] Session Scanner modülü yüklenemedi.")
        except Exception as e:
            print(f"[!] Session Scanner hatası: {e}")


def _prepare_auth_context(cfg, session, ctx):
    """Otomatik kayit / destekli kimlik ve kimlik baglaminin ctx'e baglanmasi."""
    _auth = (cfg.get('auth') or {}) if isinstance(cfg, dict) else {}
    _auto = (_auth.get('auto_signup') or {}) if isinstance(_auth, dict) else {}
    _assi = (_auth.get('assisted') or {}) if isinstance(_auth, dict) else {}

    if bool(_auto.get('enabled')) and callable(globals().get("run_auto_signup")):
        if run_auto_signup(session, cfg):
            print('[Auth] Auto-Signup başarılı.')
    if bool(_assi.get('enabled')) and callable(globals().get("run_device_code_flow")):
        if run_device_code_flow(session, cfg):
            print('[Auth] Device Code ile token alındı.')

    # Yapılandırılmış giriş (form/jwt/bearer/cookie/api_key) — phases.run() ile AYNI
    # tek yol. Eskiden yalnız phases.run() (e2e/API) AuthManager'ı çağırıyordu; CLI
    # taraması auth.type=form/jwt ile bile HİÇ giriş yapmıyordu (O7b kimlikli Juice).
    # auth_ctx aşağıda oturumun başlık/çerezlerinden kurulduğu için ÖNCE giriş yapılır.
    _atype = str(_auth.get('type') or 'none').lower() if isinstance(_auth, dict) else 'none'
    if _atype not in ('none', ''):
        try:
            from websecure.core.auth_manager import AuthManager
            _ok = AuthManager.authenticate(ctx)
            print(f"[Auth] Giriş ({_atype}): {'başarılı' if _ok else 'BAŞARISIZ — tarama kimliksiz sürer'}")
        except Exception as exc:
            _logger.warning(f"[Auth] AuthManager hatası: {exc!r}")

    auth_ctx = _build_auth_ctx(session, cfg)
    try:
        ctx.auth_ctx = auth_ctx
        ctx.auth = (cfg.get('auth') or {}) if isinstance(cfg, dict) else {}
    except (AttributeError, TypeError):
        pass


def _record_coverage(results):
    """Kapsam ozeti (taranan sayfa, icerik kesfi, toplam endpoint)."""
    # --- Coverage / Keşif Özeti ---
    crawled_pages = as_int(((results.get("crawl_summary") or {}).get("pages") or 0), 0)
    cd_count = as_int(results.pop("_content_discovery_count", 0) or 0, 0)
    total_endpoints = len(set(results.get("endpoints", []) or []))
    cov = {
        "crawled_pages": crawled_pages,
        "crawl_endpoints": as_int(((results.get("crawl_summary") or {}).get("endpoints") or total_endpoints),
                                   total_endpoints),
        "content_discovery_endpoints": cd_count,
        "total_unique_endpoints": total_endpoints,
    }
    results["coverage_summary"] = cov
    if callable(globals().get("add_result")):
        add_result("coverage_summary", cov)


def _fingerprint_technology(url, results, session):
    """Plan-B teknoloji parmak izi."""
    # Plan B (B5): Technology fingerprinting — runs once on base URL before offensive scanning
    if _PLAN_B_AVAILABLE and _TechFingerprinter is not None:
        try:
            _fp = _TechFingerprinter(session)
            _tech_profile = _fp.fingerprint(url, timeout=10)
            results["tech_profile"] = {
                "url": _tech_profile.url,
                "technologies": _tech_profile.technologies,
                "cms": _tech_profile.cms,
                "language": _tech_profile.language,
                "framework": _tech_profile.framework,
                "database": _tech_profile.database,
                "server": _tech_profile.server,
                "waf": _tech_profile.waf,
                "sqli_dialects": _tech_profile.sqli_dialects,
                "ssti_engines": _tech_profile.ssti_engines,
                "versions": getattr(_tech_profile, "versions", {}),
            }
            if callable(globals().get("add_result")):
                add_result("tech_profile", results["tech_profile"])

            # Birleşik teknoloji envanteri — CVE korelasyonunun tüketeceği TEK ağız.
            # HTTP fingerprint ürünleri "detected_products" akümülatörüne yazılır;
            # JS kütüphane / DB / cloud detektörleri tarama sırasında aynı listeye
            # ekler. inventory_from_results bunları + nmap servis versiyon/CPE'lerini
            # tek DetectedProduct modelinde toplar (Faz 1 CVE motoru sonda yeniden
            # çağırıp tüm kaynakları birleştirir).
            try:
                _acc = results.setdefault("detected_products", [])
                for _p in getattr(_tech_profile, "products", []) or []:
                    _acc.append(_p.to_dict())
                _inv = _inventory_from_results(results)
                results["tech_inventory"] = _inv.to_dict()
                _logger.info(
                    "[PlanB/B5] Teknoloji envanteri: %d ürün (%d versiyonlu), %d CPE",
                    results["tech_inventory"]["count"],
                    results["tech_inventory"]["versioned"],
                    len(results["tech_inventory"]["cpes"]),
                )
            except Exception as _inv_exc:
                _logger.debug("[PlanB/B5] envanter kurulamadı: %r", _inv_exc)
            _logger.info(
                f"[PlanB/B5] Tech: {_tech_profile.top_technologies(3)} | "
                f"SQLi: {_tech_profile.sqli_dialects} | "
                f"SSTI: {_tech_profile.ssti_engines}"
            )
            print(
                f"[B5] Tech fingerprint: {', '.join(_tech_profile.top_technologies(3))}"
                + (f" | WAF: {_tech_profile.waf}" if _tech_profile.waf else "")
            )
        except Exception as _fp_exc:
            _logger.debug(f"[PlanB] TechFingerprinter error: {_fp_exc!r}")


_CVE_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1,
                 "info": 0, "informational": 0}


def _cve_severity_rank(sev):
    return _CVE_SEV_RANK.get(str(sev or "").strip().lower(), 0)


def _cve_year(cve_id):
    import re as _re
    m = _re.match(r"CVE-(\d{4})-", str(cve_id or ""), _re.I)
    return int(m.group(1)) if m else 0


_CVE_CONF_RANK = {"confirmed": 3, "firm": 2, "tentative": 1, "potential": 0}


def _cve_priority_key(finding):
    """Sıralama anahtarı (büyük = önce): KEV > severity > yenilik(yıl) > CVSS >
    EPSS > güven.

    KEV (CISA Known Exploited) EN ÜSTTE: vahşi-doğada sömürüldüğü DOĞRULANMIŞ bir
    CVE, teorik bir High/Critical'dan daha aciledir — "gerçekten sömürülüyor mu"
    önceliklendirmesinin tüm amacı budur. EPSS (sömürülme olasılığı) CVSS'ten
    sonraki ayırıcı; eşleşme güveni (firm>tentative>potential) en küçük tiebreaker.
    """
    ev = finding.get("evidence") or {}
    try:
        cvss = float(ev.get("cvss")) if ev.get("cvss") is not None else 0.0
    except (TypeError, ValueError):
        cvss = 0.0
    try:
        epss = float(ev.get("epss")) if ev.get("epss") is not None else 0.0
    except (TypeError, ValueError):
        epss = 0.0
    conf = _CVE_CONF_RANK.get(
        str(finding.get("confidence") or ev.get("match_confidence") or "").strip().lower(), 1)
    kev = 2 if ev.get("exploit_known") else 0
    if ev.get("kev_ransomware"):
        kev = 3                         # fidye-yazılımı kampanyası → en tepe
    return (kev,
            _cve_severity_rank(finding.get("severity")),
            _cve_year(ev.get("cve_id")), cvss, epss, conf)


def _correlate_cve(url, results, session, config):
    """
    Faz 1 — CVE korelasyonu. Faz 0 birleşik envanterindeki her (ürün+versiyon+
    CPE) bileşeni OSV/NVD ile eşleştirir, bulunan CVE'leri "cve" kovasına yazar.
    Yalnız ürün adı / versiyon / CPE dışarı gider — hedefin adresi ASLA. Firm
    bütçe + cache + dedup. Aktif doğrulama (nuclei/NSE) Faz 2'nin işidir; buradaki
    bulgular 'tentative' (versiyon-çıkarımlı) olarak işaretlenir.
    """
    try:
        cve_cfg = ((config.get("offensive") or {}).get("cve") or {}) \
            if isinstance(config, dict) else {}
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._correlate_cve", _swallowed)
        cve_cfg = {}
    if not cve_cfg.get("enabled", True):
        return
    from websecure.core.cve_matcher import cve_lookup_possible as _cve_possible
    if not _cve_possible(config if isinstance(config, dict) else {}):
        _logger.info("[CVE] online kapalı ve çevrimdışı veritabanı yok "
                     "(websecure cve-db update) — atlanıyor")
        return

    try:
        inv = _inventory_from_results(results)
    except Exception as exc:
        _logger.debug("[CVE] envanter kurulamadı: %r", exc)
        return
    if inv.is_empty() or not inv.versioned():
        _logger.info("[CVE] versiyonlu ürün yok — korelasyon atlanıyor")
        return

    try:
        import os as _os
        cache_dir = _os.path.join(_os.path.expanduser("~"), ".websecure", "cve_cache")
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._correlate_cve", _swallowed)
        cache_dir = None

    try:
        matcher = _build_cve_matcher(config, cache_dir=cache_dir)
        print(f"[CVE] {len(inv.versioned())} versiyonlu bileşen CVE için sorgulanıyor…")
        matches = matcher.match(inv)
    except Exception as exc:
        _logger.debug("[CVE] korelasyon hatası: %r", exc)
        return

    # Kapsam-korumalı önceliklendirme: HİÇBİR CVE atılmaz. Her ürün için CVE'ler
    # severity + yenilik (CVE yılı) + CVSS'e göre sıralanır; ürün başına ilk
    # `cap` tanesi raporun ana listesine (ve High/Critical ise offensive kovasına)
    # yazılır, kalanı TEK özet bulguda (tüm id'ler evidence.collapsed_ids'te)
    # toplanır. Tümü results["cve_findings"]'te kalır → kapsam birebir aynı.
    cap = int(cve_cfg.get("max_per_product_display", 15) or 0)
    # hard_cap=True → tavan TÜM severity'lere uygulanır (High/Critical dahil,
    # yine ATILMADAN özete katlanır). False (varsayılan) → High/Critical asla
    # katlanmaz, tavan yalnız Medium ve altına.
    hard_cap = bool(cve_cfg.get("hard_cap", False))
    cve_findings = []
    total = 0
    shown = 0
    collapsed_total = 0
    for _key, cves in matches.items():
        group = []
        for c in cves:
            total += 1
            # Faz 4: match_confidence (firm/tentative/potential) raporun confidence'ı
            # olur — ham 'tentative' yerine. 'potential' = versiyon banner-only/zayıf
            # tahmin → düşük güven (FP önleme). Tespit menşei (header/nmap/js + port +
            # ham banner) evidence'a taşınır ki rapor "kaynak" sütununu gösterebilsin.
            mconf = getattr(c, "match_confidence", "tentative") or "tentative"
            det_src = getattr(c, "det_source", "") or ""
            det_port = getattr(c, "det_port", None)
            src_label = det_src + (f":{det_port}" if det_port else "")
            kev = bool(getattr(c, "exploit_known", False))
            kev_rw = bool(getattr(c, "kev_ransomware", False))
            epss_val = getattr(c, "epss", None)
            # KEV = vahşi-doğada sömürüldüğü DOĞRULANMIŞ → en yüksek aciliyet.
            # Etiketi detayın başına koy ki rapor/okuyucu anında görsün.
            kev_tag = ""
            if kev:
                kev_tag = "[AKTİF SÖMÜRÜLÜYOR — CISA KEV] "
                if kev_rw:
                    kev_tag = "[AKTİF SÖMÜRÜLÜYOR — CISA KEV / FİDYE YAZILIMI] "
            epss_tag = ""
            if isinstance(epss_val, (int, float)):
                epss_tag = f" [EPSS {epss_val * 100:.1f}%]"
            finding = {
                "type": "Known Vulnerability (CVE)",
                "severity": c.severity,
                "url": url,
                "parameter": f"{c.product} {c.version}".strip(),
                "detail": (kev_tag + f"{c.id}: {c.product} {c.version} — {c.summary[:160]}"
                           + (f" [kaynak: {src_label}]" if src_label else "")
                           + epss_tag).strip(),
                "confidence": mconf,
                "detection_method": "version-cpe-correlation",
                "evidence": {
                    "cve_id": c.id, "product": c.product, "version": c.version,
                    "cvss": c.cvss, "severity": c.severity, "source": c.source,
                    "cpe": c.cpe, "references": c.references[:5],
                    "exploit_known": kev, "kev_ransomware": kev_rw, "epss": epss_val,
                    # Tespit menşei — versiyonun NEREDEN geldiği (CVE DB'si değil).
                    "detected_from": det_src, "detected_port": det_port,
                    "detection_confidence": getattr(c, "det_confidence", None),
                    "detection_evidence": getattr(c, "det_evidence", "") or "",
                    "match_confidence": mconf,
                    "exploit_status": "not-verified",  # Faz 3 verify sonra confirmed'a çevirir
                    "note": ("Versiyon/CPE korelasyonundan tespit edildi — aktif "
                             "doğrulama (nuclei/NSE) exploit köprüsünde yapılır. "
                             f"Eşleşme güveni: {mconf}."),
                },
                "source": "cve_matcher",
            }
            group.append(finding)

        # En kritik + en yeni önce.
        group.sort(key=_cve_priority_key, reverse=True)
        overflow = []
        shown_in_group = 0   # sert mod: gösterilen TÜM severity
        low_shown = 0        # yumuşak mod: gösterilen Medium ve altı
        for i, finding in enumerate(group):
            finding["rank"] = i + 1
            if hard_cap:
                # SERT tavan: önceliğe göre ilk `cap`, gerisi (High/Critical
                # dahil) özete katlanır — yine atılmaz.
                is_collapsed = bool(cap and shown_in_group >= cap)
                if not is_collapsed:
                    shown_in_group += 1
            elif _cve_severity_rank(finding["severity"]) >= 3:
                # Yumuşak tavan: aksiyon alınabilir bulgu asla katlanmaz.
                is_collapsed = False
            else:
                is_collapsed = bool(cap and low_shown >= cap)
                if not is_collapsed:
                    low_shown += 1
            finding["collapsed"] = is_collapsed
            cve_findings.append(finding)            # TAM veri (kapsam korunur)
            if is_collapsed:
                overflow.append(finding)
                continue
            shown += 1
            if callable(globals().get("add_result")):
                add_result("cve", finding)
                # Offensive kovası = aksiyon alınacak bulgular. 'potential' (banner-only
                # zayıf eşleşme) High/Critical bile olsa buraya girmez (FP önleme) —
                # cve kovasında tam kapsamıyla kalır, exploit köprüsü doğrularsa yükselir.
                if finding["severity"] in ("High", "Critical") \
                        and finding.get("confidence") != "potential":
                    add_result("offensive", finding)

        # Taşan düşük-öncelikli CVE'ler → tek özet bulgu (hepsinin id'si burada).
        if overflow and callable(globals().get("add_result")):
            collapsed_total += len(overflow)
            prod = overflow[0]["evidence"].get("product", "")
            ver = overflow[0]["evidence"].get("version", "")
            top_sev = max((_cve_severity_rank(f["severity"]) for f in overflow),
                          default=0)
            sev_label = next((s for s, r in _CVE_SEV_RANK.items()
                              if r == top_sev), "Low").capitalize()
            sev_break = {}
            for _f in overflow:
                sev_break[_f["severity"]] = sev_break.get(_f["severity"], 0) + 1
            # Sert modda katlananlar High/Critical içerebilir → etiket uyarlanır.
            hc = sev_break.get("Critical", 0) + sev_break.get("High", 0)
            tail = (f" ({hc} tanesi High/Critical — kanıttaki listeye bakın)"
                    if hc else "")
            add_result("cve", {
                "type": "Known Vulnerabilities (CVE) — collapsed (özet)",
                "severity": sev_label,
                "url": url,
                "parameter": f"{prod} {ver}".strip(),
                "detail": (f"{prod} {ver}: ek {len(overflow)} CVE daha eşleşti "
                           f"(en öncelikli {cap} tanesi yukarıda listelendi){tail}. "
                           f"Tüm id'ler kanıtta."),
                "confidence": "tentative",
                "detection_method": "version-cpe-correlation",
                "evidence": {
                    "product": prod, "version": ver,
                    "collapsed_count": len(overflow),
                    "collapsed_by_severity": sev_break,
                    "collapsed_ids": [f["evidence"]["cve_id"] for f in overflow],
                    "note": "Kapsam korunur: bu CVE'ler atılmadı, yalnız "
                            "önceliklendirme için katlandı.",
                },
                "source": "cve_matcher",
            })

    results["cve_findings"] = cve_findings
    # Faz 5: bilinen-açık sınıflarını (sqli/xss/lfi…) rapora + exploit köprüsüne
    # ver. Offensive öncelik yönlendirmesi saldırı-öncesi fazda yapılır
    # (phases._feed_cve_hints); burada her zaman raporlanabilir hint listesi.
    try:
        from websecure.core.cve_verifier import derive_vuln_hints as _dvh
        _hints = _dvh(cve_findings)
        if _hints and not results.get("cve_vuln_hints"):
            results["cve_vuln_hints"] = _hints
    except Exception as _he:
        _logger.debug("[CVE] hint türetme atlandı: %r", _he)
    _logger.info("[CVE] %d bileşen → %d CVE bulgusu (%d gösterildi, %d collapsed)",
                 len(matches), total, shown, collapsed_total)
    print(f"[CVE] {total} bilinen açık (CVE) tespit edildi ({len(matches)} bileşende; "
          f"{shown} öncelikli gösteriliyor, {collapsed_total} collapsed — kapsam tam).")


def _verify_and_exploit_cve(url, results, session, cfg):
    """
    Faz 2 — tentative CVE'leri AKTİF doğrula ve exploit'e yönlendir.
      1. nuclei (pasif çapraz-referans + hedefli ``-id`` aktif koşu) ile
         tentative CVE'leri 'confirmed'a çevirir (gerçek PoC kanıtı).
      2. Her confirmed CVE için exploit önerisi üretir.
      3. exploitation.enabled açıksa, eşlenebilen confirmed CVE'leri mevcut
         ExploitOrchestrator'a (exploit_from_results) yönlendirir.
    """
    cve_findings = results.get("cve_findings") or []
    if not cve_findings:
        return
    try:
        cve_cfg = ((cfg.get("offensive") or {}).get("cve") or {}) \
            if isinstance(cfg, dict) else {}
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._verify_and_exploit_cve", _swallowed)
        cve_cfg = {}
    if not cve_cfg.get("verify", True):
        return
    active = bool(cve_cfg.get("active_verify", True))

    wrapper = None
    if active:
        try:
            from websecure.integrations.nuclei import NucleiWrapper
            wrapper = NucleiWrapper()
        except Exception as exc:
            _logger.debug("[CVE-verify] nuclei wrapper kurulamadı: %r", exc)

    from websecure.core.cve_verifier import CVEVerifier, map_cve_to_vuln_type
    try:
        _profile = str((cfg.get("scan") or {}).get("profile", "normal")) \
            if isinstance(cfg, dict) else "normal"
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._verify_and_exploit_cve", _swallowed)
        _profile = "normal"
    verifier = CVEVerifier(
        nuclei_wrapper=wrapper, active=active,
        timeout=int(cve_cfg.get("verify_timeout", 180) or 180),
        max_active_ids=int(cve_cfg.get("max_verify_ids", 30) or 30),
        profile=_profile)

    summary = verifier.verify(cve_findings, url,
                              nuclei_findings=results.get("nuclei") or [])
    confirmed = summary["confirmed"]
    results["cve_confirmed"] = confirmed

    for f in confirmed:
        ev = f.get("evidence") or {}
        if callable(globals().get("add_result")):
            add_result("offensive", f)   # confirmed → rapora girsin
            add_result("cve", {
                "type": "Exploit Recommendation (confirmed CVE)",
                "severity": f.get("severity", "Medium"),
                "url": url,
                "parameter": f.get("parameter", ""),
                "detail": f"{ev.get('cve_id','')} doğrulandı — " + (
                    f"{f.get('exploit_hint')} sınıfı exploit uygulanabilir"
                    if f.get("exploit_hint") else "exploit için referanslara bakın"),
                "confidence": "confirmed",
                "evidence": {
                    "cve_id": ev.get("cve_id"),
                    "verification": ev.get("verification"),
                    "references": ev.get("references", []),
                    "exploit_hint": f.get("exploit_hint", ""),
                    "exploit_status": "verified",
                    "detected_from": ev.get("detected_from", ""),
                },
                "source": "cve_verifier",
            })
    _logger.info("[CVE-verify] %d confirmed CVE", summary["count"])
    if confirmed:
        print(f"[CVE] {summary['count']} CVE aktif olarak DOĞRULANDI (nuclei).")

    # Opsiyonel otomatik exploit — yalnız exploitation.enabled açıkken.
    try:
        exploitation_on = bool((cfg.get("exploitation") or {}).get("enabled")) \
            if isinstance(cfg, dict) else False
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "main._verify_and_exploit_cve", _swallowed)
        exploitation_on = False
    if exploitation_on and confirmed:
        exploitable = []
        for f in confirmed:
            vt = f.get("exploit_hint") or map_cve_to_vuln_type(f.get("detail", ""))
            if vt:
                exploitable.append({**f, "vuln_type": vt})
        if exploitable:
            try:
                from websecure.core.exploit_orchestrator import exploit_from_results
                from websecure.core.phases._offensive import publish_exploit_successes
                # Dönüş eskiden atılıyordu → doğrulanmış CVE'nin başarılı exploit'i
                # (shell/cred/ATO) rapora hiç girmiyordu.
                _ex = exploit_from_results(
                    scan_results={"findings": exploitable, "target": url}, cfg=cfg)
                _n_ok = publish_exploit_successes(_ex)
                _logger.info("[CVE-verify] %d confirmed CVE exploit denemesine gönderildi "
                             "(%d başarılı, rapora eklendi)", len(exploitable), _n_ok)
            except Exception as exc:
                _logger.debug("[CVE-verify] exploit yönlendirme hata: %r", exc)


def _prioritize_endpoints(url, results):
    """Endpoint listesini temizler (junk/stream) ve Plan-B onceliklendiricisiyle siralar."""
    endpoints = list(results.get("endpoints", [])) or [url]

    # Defense-in-depth: crawler artefaktı çöp URL'leri (özyinelemeli urljoin,
    # /[pagePath] route-şablonları, %5c kaçışları) enjeksiyon havuzuna sokma —
    # ingestion'da elenmiş olmalı ama burada da süz ki Tor üzerinde boşa
    # istek/zaman harcanmasın. Hepsi çöpse url'e düş (boş bırakma).
    try:
        from websecure.core.utils import is_junk_url as _is_junk, is_streaming_endpoint as _is_stream
        # Çöp (crawler-artefaktı) + socket.io/SSE/long-poll transport uçları
        # enjeksiyon havuzundan çıkar: ikincisi payload yansıtmaz, Tor'da ~45s
        # asılı kalır (verim sıfır). ws_fuzz socket.io'yu kendi keşfedip test eder.
        _clean_eps = [e for e in endpoints if not _is_junk(e) and not _is_stream(e)]
        if _clean_eps:
            if len(_clean_eps) != len(endpoints):
                _logger.info(
                    "[main] %d çöp/stream endpoint enjeksiyon havuzundan elendi (%d→%d)",
                    len(endpoints) - len(_clean_eps), len(endpoints), len(_clean_eps)
                )
            endpoints = _clean_eps
    except Exception as _je:
        _logger.debug(f"[main] is_junk_url/stream filtresi atlandı: {_je!r}")

    # Plan B (B8): Smart endpoint prioritization — re-rank after crawl
    if _PLAN_B_AVAILABLE and _EndpointPrioritizer is not None and len(endpoints) > 1:
        try:
            # Fix 5: Build method_map from forms_meta so POST endpoints score higher
            _method_map: dict[str, list] = {}
            for _fm in results.get("forms_meta", []) or []:
                _fm_action = _fm.get("action") or ""
                _fm_method = (_fm.get("method") or "GET").upper()
                if _fm_action and _fm_method != "GET":
                    _method_map.setdefault(_fm_action, []).append(_fm_method)

            _prioritizer = _EndpointPrioritizer()
            _ranked = _prioritizer.rank(endpoints, method_map=_method_map)
            # Re-order endpoints: critical/high first
            _grouped = _prioritizer.group_by_priority(_ranked)
            _ordered_eps = (
                [e.url for e in _grouped["critical"]]
                + [e.url for e in _grouped["high"]]
                + [e.url for e in _grouped["medium"]]
                + [e.url for e in _grouped["low"]]
            )
            # Preserve any endpoints not ranked (e.g. no params)
            _seen_set = set(_ordered_eps)
            _ordered_eps += [u for u in endpoints if u not in _seen_set]
            endpoints = _ordered_eps
            results["endpoint_priority_summary"] = {
                "critical": len(_grouped["critical"]),
                "high": len(_grouped["high"]),
                "medium": len(_grouped["medium"]),
                "low": len(_grouped["low"]),
                "total": len(_ranked),
            }
            _logger.info(
                f"[PlanB/B8] Prioritized {len(_ranked)} endpoints: "
                f"critical={len(_grouped['critical'])} high={len(_grouped['high'])}"
            )
            print(
                f"[B8] Endpoint priority: critical={len(_grouped['critical'])} "
                f"high={len(_grouped['high'])} medium={len(_grouped['medium'])}"
            )
        except Exception as _ep_exc:
            _logger.debug(f"[PlanB] EndpointPrioritizer error: {_ep_exc!r}")


def _scoring_context(ctx) -> dict:
    """Skorlamanın tarama bağlamı: kimlikli tarama (PR:L) ve WAF varlığı (AC:H)."""
    if ctx is None:
        return {"auth_required": False, "waf_detected": False}
    waf = getattr(ctx, "waf_profile", None)
    return {
        "auth_required": bool(getattr(ctx, "authenticated", False)),
        "waf_detected": bool(getattr(waf, "detected", False)) if waf is not None else False,
    }


def _collect_and_verify_findings(results, ctx=None):
    """Kova bulgulari + OAST olaylari -> gercek bulgu filtresi -> verify_and_score; kanit zincirleri.

    Tarama boyunca TEK doğrulama + CVSS skorlaması buradadır ve gerçek kimlik/WAF
    bağlamıyla yapılır (eskiden bağlamlı skor bir fazda yapılıp atılıyor, rapor bu
    bağlamsız skoru gösteriyordu)."""
    buckets = get_bucket_results()

    all_dicts = []      # (kova, kayıt)
    for _k, _lst in (buckets or {}).items():
        if isinstance(_lst, list):
            for _it in _lst:
                if isinstance(_it, dict):
                    all_dicts.append((_k, _it))

    # OAST event'lerini TÜM kayıtlardan topla (filtrelemeden önce — event
    # taşıyan kayıt elensin istemeyiz).
    oast_events = []
    for _k, _it in all_dicts:
        evs = _it.get("events")
        if isinstance(evs, list):
            for _ev in evs:
                if isinstance(_ev, dict):
                    oast_events.append(_ev)

    # get_bucket_results() TÜM kovaları döndürür: errors/meta/phase_error, faz zaman
    # aşımı ve nmap port satırları dahil. Bunlar skorlanınca `final`e sahte CVSS ile
    # "bulgu" olarak giriyordu (circlecoffee: "phase_timeout — info", "Açık port 80").
    # Neyin bulgu olduğuna tek yerde reporting.is_reportable_finding karar verir.
    all_findings = [_it for _k, _it in all_dicts if is_reportable_finding(_k, _it)]
    _n_dropped = len(all_dicts) - len(all_findings)
    if _n_dropped:
        _logger.debug(
            "[main] %d bulgu-olmayan kayıt (errors/meta/timeout) skorlamadan elendi",
            _n_dropped,
        )

    final = verify_and_score(all_findings, oast_events, **_scoring_context(ctx))
    if not oast_events:
        _oast_types = {"SSRF", "XXE", "SSRF/XXE", "Server-Side Request Forgery",
                       "XML External Entity", "Blind SSRF"}
        _n_oast_dep = sum(1 for f in final if isinstance(f, dict) and f.get("type") in _oast_types)
        if _n_oast_dep:
            _logger.warning(
                "[main] %d SSRF/XXE bulgusu bant-dışı (OAST) doğrulanamadı: OAST sunucusu yok. "
                "config.json 'oast.interactsh_url' ile etkinleştirin.", _n_oast_dep)

    # Plan B (B9): Evidence chain builder — correlate findings into attack chains
    if _PLAN_B_AVAILABLE and _EvidenceChainBuilder is not None and all_findings:
        try:
            _chain_builder = _EvidenceChainBuilder()
            _chain_builder.annotate_results(results)
            chains = results.get("attack_chains", [])
            if chains:
                _logger.info(f"[PlanB/B9] Built {len(chains)} attack chains")
                print(f"[B9] Attack chains: {len(chains)} correlation(s) found")
                critical_chains = [c for c in chains if c.get("chain_severity") == "Critical"]
                if critical_chains:
                    print(f"  [!!] Critical chains: {len(critical_chains)}")
                    for c in critical_chains[:3]:
                        print(f"      - {c['title']} (score={c['chain_score']})")
        except Exception as _cb_exc:
            _logger.debug(f"[PlanB] EvidenceChainBuilder error: {_cb_exc!r}")
    return buckets, final


def _write_reports(cfg, url, results, detailed, mode, session, buckets, final):
    """Rapor yukunu (kovalar + meta) kurar ve perform_reporting ile yazar."""
    report_payload = dict(results)
    report_payload.update(get_bucket_results())
    report_payload.update(buckets)
    # Bucket'lardan nmap/tls/discovery verilerini açıkça al
    _bkts = get_bucket_results()
    # meta kovası add_result("meta", …) kayıtlarının listesidir (aşama atlama
    # nedenleri, kimlik durumu, profil). Eskiden {target,mode,detailed} ile EZİLİYOR,
    # rapor atlanan aşamaları hiç göremiyordu → birleştir, aşamaları koru.
    _meta = coerce_meta([results.get("meta"), _bkts.get("meta")],
                        target=url, mode=mode, detailed=detailed)
    try:
        from websecure.core.live_monitor import get_live_monitor  # noqa: PLC0415
        _block = get_live_monitor().totals()
    except Exception as _lm_exc:  # noqa: BLE001 — sayaç yoksa rapor yine yazılır
        _logger.debug("[main] canlı monitör sayaçları okunamadı: %r", _lm_exc)
        _block = {}
    report_payload.update({
        "meta": _meta,
        # Canlı monitörün istek/WAF-engel/IP-rotasyon sayaçları — rapordaki
        # Engelleme tablosu (eskiden 5029 ban rapora hiç yansımıyordu).
        "block_summary": _block,
        "final": final,
        # 'final' burada verify_and_score'un ürettiği TAM konsolide listedir →
        # otoriter işaretle ki rapor katmanı (html_dashboard/_iter_findings) onu
        # tek-kaynak kabul edip ham kovalarla yeniden agregasyona gitmesin.
        "_final_authoritative": True,
        "phase_timings": results.get("phase_timings", {}),
        "crawl_summary": results.get("crawl_summary"),
        "security_headers_summary": results.get("security_headers_summary"),
        "port_scan_summary": results.get("port_scan_summary"),
        "discovery_summary": results.get("discovery_summary"),
        # Nmap: bucket veya results'tan
        "nmap": _bkts.get("nmap") or results.get("nmap") or results.get("port_scan") or [],
        # TLS: bucket veya results'tan; _e_table_tls_headers normalize eder
        "tls": _bkts.get("tls") or results.get("tls") or [],
        "tls_summary": results.get("tls_summary") or [],
        # Discovery: bucket'lardan
        "discovery": _bkts.get("discovery") or results.get("discovery") or [],
        "files_discovered": _bkts.get("files_discovered") or results.get("files_discovered") or [],
        # Plan B data
        "attack_chains": results.get("attack_chains") or [],
        "tech_profile": results.get("tech_profile") or {},
        "endpoint_priority_summary": results.get("endpoint_priority_summary") or {},
    })

    out = perform_reporting(session, cfg, report_payload)
    written = (out or {}).get("written", {})
    return written


if __name__ == "__main__":
    # NOT: Eskiden burada bir config sihirbazı (cli.wizard.ConfigWizard, 10 adımlı
    # "ayar formu") ve ikinci/yinelenen bir ToolManager bloğu vardı. Banner'dan ÖNCE
    # çalışıp başlangıcı karıştırıyordu. Kaldırıldı — tüm başlangıç akışı (banner →
    # harici araç seçimi → Tor/proxy/auth) artık tek yerde, main() içinde:
    #   _print_banner() → _startup_phase() [ToolManager.ask_user_interactive] →
    #   setup_tor() / setup_auth() / setup_proxy().
    # Sihirbaza hâlâ `--wizard` flag'i ile erişilebilir (main() içinde, opt-in).
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Kullanıcı tarafından iptal edildi (Ctrl+C).")
    except Exception as e:
        print(f"\n[!] Kritik Hata: {e}")
        import traceback
        traceback.print_exc()
    finally:
        # Emergency Report Save — SADECE normal raporlama yapılmadıysa (Ctrl+C /
        # tarama ortası çökme). Normal akışta _run_scan_phases sonunda rapor zaten
        # üretildi (_REPORTING_DONE=True) → burada İKİNCİ kez raporlama yapma;
        # aksi halde kullanıcı "Tamamlandı" sonrası tekrar "Raporlama süreci" görür.
        _res = globals().get("results")
        _cfg = globals().get("cfg")
        if globals().get("_REPORTING_DONE"):
            pass  # rapor zaten kaydedildi, sessizce geç
        elif _res and _cfg:
            print("\n[!] Raporlama süreci (Safety Net)...")
            try:
                import websecure.core.reporting as _rep_safe
                # Merge bucket results (findings added during scan) into the payload
                # noinspection PyBroadException
                try:
                    _bucket_data = get_bucket_results()
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "main.<module>", _swallowed)
                    _bucket_data = {}
                _payload = dict(_res)
                if _bucket_data:
                    _payload.update(_bucket_data)
                # "meta" may be a list (from add_result("meta", {...}) calls) — coerce to dict
                _payload["meta"] = coerce_meta(_payload.get("meta"), interrupted=True)
                _rep_safe.perform_reporting(None, _cfg, _payload)
                print("[+] Raporlar başarıyla kaydedildi.")
            except Exception as _re:
                print(f"[!] Rapor kaydetme hatası: {_re}")

    # Keep window open. First flip the global kill-switch so ANY orphaned
    # background daemon (e.g. a detached crawler) stops issuing requests
    # immediately — otherwise it keeps crawling/printing while we block on
    # stdin, which looks like "the scan is still running for hours".
    try:
        from websecure.core.http import signal_scan_over as _sso
        _sso()
    except Exception as _sso_e:
        _logger.debug(f"[main] signal_scan_over unavailable: {_sso_e!r}")

    try:
        sys.stdout.write("\n[i] Cikmak icin Enter'a basin...\n")
        sys.stdout.flush()
        sys.stdin.readline()
    except (EOFError, KeyboardInterrupt, UnicodeDecodeError, OSError) as _fix_e:
        _logger.debug(f"[main] {type(_fix_e).__name__}: {_fix_e!r}")
