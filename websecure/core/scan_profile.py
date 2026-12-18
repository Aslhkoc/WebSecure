"""
websecure.core.scan_profile
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Profil seçme/uygulama yardımcıları.

Profil sistemi ProfileRegistry (core/profiles.py) üzerinden 7 yerleşik profil
sunar: aggressive, stealth, cicd, bug_bounty, compliance, api_only,
authenticated (+ kullanıcının ~/.websecure/profiles/ altındaki YAML profilleri).
Hepsi hem interaktif menüden (_offer_scan_profile_and_confirm) hem komut
satırından (apply_profile_by_name) seçilebilir. Profillerin TEK uygulaması
core/profiles.py'dedir; burada yedek kopya tutulmaz.
"""
from __future__ import annotations

import logging
from websecure.core.utils.helpers import as_float

_logger = logging.getLogger(__name__)

# Tahminde kullanılan kaba iş yükü: aktif tarama başına ~2000 istek.
_BASELINE_REQUESTS = 2000


# ---------------------------------------------------------------------------
# Tahmin
# ---------------------------------------------------------------------------

def _estimate_minutes(config: dict, profile: str) -> tuple[int, int]:
    """Profilin GERÇEK ayarlarından (anti_blocking.http.rps, açık fazlar) süre aralığı."""
    cfg = config if isinstance(config, dict) else {}
    ab_http = (cfg.get("anti_blocking") or {}).get("http") or {}
    rps = as_float(ab_http.get("rps"), 0.0)
    if rps <= 0.0:
        rps = 10.0
    base_sec = _BASELINE_REQUESTS / rps
    off = cfg.get("offensive") or {}
    disc_over = 8 * 60 if bool((off.get("ffuf") or {}).get("enabled", True)) else 0
    of_count = sum(1 for v in off.values() if isinstance(v, dict) and bool(v.get("enabled")))
    prof = profile.lower() if isinstance(profile, str) else ""
    off_over = of_count * (90 if prof in ("aggressive", "stealth") else 45)
    sec = base_sec + disc_over + off_over
    lo = int(max(1, round((sec / 60.0) * 0.8)))
    hi = int(max(1, round((sec / 60.0) * 1.4)))
    if hi <= lo:
        hi = lo + 1
    return (lo, hi)


def _offer_scan_profile_and_confirm(cfg: dict) -> tuple[str, dict]:
    """
    Kullaniciya tarama profilini sorar ve cfg'yi buna gore ayarlar.

    Profil sistemi v2.0: 7 yerlesik profil + YAML ozel profiller.
    """

    def _prompt(msg: str, default: str) -> str:
        try:
            val = input(msg)
            s = (val if isinstance(val, str) else "").strip()
            return s if s != "" else default
        except EOFError:
            _logger.info("[ScanProfile] Non-interactive mod tespit edildi — varsayilan secim: '%s'", default)
            return default

    def _get_apply_active_profile():
        try:
            from websecure.core.utils import apply_active_profile
            return apply_active_profile
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.scan_profile._get_apply_active_profile", _swallowed)
            return lambda c: c

    # Profil secenekleri: (numara, profil_id, etiket, aciklama)
    MENU_ENTRIES = [
        ("1", "aggressive",    "Agresif",           "Tam kapsam + maksimum hiz (~30 dk)"),
        ("2", "stealth",       "Stealth",            "Agresifle ayni tam kapsam + anonimlik (Tor, ~1-4 saat)"),
        ("3", "cicd",          "CI/CD Pipeline",     "Hizli kritik tarama, < 5 dk"),
        ("4", "bug_bounty",    "Bug Bounty",         "Min. false positive, OOB/OAST, WAF bypass (~90 dk)"),
        ("5", "compliance",    "Uyumluluk Denetimi", "OWASP Top 10 + PCI-DSS/HIPAA/ISO27001 (~60 dk)"),
        ("6", "api_only",      "API-Only",           "Sadece REST/GraphQL/gRPC yuzey (~25 dk)"),
        ("7", "authenticated", "Kimlik Dogrulamali", "Login -> token -> tam tarama (~60 dk)"),
    ]

    # Ek YAML profilleri listele
    try:
        from websecure.core.profiles import get_registry
        registry = get_registry()
        builtin_ids = {e[1] for e in MENU_ENTRIES}
        extra_profiles = [
            name for name in registry.list() if name not in builtin_ids
        ]
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.scan_profile._offer_scan_profile_and_confirm", _swallowed)
        extra_profiles = []

    while True:
        print("\n[?] Tarama Profili:")
        print("-" * 60)
        for num, _pid, label, desc in MENU_ENTRIES:
            print(f"    {num}) {label:<22} - {desc}")

        if extra_profiles:
            print("    --- YAML Ozel Profiller ---")
            for i, name in enumerate(extra_profiles, start=len(MENU_ENTRIES) + 1):
                print(f"    {i}) {name}")

        print("-" * 60)
        sel = (_prompt("Seciminiz [1-7, varsayilan=1]: ", "1") or "1").strip()

        # YAML profil secimi
        try:
            sel_int = int(sel)
            if sel_int > len(MENU_ENTRIES) and extra_profiles:
                extra_idx = sel_int - len(MENU_ENTRIES) - 1
                if 0 <= extra_idx < len(extra_profiles):
                    profile_id = extra_profiles[extra_idx]
                    try:
                        from websecure.core.profiles import apply_profile
                        cfg = apply_profile(profile_id, cfg)
                    except Exception as _fix_e:
                        _logger.warning(
                            "[scan_profile] YAML profil '%s' uygulanamadi: %r",
                            profile_id, _fix_e,
                        )
                    return profile_id, cfg
        except (ValueError, TypeError) as _fix_e:
            _logger.debug(f"[core.scan_profile] {type(_fix_e).__name__}: {_fix_e!r}")

        # Yerlesik profil secimi
        matched = next((e for e in MENU_ENTRIES if e[0] == sel), None)
        if not matched:
            print("Gecersiz secim. Lutfen listeden bir numara secin.")
            continue

        _, profile_id, label, desc = matched

        # Profile-specific onay mesaji
        if profile_id == "aggressive":
            lo, hi = _estimate_minutes(cfg, "aggressive")
            print(f"\n[*] {label} secildi. Yaklasik {lo}-{hi} dakika surebilir.")
        elif profile_id == "stealth":
            lo, hi = _estimate_minutes(cfg, "stealth")
            print(f"\n[*] {label} secildi. Agresifle ayni tam kapsam (~{lo * 3}-{hi * 8} dk, Tor hizinda).")
            print("    Tor/proxy zorunlu, gercek IP/parmak izi sizmaz, insan benzeri gecikme.")
        elif profile_id == "cicd":
            print(f"\n[*] {label} secildi. Hedef: < 5 dk, sadece Critical/High.")
            print("    SQLMap, nmap, subdomain ve icerik kesfi devre disi.")
        elif profile_id == "bug_bounty":
            print(f"\n[*] {label} secildi. Min. false positive, OAST aktif, WAF bypass.")
            print("    Sadece yuksek guvenli (dogrulanmis) Critical/High bulgular raporlanir.")
        elif profile_id == "compliance":
            print(f"\n[*] {label} secildi.")
            print("    OWASP Top 10 + PCI-DSS/HIPAA/ISO27001 uyumluluk raporu uretilecek.")
        elif profile_id == "api_only":
            print(f"\n[*] {label} secildi.")
            print("    Sadece REST/GraphQL/gRPC yuzey. Nmap/subdomain devre disi.")
        elif profile_id == "authenticated":
            print(f"\n[*] {label} secildi.")
            print("    Giris bilgileri: config auth.* (login_url/username) + WS_PASSWORD; ya da --wizard.")
        else:
            print(f"\n[*] {label} secildi.")

        ans = (_prompt("Devam? [D]evam / [B]asa don: ", "D") or "D").lower()
        if ans.startswith("b"):
            continue

        # Profili uygula (tek kaynak: ProfileRegistry)
        from websecure.core.profiles import apply_profile
        cfg = apply_profile(profile_id, cfg)

        # Sync scan_profile setting so apply_active_profile re-applies the SAME profile
        cfg.setdefault("settings", {})["scan_profile"] = profile_id
        apply_active_profile = _get_apply_active_profile()
        cfg = apply_active_profile(cfg)
        return profile_id, cfg


def _pick_from_config(cfg: dict, key: str, default=None):
    v = cfg.get(key)
    return default if v is None else v


def _choose_mode_from_config(config: dict | None) -> str:
    """Mode seçimi."""
    from websecure.core.phases._context import ScanMode

    def _normal():
        return ScanMode.NORMAL

    def _detailed():
        return ScanMode.DETAILED

    def _deep():
        return ScanMode.DEEP

    if not config:
        return _normal()

    m = str((config.get("mode") or "")).strip().lower()
    alias = {"auth": "authenticated", "kimlikli": "authenticated",
             "detaylı": "detailed", "detayli": "detailed", "derin": "deep"}
    if m in alias:
        m = alias[m]
    if m in (ScanMode.NORMAL, ScanMode.DETAILED, ScanMode.AUTHENTICATED, ScanMode.DEEP):
        return m

    prof = ((config.get("settings") or {}).get("scan_profile") or "").strip().lower()
    if prof == "detailed":
        return _detailed()
    # Tam-güç profiller (aggressive, stealth) aynı kapsamla → DEEP. Stealth'in
    # farkı yalnız gizliliktir; eskiden NORMAL'e düşüyordu.
    if prof in ("deep", "aggressive", "stealth"):
        return _deep()
    return _normal()


def apply_profile_by_name(name: str, cfg: dict) -> dict:
    """
    Profil adina gore cfg'yi uygular.
    Yeni ProfileRegistry sistemine kopru — geri uyumlu public API.

    Desteklenen profil adlari:
      aggressive, stealth, cicd, bug_bounty, compliance, api_only, authenticated
      + ~/.websecure/profiles/ altindaki kullanici YAML profilleri
    """
    from websecure.core.profiles import apply_profile
    return apply_profile(name, cfg)


__all__ = [
    "_estimate_minutes",
    "_offer_scan_profile_and_confirm",
    "_pick_from_config",
    "_choose_mode_from_config",
    "apply_profile_by_name",
]
