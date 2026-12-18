"""Zamanlama politikası: faz timeout/öncelik tabloları, watchdog son anı, _safe faz sarmalayıcı, Phase.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import re
import threading
import time as _t
import traceback
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from urllib.parse import urlparse
from websecure.core.reporting import add_result
from websecure.core.phases._procs import (
    _SCAN_CANCEL,
    kill_phase_children,
)
from websecure.core.phases._common import (
    _logger,
    _proxy_from_config,
    attack_targets,
)


# ----------------------------- Kritik hata işaretleme (no try/except) -----------------------------


# ----------------------------- Faz çalıştırma izolasyonu (no try/except) -----------------------------

# Per-phase timeout overrides. Phases not listed here use _DEFAULT_PHASE_TIMEOUT.
# Timeouts are intentionally tight — aggressive mode must finish in a reasonable time.
_PHASE_TIMEOUTS: Dict[str, int] = {
    # ── Heavy external tools ───────────────────────────────────────────────
    "port_scan":         2700,   # nmap two-stage aggressive=25min, stealth T1=45min
    "portscan":          2700,
    "sqlmap":             600,   # time-based blind SQL injection
    "passive_recon":      600,   # OSINT APIs + DNS + cert lookups
    "amass":              600,
    "nuclei":             480,   # many templates
    "subdomain":          480,
    "owasp_and_nuclei":   480,
    "feroxbuster":        420,   # recursive dir brute-force
    "ffuf":               480,   # content + file fuzzing (stealth'te _safe() 3x uygular)
    # ── Crawlers / probers ─────────────────────────────────────────────────
    "discovery":          240,
    "katana":             180,
    "browser_crawler":    180,
    "js_analysis":        150,
    "httpx_probe":        120,
    # ── Active injection scanners (have their own internal budgets) ────────
    "ssti":               260,   # internal _SCAN_BUDGET_S = 240s
    "xss":                240,
    "dalfox_verify":      180,
    "nosqli":              90,   # internal JS_PHASE_BUDGET = 25s
    "idor":                90,
    "sqli":               360,   # asıl SQLi fazı: error/boolean/time/OOB/stacked/second-order + formlar
    # ── Medium active scanners ─────────────────────────────────────────────
    "csrf":               120,
    "lfi":                300,   # kök + 40'a kadar parametreli uç nokta
    "cmdi":               360,   # param başına ~370 payload + time-based doğrulama
    "xxe":                120,
    "ssrf":               120,
    "jwt":                120,
    "dom_xss":            240,   # tarayıcı tabanlı; sayfa başına render
    "races":              120,
    "race_condition":     120,
    "mass_assignment":    120,
    "polyglot_probe":     120,   # values.txt polyglot surface triage
    "auth_matrix":        120,
    "prototype_pollution": 90,
    "scanners.ssrf_xxe":  300,   # keşfedilen tüm parametreli uç noktalar
    "scanners.request_smuggling": 120,
    "scanners.graphql":    90,
    "scanners.graphql_attacks": 90,
    "scanners.ws_fuzz":    90,
    "scanners.file_upload": 90,
    "scanners.tls":        90,
    # ── Fast / light scanners ──────────────────────────────────────────────
    "waf_detect":          60,
    "waf_fingerprint":     60,
    "headers_scanner":     90,
    "session_scanner":     90,
    "cors":                90,
    "crlf_injection":      90,
    "server_injection":   300,   # iç bütçe 260s (offensive.server_injection.budget_seconds)
    "web_cache":          180,   # iç bütçe 150s (offensive.web_cache.budget_seconds)
    "plugins":            600,   # iç toplam bütçe 540s; plugin başına offensive.plugins.budget_seconds
    "open_redirect":       90,
    "subdomain_takeover":  90,
    "active_verification": 240,
    "llm_verification":    360,
    "correlation":         60,
    "reporting":           60,
    "exploit_orchestrator": 120,
    "chain_reactor":        120,
    "oast_active":          300,
}
_DEFAULT_PHASE_TIMEOUT = 120  # 2 min default (was 5 min — too long for light scanners)

# Phases whose watchdog stays UNLIMITED under no_timeout. These are legitimately
# long recon/offensive tools that may run a long time but make steady progress;
# abandoning them mid-work would defeat the user's "full power" intent (nmap
# özellikle: anonimlik/zaman için kısıtlanmaz). Their subprocesses are still
# bounded by effective_timeout (generous-finite), so even these cannot hang the
# scan forever — we only avoid prematurely abandoning a phase that IS progressing.
# Every OTHER phase gets a generous-but-finite watchdog under no_timeout so a hung
# in-process await auto-advances instead of freezing until the user hits Ctrl+C.
_NO_TIMEOUT_UNBOUNDED_PHASES: set = {
    "port_scan", "portscan",          # nmap — full-power priority
    # NOT: "sqlmap" KASITLI ÇIKARILDI (kullanıcı talebi 2026-06-15) — sqlmap artık
    # FİRM zaman bütçesiyle sınırlı (_resolve_sqlmap_budget); no_timeout modunda bile
    # sınırsız koşmaz. Gücü kısılmaz (level/risk/threads/tamper aynen), yalnız toplam
    # süresi tavanlanır → tarama her zaman biter ve raporunu yazar.
    "nuclei", "owasp_and_nuclei",
    "amass", "subdomain", "passive_recon",
}
# Watchdog failsafe = configured × this (min 600s) for non-unbounded phases when
# no_timeout is on. Large on purpose: only a genuine hang trips it.
_NO_TIMEOUT_WATCHDOG_FACTOR = 6

# TOR/PROXY-FARKINDA WATCHDOG (2026-06-21). Tor/SOCKS üzerinde HER istek 10-30x
# yavaştır; bir saldırı tarayıcısı onlarca-yüzlerce payload gönderir → sabit
# 600-720s failsafe MEŞRU İLERLEYEN fazı erkenden öldürür. Gerçek bir taramada
# (preview.owasp-juice.shop, Tor+Stealth) idor/xxe/lfi/ssrf/ssti/graphql/race/
# mass_assignment/cors/crlf/prototype_pollution dahil ~23 offensive faz tam da bu
# yüzden "exceeded …s — skipped" ile atlandı; saldırı yüzeyi neredeyse hiç
# denenmedi. Çözüm: Tor aktifken SALDIRI fazlarının failsafe'ini bu çarpanla
# büyüt (içteki her istek zaten _floor_request_timeout ile sınırlı olduğundan
# gerçek bir donma yine yakalanır — yalnız "yavaş ama ilerliyor" fazı kesmeyiz).
# DISCOVERY/RECON fazlarına UYGULANMAZ: onlar kısmi sonuç döndürür ve süreleri
# büyürse offensive aşaması daha da geç başlar (bağımlı zincir). Direkt bağlantıda
# (tor_active=False) ÇARPAN 1 → davranış ve benchmark AYNEN korunur.
_TOR_WATCHDOG_FACTOR = 4
# Tor'da saldırı fazı failsafe tabanı (sn) — 600s Tor'da bir-iki istekte biter.
_TOR_OFFENSIVE_WATCHDOG_FLOOR = 1800

# STEALTH-FARKINDA WATCHDOG (2026-06-22). Stealth profili Tor gibi YAVAŞTIR:
# düşük RPS + rastgele insan-benzeri gecikme + ~20 offensive faz global AIMD
# admission gate'i paylaşır → her faz efektif ~0.5 req/s ile ilerler ve sabit
# 600/720s failsafe meşru-ilerleyen fazı erkenden "exceeded — skipped" ile atar.
# (juice-shop staging DIRECT+Stealth taramasında xxe/lfi/ssrf/crlf/file_upload/
# graphql/cors/tls/mass_assignment/prototype_pollution/race/auth_matrix/
# business_logic dahil ~20 faz tam da bu yüzden atlandı — Tor KAPALIYDI, bu yüzden
# yukarıdaki Tor boost'u devreye girmedi.) Tor zaten ayrıca boost'lanır; Tor
# YOKKEN stealth de aynı muameleyi alır. NORMAL/AGRESİF profilde + doğrudan
# bağlantıda bu dal HİÇ çalışmaz → benchmark ve varsayılan davranış AYNEN korunur.
_STEALTH_WATCHDOG_FACTOR = 4
_STEALTH_OFFENSIVE_WATCHDOG_FLOOR = 1800

# ---------------------------------------------------------------------------
# STAGED + BACKGROUND execution model (Madde 4 — Adım B)
# ---------------------------------------------------------------------------
# Eski katı `_PARALLEL_GROUPS` (gruplar SIRALI; bağımsız-yavaş iş tüm taramayı
# serileştiriyordu — amass en başta crawl'ı, sqlmap/port en sonda offensive'i
# bekletiyordu) yerine bağımlılık-farkında model:
#
#   • DEPENDENT ZİNCİR aşamalı koşar (sıra korunur):
#       Aşama 0: waf_detect (profil)  →  Aşama 1: keşif/crawl (forms_meta+endpoint)
#       →  Aşama 2: saldırı (offensive — keşif sonuçlarını TÜKETİR)
#       →  Aşama 3: finalizer'lar (exploit/oast/skorlama/rapor — TÜM bulguları okur)
#   • BACKGROUND (bağımsız) fazlar EN BAŞTA başlar ve TÜM aşamalarla ÖRTÜŞÜR;
#     finalizer'lardan ÖNCE join edilir. Ana duvar-saati kazancı buradan gelir.
#
# Birleşik istek hacmi global AIMD admission gate (Adım A, core/http.py) ile
# sağlıklı tutulur → bağımsız fazları erkenden başlatmak hedefi dövmez.
#
# Sınıflandırılmamış HER etkin faz güvenli varsayılan olarak Aşama 2'ye düşer
# (catch-all) → hiçbir faz sessizce atlanmaz.

# Ön aşama — arka plan şeridi BAŞLAMADAN koşan sessiz keşif. Gerçek tarayıcı
# (Playwright) SOCKS kimliği veremediği için Tor'da Python araçlarıyla AYNI çıkış
# devresini paylaşır; ffuf/feroxbuster/nuclei/sqlmap aynı anda başlarsa her yeni
# çıkış IP'si saniyeler içinde WAF'a yasaklanır ve tarayıcı yalnız engel sayfası
# görür → SPA formları ve sitenin arka ucu (Supabase vb.) hiç keşfedilmez
# (circlecoffee 2026-12-13: 3 yeniden denemede de 403). Kapsam değişmez, yalnız sıra.
_STAGE_PRE_BACKGROUND: List[str] = ["browser_crawler"]

# Aşama 0 — WAF tespiti (hızlı, profili kurar; offensive payload seçimini etkiler)
_STAGE_WAF: List[str] = ["waf_detect"]

# Aşama 1 — keşif/crawl: offensive'in tükettiği endpoint + forms_meta yüzeyini üretir
_STAGE_DISCOVERY: List[str] = [
    "katana", "discovery", "http_crawler_orchestrator",
    "js_analysis", "httpx_probe", "fuzz_param_discovery",
]

# BACKGROUND — dependent zincirden BAĞIMSIZ; baştan başlar, her aşamayla örtüşür,
# finalizer'lardan önce join edilir. (amass subdomain.py içinden çağrılır.)
_BACKGROUND_PHASES: List[str] = [
    "subdomain", "passive_recon", "port_scan", "sqlmap",
    "nuclei", "ffuf", "feroxbuster",
]

# Aşama 3 — finalizer'lar: TÜM bulgular (background dahil) tamamlandıktan SONRA,
# SIRAYLA koşar (exploit found-vuln'leri sömürür → oast OOB doğrular → skorla → rapor).
_FINALIZER_PHASES: List[str] = [
    # polyglot_probe bir TRİYAJ sinyalidir (onaylı zafiyet değil): dedike
    # tarayıcılar (sqli/lfi/xss…) BİTTİKTEN sonra koşar ve onların zaten
    # doğruladığı parametreleri atlar → aynı açık iki bulgu olmaz. Eskiden
    # Aşama-2'de yarışıyordu; sonuç hangi fazın önce bittiğine bağlıydı.
    "polyglot_probe",
    "exploit_orchestrator", "oast_verification", "active_verification",
    "llm_verification", "correlation", "reporting",
]

# Aşama 2 (saldırı) = bu sınıflara girmeyen TÜM etkin fazlar (catch-all).
_NON_OFFENSIVE_PHASES: set = (
    set(_STAGE_PRE_BACKGROUND) | set(_STAGE_WAF) | set(_STAGE_DISCOVERY)
    | set(_BACKGROUND_PHASES) | set(_FINALIZER_PHASES)
)

# Aşama-içi ve background havuz genişlikleri (gerçek istek throttle'ı AIMD gate'tir;
# bunlar yalnız thread/bellek baskısını sınırlar).
_STAGE_MAX_WORKERS = 8
_BACKGROUND_MAX_WORKERS = 6

# Faz ÖNCELİĞİ (Madde 4 — Adım D). Bir aşama içindeki fazlar bu ağırlığa göre
# (YÜKSEK önce) gönderilir → yüksek-değerli/yüksek-severity scanner'lar havuz
# slotlarını ilk kapar. Tarama erken kesilirse (global deadline / Ctrl+C) en
# değerli bulgular ÖNCE elde edilmiş olur. Sıralama yalnız gönderim sırasını
# etkiler (eşzamanlı koşum + AIMD throttle aynı); doğruluk etkisi yoktur.
_PHASE_PRIORITY: Dict[str, int] = {
    # RCE / kritik etki sınıfı
    "cmdi": 95, "ssti": 95, "lfi": 92, "ssrf": 92, "xxe": 90,
    "scanners.ssrf_xxe": 92, "scanners.file_upload": 90,
    "scanners.request_smuggling": 88,
    # Yüksek-etki enjeksiyon / erişim kontrolü
    "xss": 85, "sqli": 86, "nosqli": 85, "jwt": 84, "idor": 84, "auth_matrix": 84,
    "mass_assignment": 82, "open_redirect": 80,
    "crlf_injection": 80, "prototype_pollution": 80, "cors": 78,
    "server_injection": 86,
    "web_cache": 70,
    "scanners.graphql": 78, "scanners.graphql_attacks": 78,
    "races": 76, "race_condition": 76, "dom_xss": 75,
    # Görünür enjeksiyon kullanıcı tarafından bilerek istendi → Stage-2'de erken
    # gönderilsin ki kullanıcı izlemeye hemen başlasın (eşzamanlılık aynı).
    # Orta
    "scanners.tls": 55, "scanners.ws_fuzz": 55, "param_pollution": 55,
    "business_logic": 55, "clickjacking": 50, "waf_bypass_validate": 50,
    "subdomain_takeover": 50,
    # Düşük / en son (pasif veya türev)
    "headers_scanner": 35, "session_scanner": 35, "waf_fingerprint": 35,
    "polyglot_probe": 30, "dalfox_verify": 25,
    # OAST: önce aktif OOB enjeksiyon, sonra callback doğrulama (poll) — scanner'lardan
    # sonra, exploit/zincir türevlerinden önce. Yüksek sayı = daha erken.
    "oast_active": 22, "oast_verification": 18,
    # Exploit/zincir türev fazları EN SON — tüm scanner bulguları birikmeli
    "exploit_orchestrator": 15, "chain_reactor": 12,
}
_DEFAULT_PHASE_PRIORITY = 50


# ---------------------------------------------------------------------------
# OFFENSIVE HEDEF ÖNCELİKLENDİRME + BÜTÇE (2026-06-22)
# ---------------------------------------------------------------------------
# Problem: büyük sitelerde keşif 400-500+ "endpoint" bulur ama bunların ÇOĞU
# statik JS/CSS/asset ve enjeksiyon yüzeyi OLMAYAN SPA-route'larıdır. Offensive
# tarayıcılar (lfi/ssrf/xxe/sqli/xss/idor…) bu listenin TAMAMINI × her payload
# deneyince faz-watchdog'unu (600-720s) aşıp ATLANIYOR → saldırı yüzeyi hiç
# test edilmiyor (kullanıcının gördüğü ~23 faz "skipped").
#
# Çözüm: offensive aşamasından ÖNCE endpoint'leri ENJEKTE-EDİLEBİLİRLİĞE göre
# önceliklendir (parametreli > form > API > dinamik-yol > statik-asset) ve
# bütçeye göre cap'le. Böylece tarayıcılar EN DEĞERLİ hedefleri ÖNCE ve BÜTÇE
# İÇİNDE test eder, statik gürültüyle zaman harcamaz → fazlar BİTER (atlanmaz).
# Tam liste rapor için `all_endpoints`'te saklanır; offensive sonrası geri yüklenir.
# Cap config: offensive.max_target_endpoints (Tor'da tabanı düşük).

def _offensive_target_score(url: str) -> int:
    """Bir URL'in enjeksiyon-yüzeyi değeri (yüksek = önce test et)."""
    u = str(url or "")
    low = u.lower()
    score = 0
    # En değerli: sorgu parametresi (doğrudan enjekte edilebilir)
    if "?" in u and "=" in u.split("?", 1)[1]:
        score += 100
    # API/REST/GraphQL yüzeyi
    if any(s in low for s in ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/v3/")):
        score += 60
    # Dinamik yol işaretleri (id/sayı/uzantılı dosya)
    if re.search(r"/\d+(?:/|$|\?)", u) or low.split("?", 1)[0].endswith(
            (".php", ".asp", ".aspx", ".jsp", ".json", ".xml", ".do", ".action")):
        score += 30
    # Statik asset = enjeksiyon yüzeyi yok → en sona
    try:
        from websecure.core.utils.net import is_static_asset as _isa
        if _isa(u):
            score -= 80
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._policy._offensive_target_score", _swallowed)
        if low.split("?", 1)[0].endswith(
                (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                 ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4", ".pdf")):
            score -= 80
    return score


def _prioritize_offensive_targets(ctx) -> None:
    """Aşama 1 (keşif) → Aşama 2 (saldırı) köprüsü: endpoints'i enjekte-
    edilebilirliğe göre önceliklendir + bütçeye göre cap'le. Tam liste
    `all_endpoints`'te korunur (offensive sonrası geri yüklenir)."""
    results = getattr(ctx, "results", None)
    if not isinstance(results, dict):
        return
    eps = list(results.get("endpoints") or [])
    if not eps:
        return
    # Havuz bütçe altında olsa da saldırıya yalnız saldırılabilir uçlar gider
    # (statik varlık / artefakt / `_rsc` önbellek anahtarı elenir). Eskiden bu
    # köprü yalnız cap aşılınca çalışıyordu; 46 uçlu circlecoffee hiç süzülmedi.
    clean = attack_targets(eps)
    if clean != eps:
        results["all_endpoints"] = eps  # tam liste rapor için korunur
        results["endpoints"] = clean
        add_result("meta", {
            "stage": "offensive_target_filter",
            "discovered": len(eps),
            "attackable": len(clean),
            "note": "statik varlık, tarayıcı artefaktı ve uygulamaya ulaşmayan "
                    "çerçeve parametreleri (_rsc) saldırı hedeflerinden çıkarıldı",
        })
    eps = clean
    if len(eps) <= 1:
        return
    cfg = getattr(ctx, "config", {}) or {}
    try:
        from websecure.core.http import tor_active as _tor_active
        _tor = bool(_tor_active())
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._policy._prioritize_offensive_targets", _swallowed)
        _tor = False
    _off = (cfg.get("offensive") or {}) if isinstance(cfg, dict) else {}
    try:
        cap = int(_off.get("max_target_endpoints") or 0)
    except (TypeError, ValueError):
        cap = 0
    if cap <= 0:
        cap = 60 if _tor else 150   # makul varsayılan (Tor'da daha az)
    # Form sayfaları + base url her zaman dahil edilsin (yüksek değer).
    _form_urls = {
        str(p.get("url")).split("#")[0]
        for p in (results.get("forms_meta") or [])
        if isinstance(p, dict) and p.get("url")
    }
    base = getattr(ctx, "url", "") or getattr(ctx, "base_url", "") or ""
    _base_netloc = urlparse(base).netloc.lower()

    def _key(u: str) -> int:
        s = _offensive_target_score(u)
        if u in _form_urls:
            s += 90
        # Hedefin kendi origin'i (host+port) her zaman dış kaynaklı (arşiv/JS'te
        # geçen üçüncü-parti) URL'lerin önünde — bütçe gerçek yüzeye harcansın.
        if _base_netloc and urlparse(u).netloc.lower() == _base_netloc:
            s += 500
        if base and u.split("#")[0] == base.split("#")[0]:
            s += 1000  # base url asla elenmesin
        return s

    if len(eps) <= cap:
        return  # zaten bütçede — dokunma
    results.setdefault("all_endpoints", eps)  # tam liste rapor için korunur
    ranked = sorted(eps, key=_key, reverse=True)
    results["endpoints"] = ranked[:cap]
    add_result("meta", {
        "stage": "offensive_target_budget",
        "discovered": len(eps),
        "selected": cap,
        "tor": _tor,
        "note": (f"{len(eps)} endpoint'ten enjeksiyon-yüzeyi en yüksek {cap} tanesi "
                 "offensive fazlara verildi (statik asset/route gürültüsü elendi); "
                 "tam liste rapora dahil."),
    })
    _logger.info(
        "[phases] Offensive hedef bütçesi: %d endpoint → öncelikli %d "
        "(statik/asset gürültüsü elendi, tor=%s)", len(eps), cap, _tor,
    )


def _resolve_sqlmap_budget(ctx) -> int:
    """sqlmap subprocess'inin TAMAMI için FİRM duvar-saati tavanı (saniye).

    Kullanıcı talebi (2026-06-15): sqlmap max-power/no_timeout modunda bile
    SINIRSIZ koşmasın. Bütçe FİRM'dir — gerçek tavandır ve no_timeout çarpanıyla
    (WEBSECURE_NOTIMEOUT_FACTOR) ŞİŞİRİLMEZ. sqlmap bu bütçe İÇİNDE tam güçte
    kalır (level/risk/threads/tamper/crawl değişmez); yalnız toplam süre
    sınırlanır → tarama her zaman biter ve raporunu yazar.

    Çözünürlük sırası: offensive.sqlmap.budget_seconds → sqlmap.budget_seconds →
    _sqlmap.timeout (profil per-run süresi, ör. stealth=1800) → 1800 varsayılan.
    Tor/proxy aktifken istek başına ~10-30x yavaş olduğundan tavana sonlu
    headroom verilir (yine kesinlikle sonlu).
    """
    cfg = getattr(ctx, "config", {}) or {}
    if not isinstance(cfg, dict):
        return 1800
    # Açıkça yapılandırılmış değer (herhangi bir kaynaktan) MUTLAK saygı görür —
    # kullanıcının/profilin verdiği sayı aynen kullanılır. Tor headroom YALNIZ
    # hiçbir değer verilmediğinde devreye giren hardcoded varsayılana uygulanır.
    _explicit = ((cfg.get("offensive") or {}).get("sqlmap") or {}).get("budget_seconds")
    if _explicit is None:
        _explicit = (cfg.get("sqlmap") or {}).get("budget_seconds")
    if _explicit is None:
        _explicit = (cfg.get("_sqlmap") or {}).get("timeout")
    if _explicit is not None:
        try:
            return max(300, int(_explicit))
        except (TypeError, ValueError):
            pass
    # Hiç değer verilmemiş → varsayılan. Tor/proxy'de istek-başı gecikme çok büyük
    # olduğundan sqlmap tavan içinde onaya ulaşabilsin diye headroom (yine sonlu).
    _proxied = bool(_proxy_from_config(cfg))
    return 2700 if _proxied else 1800


# Faz thread'i başına watchdog son anı (time.monotonic). _safe her faz için
# kendi thread'inde ayarlar; thread-local olduğundan eşzamanlı fazlar karışmaz.
_PHASE_WATCHDOG_DEADLINE = threading.local()


def _phase_deadline(margin_frac: float = 0.15, min_margin: float = 30.0) -> Optional[float]:
    """Bu faz için İŞBİRLİKÇİ son an: watchdog son anından pay düşülmüş monotonic
    zaman. Watchdog yoksa/sınırsızsa None. Runner'lar bunu tarayıcıya geçirip
    öncelik sırasıyla çalışır ve fazı watchdog terk etmeden bitirir."""
    dl = getattr(_PHASE_WATCHDOG_DEADLINE, "value", None)
    if not isinstance(dl, (int, float)):
        return None
    total = dl - _t.monotonic()
    if total <= 0:
        return dl
    return dl - max(min_margin, total * margin_frac)


def _safe(ctx, fn: Callable[[], None], phase_id: str) -> None:
    """
    Her fazı ayrı bir thread'de çalıştırır. İstisnalar main thread'i bozmaz.

    Hata yakalama, fazın çalıştığı worker thread'in İÇİNDE try/except ile yapılır;
    process-global ``threading.excepthook`` KULLANILMAZ. Sebep: fazlar paralel
    gruplar halinde (bkz. _PARALLEL_GROUPS) eşzamanlı çalışır ve tek bir global
    excepthook'u her _safe çağrısı ezerdi — böylece bir fazın thread'inde oluşan
    hata YANLIŞ faza atfedilirdi (gerçek örnek: run_ffuf_scan'in 'os'
    UnboundLocalError'u 'owasp_and_nuclei' altına kaydedilmişti). Closure içindeki
    ``err`` dict'i thread'e özeldir; yarış (race) ve restore-sırası tehlikesi yok.
    """
    err: Dict[str, str] = {}

    phase_timeout: float = _PHASE_TIMEOUTS.get(phase_id, _DEFAULT_PHASE_TIMEOUT)

    # Stealth profilinde harici araçlara (ffuf, feroxbuster, sqlmap) 3x zaman ver —
    # çünkü -rate 1-2 ile çalışıyorlar ve aynı iş çok daha uzun sürüyor.
    _ctx_cfg = getattr(ctx, "config", {}) or {}
    _scan_profile = str((_ctx_cfg.get("settings") or {}).get("scan_profile", "normal")).lower()
    if _scan_profile == "stealth" and phase_id in (
        "ffuf", "feroxbuster", "sqlmap", "nuclei", "amass", "subdomain", "passive_recon"
    ):
        phase_timeout = int(phase_timeout * 3)

    # Max-power / timeout-free mode. Previously this set phase_timeout to
    # float("inf") for EVERY phase — but then any phase that blocks forever
    # (browser_crawler'ın sayfa-içi fetch'i, Tor üzerinde asılı ffuf) tüm taramayı
    # sonsuza kilitler ve TEK çıkış Ctrl+C olur (kullanıcının yaşadığı donma).
    # Çözüm: ağır recon/ofansif fazlar SINIRSIZ kalır (ilerleyen bir fazı terk
    # etmeyiz); diğer her faz cömert-ama-SONLU bir watchdog alır → asılı bir faz
    # Ctrl+C beklemeden otomatik bir sonrakine ilerler. Araç subprocess'leri zaten
    # effective_timeout ile sınırlı olduğundan (cömert-sonlu) bu watchdog yalnızca
    # gerçek bir donmada (in-process await) devreye girer.
    try:
        from websecure.core.http import no_timeout_enabled as _nt_enabled
        if _nt_enabled():
            if phase_id in _NO_TIMEOUT_UNBOUNDED_PHASES:
                phase_timeout = float("inf")
            else:
                phase_timeout = max(phase_timeout * _NO_TIMEOUT_WATCHDOG_FACTOR, 600)
                # TOR/STEALTH-FARKINDA: faz SALDIRI fazıysa (discovery/recon/
                # background/finalizer/waf DEĞİL) failsafe'i büyüt. Hem Tor hem
                # stealth profili her isteği belirgin yavaşlatır → sabit 600/720s
                # bütçe meşru-yavaş fazı erkenden kesip ~20 offensive tarayıcıyı
                # atlatıyordu. NORMAL/AGRESİF + doğrudan bağlantıda bu dal hiç
                # çalışmaz (çarpan etkisi yok) → benchmark ve normal davranış korunur.
                try:
                    _is_offensive = (
                        phase_id not in _NON_OFFENSIVE_PHASES
                        and phase_id not in _NO_TIMEOUT_UNBOUNDED_PHASES
                    )
                    if _is_offensive:
                        _tor_on = False
                        try:
                            from websecure.core.http import tor_active as _tor_active
                            _tor_on = bool(_tor_active())
                        except Exception as _swallowed:
                            _logger.debug("%s yutuldu: %r", "core.phases._policy._safe", _swallowed)
                            _tor_on = False
                        if _tor_on:
                            phase_timeout = max(
                                phase_timeout * _TOR_WATCHDOG_FACTOR,
                                _TOR_OFFENSIVE_WATCHDOG_FLOOR,
                            )
                        elif _scan_profile == "stealth":
                            phase_timeout = max(
                                phase_timeout * _STEALTH_WATCHDOG_FACTOR,
                                _STEALTH_OFFENSIVE_WATCHDOG_FLOOR,
                            )
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.phases._policy._safe", _swallowed)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._policy._safe", _swallowed)

    # sqlmap: süre artık FİRM bütçeyle sınırlı (kullanıcı talebi 2026-06-15, bkz
    # _resolve_sqlmap_budget). ASIL tavan subprocess'tedir (wrapper.scan run_timeout);
    # buradaki watchdog yalnız subprocess kill'i de asılırsa devreye giren failsafe →
    # bütçenin hemen üstüne sabitle (no_timeout çarpanını sqlmap için bilinçli ez ki
    # 'tam güç' başka fazları kilitlemesin). Temiz kısmi-sonuç ayrıştırması (wrapper'ın
    # TimeoutExpired dalı) bu watchdog'dan ÖNCE çalışır.
    if phase_id == "sqlmap":
        try:
            phase_timeout = _resolve_sqlmap_budget(ctx) + 300
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._policy._safe", _swallowed)

    def _phase_fn():
        # Faz watchdog'unun SONLU süresini faz thread'ine ilan et → runner'lar
        # (_phase_deadline) işlerini watchdog'dan ÖNCE bitecek şekilde bütçeler.
        try:
            if phase_timeout != float("inf"):
                _PHASE_WATCHDOG_DEADLINE.value = _t.monotonic() + float(phase_timeout)
            else:
                _PHASE_WATCHDOG_DEADLINE.value = None
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._policy._phase_fn", _swallowed)
        # Each phase thread sets its own active-phase context so that http.py's
        # idempotent-first policy uses the correct phase name (not a stale one
        # from a previously executed phase, e.g. "discovery").
        try:
            from websecure.core.http import set_active_phase as _set_ap
            _set_ap(phase_id)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._policy._phase_fn", _swallowed)
        # Hata yakalama bu thread'in içinde yapılır → thread-local, race-free.
        # BaseException (KeyboardInterrupt/SystemExit dahil) yakalanır ki main
        # thread'e sızıp taramayı bozmasın; yalnızca err dict'ine yazılır.
        try:
            fn()
        except BaseException as e:  # noqa: BLE001 — kasıtlı: faz hatasını izole et
            _logger.debug("%s yutuldu: %r", "core.phases._policy._phase_fn", e)
            err["type"] = type(e).__name__
            err["error"] = str(e)
            err["trace"] = "".join(
                traceback.format_exception(type(e), e, e.__traceback__)
            )[-2000:]

    t = threading.Thread(target=_phase_fn, name=f"phase::{phase_id}", daemon=True)
    t.start()

    # Poll in 1s increments so Ctrl+C (_SCAN_CANCEL) is checked frequently
    elapsed = 0.0
    while t.is_alive() and elapsed < phase_timeout:
        t.join(timeout=1.0)
        elapsed += 1.0
        if _SCAN_CANCEL.is_set():
            break

    if t.is_alive():
        # Faz hâlâ canlı (daemon thread zorla öldürülemez). İKİ ZORUNLU temizlik
        # — aksi halde araç (dalfox/ffuf/katana/sqlmap...) arka planda sızıp
        # koşmaya devam eder, sonraki fazlardan zaman/Tor bandı çalar:
        #   (1) mark_phase_abandoned → http.py istekleri PhaseAbandoned ile kesilir
        #       + loop tabanlı wrapper'lar (dalfox verify) is_phase_abandoned()
        #       görüp yeni süreç açmayı bırakır;
        #   (2) kill_phase_children → bu fazın AÇIK BIRAKTIĞI alt süreçler gerçekten
        #       öldürülür. Yalnız bu faz hedeflenir; eşzamanlı diğer fazlar bozulmaz.
        # Tam güç korunur: buraya yalnız faz GERÇEKTEN bütçesini aştığında veya
        # Ctrl+C'de gelinir — sağlıklı biten faz çocuklarını finally'de unregister eder.
        try:
            from websecure.core.http import mark_phase_abandoned as _mark_abandoned
            _mark_abandoned(phase_id)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._policy._safe", _swallowed)
        try:
            kill_phase_children(phase_id)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._policy._safe", _swallowed)
        if _SCAN_CANCEL.is_set():
            _logger.info("[phases] Phase '%s' cancelled by user (Ctrl+C)", phase_id)
        else:
            _logger.warning(
                "[phases] Phase '%s' exceeded %ds — skipped to prevent hang", phase_id, phase_timeout
            )
            add_result("errors", {
                "type": "phase_timeout",
                "phase": phase_id,
                "timeout_secs": phase_timeout,
            })

    if err:
        add_result("errors", {
            "type": "phase_error",
            "phase": phase_id,
            "error": f"{err.get('type')}: {err.get('error')}",
            "trace": err.get("trace", "")[-2000:]
        })

# ----------------------------- Faz nesnesi -----------------------------

@dataclass
class Phase:
    id: str
    title: str
    enabled: bool
    reason: Optional[str] = None
    runner: Optional[Callable[[Any], None]] = None
    tags: List[str] = field(default_factory=list)
    visible: bool = True

def is_blocked(ctx) -> bool:
    """Tarama bloke mi? cancelled veya critical_error bayraklarını kontrol eder."""
    if ctx is None:
        return False
    if bool(getattr(ctx, "cancelled", False)):
        return True
    shared = getattr(ctx, "shared", None)
    if isinstance(shared, dict) and bool(shared.get("critical_error", False)):
        return True
    return False


def flush(ctx=None):
    """Raporlama tamponunu diske yazar."""
    try:
        from websecure.core.reporting import flush as _rf
        return _rf()
    except (ImportError, OSError) as exc:
        _logger.debug(f"[phases] flush skipped: {exc!r}")
