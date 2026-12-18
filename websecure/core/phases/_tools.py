"""Dış araç fazları: sqlmap, yerel sqli/xss, ffuf/feroxbuster, polyglot, nuclei, JS analizi.

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import os
import time as _t
from typing import Optional
from urllib.parse import parse_qsl
from urllib.parse import urljoin
from urllib.parse import urlparse
from websecure.core.http import hardened_session
from websecure.core.reporting import add_result
from websecure.integrations.ffuf import FFUFWrapper
from websecure.integrations.ffuf import FeroxbusterWrapper
from websecure.integrations.nuclei import NucleiWrapper
from websecure.integrations.sqlmap import SQLMapWrapper
from websecure.scanners.sqli import run as run_local_sqli
from websecure.scanners.xss import run as run_local_xss
from websecure.core.phases._common import (
    _get_config,
    _logger,
    _merge_endpoints,
    _resolve_proxy,
    _results_dict,
)
from websecure.core.phases._policy import (
    _phase_deadline,
    _resolve_sqlmap_budget,
)
from websecure.core.phases._seeding import (
    _detect_csrf_token_name,
    _param_targets,
    _prioritize_urls,
)


def run_sqlmap_scan(ctx) -> None:
    """
    sqlmap'i bağımsız bir SQLi keşif + sömürü motoru olarak çalıştırır.

    Artık "doğrulayıcı" değil: kendi crawl'ını yapabilir, tüm parametreleri
    yüksek level/risk ile dener, CSRF token'ı yönetir ve onaylanan injection'ları
    SQLiExploiter ile sömürür (şema/kimlik bilgisi/dosya/RCE).
    [Check 1, 2, 5] Tools working, Payload/Exploit, Proxy support.
    """
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None) or getattr(ctx, "target", None)
    if not url:
        return

    # Check config
    if not _get_config(ctx, "sqlmap.enabled", True):
        return

    _logger.info("Launching SQLMap scan...")
    wrapper = SQLMapWrapper()
    if not wrapper.is_available():
        add_result("meta", {"stage": "sqlmap", "status": "skipped", "reason": "Binary not found in PATH"})
        return

    # [budget] FİRM zaman tavanı — sqlmap no_timeout modunda bile sınırsız koşmaz
    # (kullanıcı talebi). Gücü kısılmaz; yalnız toplam süre tavanlanır. Bütçe
    # subprocess'e run_timeout olarak geçer (effective_timeout çarpanı uygulanmaz).
    _sqlmap_budget = _resolve_sqlmap_budget(ctx)
    _logger.info("[SQLMap] Firm zaman bütçesi: %ds (tam güç bu süre içinde)", _sqlmap_budget)
    add_result("meta", {"stage": "sqlmap", "status": "budgeted", "budget_seconds": _sqlmap_budget})

    # [beast] Saldırı gücü: floor yüksek tutulur — sqlmap artık doğrulayıcı
    # değil, bağımsız bir keşif+sömürü motoru. level 5 = cookie/header/referer
    # injection da denenir; risk 3 = OR-based + zaman tabanlı ağır testler.
    level = max(3, int(_get_config(ctx, "sqlmap.level", 5)))
    risk = max(2, int(_get_config(ctx, "sqlmap.risk", 3)))

    # [Check 5] Proxy
    extra_args = list(_get_config(ctx, "sqlmap.extra_args", []) or [])
    proxy = _resolve_proxy(ctx)
    if proxy:
        _logger.info(f"[Evasion] SQLMap using proxy: {proxy}")

    if _get_config(ctx, "sqlmap.random_agent", True):
        extra_args.append("--random-agent")

    # [beast] Ucuz DBMS parmak izi — yalnızca zafiyetli parametrelerde çalışır,
    # genel yük getirmez ama bulgulara DBMS/banner/kullanıcı bağlamı ekler.
    if _get_config(ctx, "sqlmap.fingerprint", True):
        for _fp in ("--banner", "--current-user", "--current-db", "--hostname", "--is-dba"):
            if _fp not in extra_args:
                extra_args.append(_fp)

    # [beast] CSRF korumalı formlarda token'ı otomatik yönet — aksi halde
    # sqlmap her istekte reddedilir → sessiz false-negative.
    _csrf_token = _detect_csrf_token_name(getattr(ctx, "results", {}))
    if _csrf_token and not any(str(a).startswith("--csrf-token") for a in extra_args):
        extra_args.append(f"--csrf-token={_csrf_token}")
        _logger.info(f"[SQLMap] CSRF token parametresi yönetiliyor: {_csrf_token}")


    # [Smart] Tech-aware extension hints from detected technologies
    techs = set(getattr(ctx, "technologies", []) or [])
    if "php" in techs:
        _logger.info("[Smart-SQLi] PHP detected — prioritizing PHP endpoints")
    if "java" in techs:
        _logger.info("[Smart-SQLi] Java detected — prioritizing JSP/servlet endpoints")
    if "aspnet" in techs:
        _logger.info("[Smart-SQLi] ASP.NET detected — prioritizing ASPX endpoints")

    # [FIX] Iterate over ALL discovered endpoints, not just base URL
    raw_endpoints = getattr(ctx, "results", {}).get("endpoints", [])
    # [WS3] Priority Sort: Attack Login/Payment/Param-heavy first!
    endpoints = _prioritize_urls(raw_endpoints)

    if not endpoints:
        endpoints = [url]

    # [FIX] Get discovered params to hint SQLMap
    params = getattr(ctx, "results", {}).get("param_candidates", [])

    # Smart param prioritization: numeric IDs and search params are high-value for SQLi
    high_value_params = []
    _sqli_hint_patterns = ("id", "uid", "user_id", "item", "product", "cat", "page", "search", "q", "query", "order", "sort")
    for p in params:
        if any(h in p.lower() for h in _sqli_hint_patterns):
            high_value_params.append(p)
            _logger.info(f"[Smart-SQLi] High-priority parameter: {p}")

    param_str = ",".join(params) if params else None

    _sqlmap_profile = (getattr(ctx, "config", {}) or {}).get("_sqlmap", {})
    findings = []

    # SQLMap TEK ÇALIŞTIRILIR — endpoint başına döngü yok.
    # Önce parametre içeren URL'leri önceliklendir; hepsini -m dosyasıyla tek
    # sqlmap invocation'ına ver. Bu şekilde sqlmap kendi iç concurrency'siyle
    # yönetir ve 1800s bir kez harcanır, N kez değil.
    _param_eps  = [u for u in endpoints if "?" in u]
    _other_eps  = [u for u in endpoints if "?" not in u]
    # Önce param'lılar, sonra diğerleri; statik varlıkları atla
    _static_ext = (".png", ".jpg", ".css", ".js", ".woff", ".ttf", ".svg", ".ico", ".gif", ".webp")
    _all_eps    = [u for u in (_param_eps + _other_eps)
                   if not any(u.lower().endswith(e) for e in _static_ext)]

    if not _all_eps:
        _all_eps = [url]

    # Tek hedef varsa -u, birden fazlaysa -m ile URL listesi dosyası geç
    import tempfile as _tmpfile, os as _os

    # [beast] Parametreli yüzey azsa sqlmap KENDİ crawl'ını yapsın — böylece
    # bizim crawler'ın kaçırdığı endpoint'leri de keşfeder. Discovery aracı
    # olarak bağımsız çalışmasının anahtarı budur.
    _crawl_depth = int(_get_config(ctx, "sqlmap.crawl_depth", 3))
    _self_discover = len(_param_eps) < 3 and _crawl_depth > 0

    if _self_discover:
        # Self-crawl modunda -p verme: sqlmap kendi bulduğu tüm parametreleri test etsin
        cmd_args = list(extra_args)
        if not any(str(a).startswith("--crawl") for a in cmd_args):
            cmd_args.extend(["--crawl", str(_crawl_depth)])
        if "--forms" not in cmd_args:
            cmd_args.append("--forms")
        _logger.info(
            "[SQLMap] Az parametreli yüzey (%d) — sqlmap self-crawl (depth=%d) ile bağımsız keşif yapıyor",
            len(_param_eps), _crawl_depth,
        )
        findings = wrapper.scan(
            url, batch=True, level=level, risk=risk,
            extra_args=cmd_args, proxy=proxy, profile_cfg=_sqlmap_profile,
            run_timeout=_sqlmap_budget,
        )
    else:
        cmd_args = list(extra_args)
        if param_str:
            cmd_args.extend(["-p", param_str])

        if len(_all_eps) == 1:
            _logger.info("[SQLMap] Tek endpoint — sqlmap bir kez çalışıyor: %s", _all_eps[0])
            findings = wrapper.scan(
                _all_eps[0], batch=True, level=level, risk=risk,
                extra_args=cmd_args, proxy=proxy, profile_cfg=_sqlmap_profile,
                run_timeout=_sqlmap_budget,
            )
        else:
            # -m: sqlmap URL listesi dosyasından okur, tek process içinde iter eder
            _url_fd, _url_file = _tmpfile.mkstemp(suffix=".txt", prefix="ws_sqlmap_urls_")
            try:
                with _os.fdopen(_url_fd, "w") as _fh:
                    _fh.write("\n".join(_all_eps))
                _logger.info(
                    "[SQLMap] %d endpoint — tek sqlmap çalışması (-m): %s",
                    len(_all_eps), _url_file,
                )
                # -m flag'ini extra_args olarak geçir; wrapper.scan() birincil URL'yi
                # sadece raporlama için kullanır, asıl hedefler dosyadan okunur
                _m_args = cmd_args + ["-m", _url_file]
                findings = wrapper.scan(
                    _all_eps[0], batch=True, level=level, risk=risk,
                    extra_args=_m_args, proxy=proxy, profile_cfg=_sqlmap_profile,
                    run_timeout=_sqlmap_budget,
                )
            finally:
                try:
                    _os.unlink(_url_file)
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.phases._tools.run_sqlmap_scan", _swallowed)

    # Report
    if findings:
        for f in findings:
            # [Check 2] Validating exploits
            # [WS3] Merge finding data to expose 'evidence' key to reporting
            entry = {
                "severity": "high",
                "type": "SQL Injection",
                "tool": "sqlmap"
            }
            if isinstance(f, dict):
                entry.update(f) # Merges raw_finding and EVIDENCE
            else:
                entry["detail"] = f

            add_result("sqlmap", entry)
            # SQLi is always offensive — route Critical/High to offensive bucket too
            if str(entry.get("severity", "")).lower() in ("critical", "high"):
                add_result("offensive", entry)

    # [Fix] sqlmap'in NE YAPTIĞINI HER ZAMAN raporla — yalnız findings>0 değil.
    # Eskiden 0 bulguda yalnız {"status":"finished","findings":0} yazılıyordu;
    # kullanıcı sqlmap'in çalışıp çalışmadığını/neyi test ettiğini göremiyordu.
    # Artık: kaç hedef/parametre denendi, DBMS, süre, ve 0 ise NEDEN (WAF/403 mu,
    # injectable parametre mi yok). Hem terminale hem rapora.
    _meta = getattr(wrapper, "last_run_meta", {}) or {}
    _tested_targets = len(_all_eps)
    _tested_params = len(params) if params else 0
    _dbms = _meta.get("dbms") or "—"
    _elapsed = _meta.get("elapsed_s")
    if not findings:
        # 0 bulgu nedenini biriken çıktıdan/durumdan çıkar (dürüst teşhis)
        _reason = "injectable parametre bulunamadı"
        try:
            _res_obj = getattr(ctx, "results", {}) or {}
            _cb = _res_obj.get("circuit_breaker") or []
            _waf = _res_obj.get("waf") or []
            if _meta.get("timed_out"):
                _reason = "zaman bütçesi doldu (kısmi)"
            elif any(isinstance(w, dict) and w.get("detected") for w in (_waf if isinstance(_waf, list) else [])):
                _reason = "hedef WAF/403 ile blokluyor — enjeksiyon yüzeyi erişilemedi"
            elif _cb:
                # faz6 fix: circuit_breaker bucket'ı çekiliyordu ama hiç kullanılmıyordu.
                # CB devreye girmişse (hedef throttle/blok etti) "param yok" demek YANILTICI;
                # dürüst teşhis: tarama devre-kesici ile durduruldu.
                _reason = "circuit breaker devreye girdi — hedef taramayı throttle/blok etti"
            elif _self_discover and _tested_params == 0:
                _reason = "test edilebilir parametre/form yok (statik/parametresiz yüzey)"
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.phases._tools.run_sqlmap_scan", _swallowed)
        _summary_msg = (
            f"sqlmap bitti: {_tested_targets} hedef, {_tested_params} parametre denendi, "
            f"DBMS={_dbms}, süre={_elapsed}s — 0 onaylı SQLi ({_reason})"
        )
        add_result("sqlmap", {
            "status": "finished",
            "findings": 0,
            "tested_targets": _tested_targets,
            "tested_params": _tested_params,
            "dbms": _meta.get("dbms") or "",
            "elapsed_s": _elapsed,
            "timed_out": bool(_meta.get("timed_out")),
            "reason": _reason,
            "message": _summary_msg,
        })
    else:
        _summary_msg = (
            f"sqlmap bitti: {len(findings)} SQLi bulgusu, {_tested_targets} hedef denendi, "
            f"DBMS={_dbms}, süre={_elapsed}s"
        )
        add_result("meta", {
            "stage": "sqlmap", "status": "findings",
            "count": len(findings), "tested_targets": _tested_targets,
            "dbms": _meta.get("dbms") or "", "elapsed_s": _elapsed,
            "message": _summary_msg,
        })
    print(f"  [sqlmap] {_summary_msg}")
    _logger.info("[SQLMap] %s", _summary_msg)

    # [beast] Onaylanan her injection için tam sömürü hattı — şema dökümü,
    # kimlik bilgisi çıkarımı, dosya okuma/yazma, RCE. sqlmap artık yalnızca
    # tespit değil sömürü de yapan bir motor.
    if findings and _get_config(ctx, "exploitation.enabled", True):
        try:
            from websecure.scanners.sqli import SQLiExploiter as _SQLiExploiter
        except Exception as _ie:
            _logger.debug(f"[SQLMap] SQLiExploiter import edilemedi: {_ie!r}")
            _SQLiExploiter = None  # type: ignore[assignment,misc]  # tembel opsiyonel import
        if _SQLiExploiter is not None:
            _seen_pp: set = set()
            for f in findings:
                if not isinstance(f, dict):
                    continue
                _u = f.get("url") or url
                _pm = f.get("parameter") or f.get("param")
                if not _pm:
                    continue
                _key = (_u, _pm)
                if _key in _seen_pp:
                    continue
                _seen_pp.add(_key)
                _db_hint = "mysql"
                _ev_raw = f.get("evidence")
                _ev = _ev_raw if isinstance(_ev_raw, dict) else {}
                if _ev.get("dbms"):
                    _db_hint = str(_ev["dbms"]).split()[0].lower()
                try:
                    _exp = _SQLiExploiter(session=getattr(ctx, "session", None))
                    _rep = _exp.full_exploitation_pipeline(_u, _pm, db_hint=_db_hint)
                except Exception as _ee:
                    _logger.debug(f"[SQLMap] sömürü başarısız {_u} ({_pm}): {_ee!r}")
                    continue
                if _rep.get("credentials"):
                    add_result("offensive", {
                        "severity": "critical",
                        "type": "SQL Injection — Credentials Extracted",
                        "tool": "sqlmap",
                        "url": _u, "parameter": _pm,
                        "evidence": {
                            "credentials": _rep["credentials"][:5],
                            "count": len(_rep["credentials"]),
                        },
                        "verified": True,
                    })
                    _logger.warning(
                        "[SQLMap] %d kimlik bilgisi çıkarıldı: %s (%s)",
                        len(_rep["credentials"]), _u, _pm,
                    )
                if _rep.get("web_shell"):
                    add_result("offensive", {
                        "severity": "critical",
                        "type": "SQL Injection → Web Shell (RCE)",
                        "tool": "sqlmap",
                        "url": _u, "parameter": _pm,
                        "evidence": {"web_shell": _rep["web_shell"]},
                        "verified": True,
                    })
                    _logger.warning("[SQLMap] Web shell yerleştirildi: %s", _rep["web_shell"])
                if _rep.get("file_reads"):
                    add_result("offensive", {
                        "severity": "high",
                        "type": "SQL Injection — Sensitive File Read",
                        "tool": "sqlmap",
                        "url": _u, "parameter": _pm,
                        "evidence": {"files": list(_rep["file_reads"].keys())[:10]},
                        "verified": True,
                    })


def run_sqli_scan(ctx) -> None:
    """Python içi SQLi tarayıcısı — sqlmap'ten BAĞIMSIZ kendi fazı.

    Eskiden run_sqlmap_scan'in sonunda koşuyordu; sqlmap kurulu değil/kapalıyken
    fonksiyon erken döndüğü için SQLi hiç taranmıyordu (sqlmap'siz her kurulumda
    ölü). Uç noktalar hedefin kendi origin'ine göre önceliklendirilir; formları
    tarayıcı ctx.results['forms_meta']'dan kendisi okur.
    """
    results = getattr(ctx, "results", {}) or {}
    base = getattr(ctx, "base_url", None) or getattr(ctx, "url", None) or ""
    # URL-enjeksiyonu yalnız parametreli uçlarda anlamlı (formlar forms_meta'dan
    # ayrıca taranır); cmdi/lfi ile aynı 40 tavanı — sınırsız liste fazı aşıyordu.
    endpoints = _param_targets(ctx)
    endpoints = endpoints or ([base] if base else [])
    if not endpoints:
        return
    run_local_sqli(
        endpoints,
        getattr(ctx, "session", None),
        results=results,
        debug=bool(getattr(ctx, "debug", False)),
        # İşbirlikçi son an: tarayıcı öncelik sırasıyla çalışıp watchdog'dan
        # ÖNCE biter (eskiden 360s'te zorla terk ediliyordu → kısmi + hata kaydı).
        deadline=_phase_deadline(),
    )


def run_xss_scan(ctx) -> None:
    """
    [Check 2] XSS Payload/Exploit trials.
    [WS3] UPDATED: Uses Robust Local XSS Scanner (xss.py) + Nuclei/OWASP as secondary.
    """
    _logger.info("Launching XSS Scan...")

    # Inject detected tech_stack into results so get_smart_payloads() can filter correctly
    _results = getattr(ctx, "results", {}) or {}
    _tech = list(getattr(ctx, "technologies", []) or [])
    if _tech and "tech_stack" not in _results:
        _results["tech_stack"] = _tech

    # 1. Local Python Scanner (Robust)
    _logger.info("[XSS] Running internal XSS scanner (Python/Canary)...")
    _raw_eps = _results.get("endpoints", [])
    # [WS3] Smart Prioritization
    _eps = _prioritize_urls(_raw_eps)
    if not _eps:
         _eps = [getattr(ctx, "base_url", "")]

    _cfg = getattr(ctx, "config", {}) or {}
    _oast_domain = (_cfg.get("oast") or {}).get("dns_domain") or None
    run_local_xss(
        _eps,
        getattr(ctx, "session", None),
        results=_results,
        debug=bool(getattr(ctx, "debug", False)),
        oast_domain=_oast_domain,
    )

    # 2. (Madde 3) İkincil OWASP/Nuclei çağrısı KALDIRILDI — saf redundans:
    #    nuclei'nin XSS şablonları zaten dedike `nuclei` fazında, OWASP kontrolleri
    #    de `owasp_and_nuclei` fazında koşuyor. Buradaki çağrı yüzünden nuclei tarama
    #    başına 3×, tüm OWASP suite 2× koşuyordu. Kapsam kaybı yok (aynı şablonlar
    #    dedike fazda çalışır), yalnız tekrar eden iş elendi.


# ffuf DİZİN/DOSYA keşfine UYGUN OLMAYAN wordlist ad-ipuçları. Bunlar başka
# tarayıcıların PAYLOAD listeleri (sqli/xss/lfi/ssrf…) ya da param/parola/subdomain
# listeleridir; bir dizin adı olarak denenince hep 404 döner → bütçeyi boşa harcar.
# (SecLists kurulu DEĞİLSE collect_all_wordlists tüm paketli payload listelerini
#  döndürür; süzmezsek ffuf'un ~%80'i çöp olur.) Path-keşfi havuzundan ele.
_FFUF_NON_DISCOVERY_HINTS = (
    "sqli", "xss", "lfi", "rfi", "cmdi", "command", "ssrf", "ssti", "xxe",
    "nosqli", "payload", "deserial", "smuggl", "prototype", "jwt", "secret",
    "redirect", "passwd", "password", "cred", "param", "subdomain", "graphql",
    "values", "special-char", "special_char", "fuzz",
    # learned.txt = kategori-etiketli (category<TAB>payload) runtime cache; dizin
    # adı olarak denenince hep 404 → bütçe israfı. Discovery havuzundan ele.
    "learned",
)


def _is_ffuf_discovery_wordlist(path: str) -> bool:
    """
    ffuf dizin/dosya keşfi için UYGUN bir wordlist mi? Payload/param/parola/subdomain
    listelerini (path-keşfinde hep 404) basit dosya-adı sezgisiyle eler. Gerçek path
    listeleri (dirs/files/api_paths/common/raft/directory-list…) korunur.
    """
    base = os.path.basename(path or "").lower()
    return not any(h in base for h in _FFUF_NON_DISCOVERY_HINTS)


def _ffuf_budgeted_wordlist(sources, tor_active: bool, max_words_override: int = 0):
    """
    ffuf'a verilecek wordlist'i BÜTÇEYE + TAŞIMAYA göre boyutlandırır: dedup eder ve
    bir üst sınıra kadar yazar. Kaynakları öncelik sırasıyla okur (en iyi curated
    discovery listesi önce), bir temp dosyaya yazar.

    SEBEP: collect_all_wordlists() tüm SecLists/PATT/DirBuster listelerini döndürür
    (milyonlarca satır). Eski kod hepsini cap'siz birleştiriyordu → ffuf bunu Tor'da
    (~2-3 req/s) veya 600s bütçede ASLA bitiremiyor → kill → ffuf'un `-o` JSON dosyası
    boş/yarım kalıyor → 'FFUF output was not valid JSON', sıfır sonuç. Cap'lersek ffuf
    listeyi BİTİRİR ve sonuçları yazar.

    Üst sınır = bütçe(sn) × gerçekçi hız(req/s) × 0.7; Tor'da hız düşük → liste küçük.
    Dönen: temp dosya yolu (çağıran finally'de silmeli) veya None.
    """
    try:
        # Tor-farkında bütçeyle HİZALA: -maxtime Tor'da ~7dk'ya sabitlendiği için
        # (content_discovery_timeout) wordlist de o süreye sığacak boyutta olmalı —
        # aksi halde ffuf 2400s'lik liste alıp 420s'de -maxtime'a takılır (kısmi).
        # Direkt bağlantıda content_discovery_timeout == effective_timeout (tam güç).
        from websecure.integrations.base import content_discovery_timeout as _cdt
        budget = int(_cdt(600) or 600)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._ffuf_budgeted_wordlist", _swallowed)
        budget = 600
    rate = 2.5 if tor_active else 40.0
    max_words = int(budget * rate * 0.7)
    if max_words_override and max_words_override > 0:
        max_words = max_words_override
    max_words = max(500, min(max_words, 100000))

    import tempfile as _tf
    seen: set = set()
    written = 0
    out_path = None
    try:
        fd, out_path = _tf.mkstemp(prefix="ws_ffuf_wl_", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8", errors="ignore") as out:
            for src in sources:
                if written >= max_words:
                    break
                if not src or not os.path.isfile(src):
                    continue
                try:
                    with open(src, "r", encoding="utf-8", errors="ignore") as fh:
                        for line in fh:
                            w = line.strip()
                            if not w or w.startswith("#"):
                                continue
                            if w in seen:
                                continue
                            seen.add(w)
                            out.write(w + "\n")
                            written += 1
                            if written >= max_words:
                                break
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.phases._tools._ffuf_budgeted_wordlist", _swallowed)
                    continue
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._ffuf_budgeted_wordlist", _swallowed)
        return None
    if written == 0:
        try:
            if out_path and os.path.exists(out_path):
                os.remove(out_path)
        except OSError:
            pass
        return None
    _logger.info(
        f"[FFUF] Wordlist bütçelendi: {written} kelime "
        f"(cap={max_words}, tor={tor_active}, kaynak={len(sources)} liste)"
    )
    return out_path


def _ffuf_realistic_rate(session, url: str, threads: int, tor_active: bool) -> float:
    """ffuf'un GERÇEK isabet hızını (req/s) hedefin gecikmesinden tahmin eder.

    SEBEP: wordlist'i `bütçe × hız` ile boyutluyoruz; eski kod hızı SABİT 40 req/s
    (direkt) / 2.5 (Tor) varsayıyordu. Yavaş hedefte gerçek hız çok daha düşük →
    liste bütçeye sığmaz → ffuf timeout/kill → boş sonuç. Birkaç istek zamanlayıp
    `eşzamanlı thread / ortalama gecikme` ile gerçekçi tavan üretiriz; başarısız
    olursa eski sabit varsayıma düşer. Sonuç makul aralığa sıkıştırılır.
    """
    lat: list = []
    try:
        base = url.split("FUZZ")[0] if "FUZZ" in url else url
        for _ in range(3):
            _t0 = _t.monotonic()
            session.get(base, timeout=15, allow_redirects=False)
            lat.append(max(0.02, _t.monotonic() - _t0))
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._ffuf_realistic_rate", _swallowed)
    if lat:
        avg = sum(lat) / len(lat)
    else:
        avg = 4.0 if tor_active else 1.0
    rate = max(1, threads) / avg
    lo, hi = (0.5, 8.0) if tor_active else (3.0, 120.0)
    return max(lo, min(rate, hi))


_ALLOWED_HTTP = (200, 201, 202, 203, 204, 206, 301, 302, 307, 308)
_BLOCKED_HTTP = (401, 403, 407, 451)


def _header_fuzz_baseline(session, url: str) -> tuple:
    """Un-fuzzed (header'sız) baseline yanıtı: (status, body_len). Hata → (0, -1)."""
    try:
        r = session.get(url, timeout=15, allow_redirects=False)
        return int(getattr(r, "status_code", 0) or 0), len(getattr(r, "text", "") or "")
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._header_fuzz_baseline", _swallowed)
        return 0, -1


def _is_real_header_bypass(base_status: int, base_len: int, hf: dict) -> bool:
    """Bir header enjeksiyonu YALNIZ baseline'a göre erişim durumunu değiştirdiğinde
    gerçek bir bypass'tır. Hedefe özel DEĞİL — her site için geçerli mantık:
      • baseline bloklu (401/403/407) + fuzzed erişilebilir (2xx/3xx) → klasik bypass;
      • ikisi de erişilebilir ama içerik BELİRGİN farklı (IP/host'a göre farklı sayfa)
        → içerik-bazlı bypass. Eşik yüksek (catch-all jitter FP üretmesin).
    Public/catch-all sayfa zaten 200 + aynı boyut → bypass edilecek bir şey yok → False."""
    try:
        hf_status = int(hf.get("status", 0) or 0)
    except (TypeError, ValueError):
        hf_status = 0
    if hf_status == 0:
        return False
    if base_status in _BLOCKED_HTTP and hf_status in _ALLOWED_HTTP:
        return True
    try:
        hf_len = int(hf.get("length", -1))
    except (TypeError, ValueError):
        hf_len = -1
    if (base_status in _ALLOWED_HTTP and hf_status in _ALLOWED_HTTP
            and base_len >= 0 and hf_len >= 0):
        if abs(hf_len - base_len) > max(2048, int(base_len * 0.30)):
            return True
    return False


def _sensitive_file_is_genuine(session, url: str, baseline) -> bool:
    """Keşfedilen 'hassas dosya' adayını yeniden çekip GERÇEKTEN o dosya mı doğrular.
    Catch-all SPA her .bak/.config yoluna 200 + HTML index döndürür → bu FP'dir.
    Genel kural (hedefe özel değil): genuine-hit (soft-404/catch-all değil) VE yanıt
    HTML uygulama kabuğu DEĞİL. Gerçek açık config/yedek (gerçek içerik) KORUNUR."""
    try:
        r = session.get(url, timeout=15, allow_redirects=False)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._sensitive_file_is_genuine", _swallowed)
        return False
    try:
        if baseline is not None and not baseline.is_genuine_hit(r):
            return False
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._sensitive_file_is_genuine", _swallowed)
    try:
        ct = (r.headers.get("Content-Type", "") or "").lower()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._sensitive_file_is_genuine", _swallowed)
        ct = ""
    body = (getattr(r, "text", "") or "")[:2048].lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return False
    if any(m in body for m in ("<!doctype html", "<html", "<app-root", "ng-version", "<script")):
        return False
    return True


def run_ffuf_scan(ctx) -> None:
    """
    Runs FFUF fuzzing.
    [Check 6] Wordlists usage.
    """
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None) or getattr(ctx, "target", None)
    if not url:
        return

    if not _get_config(ctx, "offensive.ffuf.enabled", True):
        return

    # [WS3] Dynamic Wordlist Collection + SecLists/PATT kurulum tespiti
    from websecure.core.utils import collect_all_wordlists
    from websecure.core.utils.wordlists import get_tech_extensions

    _logger.info("Dinamik wordlist taraması başlatılıyor...")
    wl_data = collect_all_wordlists()
    all_wls = wl_data.get("all", [])
    count = wl_data.get("count", 0)
    est_lines = wl_data.get("total_lines_est", 0)
    curated = wl_data.get("curated", {})
    seclists_root = wl_data.get("seclists_root", "")

    _logger.info(f"[Wordlists] {count} wordlist bulundu | SecLists: {'VAR' if seclists_root else 'YOK'} | ~{est_lines} satır")
    if not seclists_root:
        _logger.info(
            "[Wordlists] SecLists bulunamadı → yalnız paketli listeler kullanılıyor "
            "(dizin/dosya/subdomain keşfi sığ kalır). Kurup kökünü config "
            "settings.wordlists.seclists_root ya da WS_SECLISTS env ile verin."
        )

    if count == 0:
        add_result("ffuf", {"status": "skipped", "reason": "No wordlists found in dynamic search"})
        return

    # Merge into a single temp file
    # ... code for merging wordlists ...
    
    # [WS3] Smart Login Audit
    # We run this if discovery found forms, or if we want to probe the login page specifically
    if _get_config(ctx, "login_discovery.enabled", True):
        try:
            from websecure.core.auth_flow import LoginAuditor
            
            # Identify forms from crawler results
            forms_meta = getattr(ctx, "results", {}).get("forms_meta", [])
            
            # If no forms meta, maybe we can try the base URL if it looks like login?
            # For now, rely on crawler output.
            
            if forms_meta:
                _logger.info(f"[Login-Audit] Found {len(forms_meta)} potential login forms. Starting Smart Audit (1000+ words)...")
                
                # Parola wordlist'ini KANONİK kaynaktan çöz (paths.py — frozen-aware, tek
                # kaynak). Eski kod `os.getcwd()`'e dayanıyordu → süreç proje-kökü DIŞINDAN
                # (veya frozen exe olarak) çalışınca passwords_top1000.txt asla bulunamıyor,
                # login-audit 3-kelimelik stub'a düşüyor ya da olmayan dizine yazmaya çalışıp
                # çöküyordu. wordlists_dir() cwd'den bağımsızdır.
                # (NOT: fonksiyon-içi `import os` YAPMA — `os` modül düzeyinde global; koşullu
                # local import aşağıdaki `os.path.join` API dalını UnboundLocalError ile çökertir.)
                from websecure.core.paths import wordlists_dir as _wl_dir
                wl_path = str(_wl_dir() / "passwords_top1000.txt")
                if not os.path.exists(wl_path):
                     # Paketli liste yoksa KAYNAĞA YAZMA — LoginAuditor'ın yerleşik
                     # in-memory fallback'ine (admin/123456/password/admin123) bırak.
                     _logger.warning("[Login-Audit] passwords_top1000.txt bulunamadı (%s) — yerleşik fallback kullanılacak.", wl_path)

                auditor = LoginAuditor(ctx.session, url, wl_path)
                
                # Re-feed forms into auditor (since auditor heuristic runs on HTML, 
                # but we already have form meta, we might need to adapt or just let auditor re-check URLs)
                # Simpler: Let auditor Scan the LOGIN urls found
                
                login_urls = [f['url'] for f in forms_meta]
                
                # Fetch content again to parse inputs accurately
                for l_url in login_urls:
                    try:
                        resp = ctx.session.get(l_url, timeout=10)
                        auditor.discover_forms(resp.text, l_url)
                    except Exception as exc:
                        _logger.debug(f"[Login-Audit] Form discovery failed for {l_url}: {exc!r}")
                        
                results = auditor.run_audit()
                for res in results:
                    add_result("vulnerability", res)
                    
        except Exception as e:
            _logger.error(f"[Login-Audit] Failed: {e}")

    # Return or continue...

    # This is safer than multiple -w flags for a single FUZZ keyword
    merged_wl_path = "merged_wordlist_temp.txt"  # placeholder (finally temizler)
    _api_wl_built = None   # bütçeli API listesi (finally temizler)
    _ext_wl_built = None   # bütçeli uzantı listesi (finally temizler)
    try:
        _tor_active = bool(_resolve_proxy(ctx)) or os.environ.get("WEBSECURE_TOR_ACTIVE") == "1"
        _ffuf_max_words = int(_get_config(ctx, "offensive.ffuf.max_words", 0) or 0)

        wrapper = FFUFWrapper()
        if not wrapper.is_available():
            add_result("ffuf", {"status": "skipped", "reason": "Binary not found"})
            return

        custom_args: list[str] = []
        # [Check 5] Proxy
        proxy = _resolve_proxy(ctx)
        if proxy:
            _logger.info(f"[Evasion] FFUF using proxy: {proxy}")
        _ffuf_profile = (getattr(ctx, "config", {}) or {}).get("_ffuf", {})

        # --- ffuf'u BÜTÇE İÇİNDE BİTİRECEK şekilde boyutla ---------------------
        # Her ffuf çağrısı kill-bütçesi (effective_timeout) İÇİNDE bitmeli; aksi
        # halde -maxtime/kill devreye girer ve eski kod boş JSON üretirdi. Gerçek
        # hızı hedefin gecikmesinden ölç, kelime tavanını ona göre seç. (Bu,
        # "ffuf farklı yerlerde timeout yiyor" şikâyetinin sayısal köküdür.)
        from websecure.integrations.base import effective_timeout as _eff_to_fn
        _eff_threads = int(_ffuf_profile.get("threads", 40))
        if proxy:
            _eff_threads = min(_eff_threads, 10)
        _ffuf_rate = _ffuf_realistic_rate(getattr(ctx, "session", None), url, _eff_threads, _tor_active)
        _call_budget = int(_eff_to_fn(600) or 600)
        # Uzantısız tek çağrıda sığacak kelime tavanı: bütçenin YARISINDA bitsin
        # (kalan yarı = boyutlama hatası payı + ffuf'un kendi -maxtime marjı).
        _base_word_cap = max(500, min(int(_call_budget * 0.5 * _ffuf_rate), 100000))
        if _ffuf_max_words > 0:
            _base_word_cap = _ffuf_max_words
        _logger.info(
            f"[FFUF] hız≈{_ffuf_rate:.1f} req/s | bütçe={_call_budget}s | "
            f"kelime-tavanı={_base_word_cap} (threads={_eff_threads}, tor={_tor_active})"
        )

        # Öncelik: curated discovery listeleri ÖNCE (targeted), sonra paketli/dış
        # listelerin YALNIZ path-keşfine uygun olanları (payload/param/parola/subdomain
        # listeleri elenir — yoksa ffuf'un çoğu çöp denemeye gider, özellikle SecLists
        # kurulu değilken). Curated zaten vetted, doğrudan; all_wls süzülür.
        _disc_from_all = [w for w in all_wls if _is_ffuf_discovery_wordlist(w)]
        _wl_sources = list(curated.get("discovery", [])) + _disc_from_all
        _built_wl = _ffuf_budgeted_wordlist(_wl_sources, _tor_active, _base_word_cap)
        if not _built_wl:
            add_result("ffuf", {"status": "skipped", "reason": "wordlist build failed"})
            return
        merged_wl_path = _built_wl

        # --- Directory/path discovery ---
        _logger.info("Launching FFUF scan with MERGED wordlist...")
        findings = wrapper.run_scan(url, wordlist=merged_wl_path, custom_args=custom_args, proxy=proxy, profile_cfg=_ffuf_profile)
        findings = _drop_soft_not_found(ctx, url, findings, "FFUF")
        for f in findings:
            add_result("discovery", {"tool": "ffuf", **f})

        # --- API endpoint discovery ---
        # Ham curated[0]'ı (220k-1.2M satır) doğrudan KULLANMA — onu da bütçele,
        # yoksa SecLists kuruluyken API taraması da timeout yer (eski bug: bu dal
        # cap'siz curated[0] veriyordu, kodun kendi yorumu "kullanma" diyordu ama
        # API dalı yine de kullanıyordu).
        curated_api = curated.get("api", [])
        _api_sources = list(curated_api)
        if not _api_sources:
            _api_wl_path = os.path.normpath(os.path.join(
                os.path.dirname(__file__), "..", "..", "wordlists", "api_paths.txt"))
            if os.path.isfile(_api_wl_path):
                _api_sources = [_api_wl_path]
        if _api_sources:
            _api_wl_built = _ffuf_budgeted_wordlist(_api_sources, _tor_active, _base_word_cap)
            if _api_wl_built:
                _logger.info("[FFUF] API endpoint scan (bütçeli liste)")
                api_findings = wrapper.run_scan(url, wordlist=_api_wl_built, custom_args=custom_args, proxy=proxy, profile_cfg=_ffuf_profile)
                api_findings = _drop_soft_not_found(ctx, url, api_findings, "FFUF")
                for f in api_findings:
                    add_result("discovery", {"tool": "ffuf", "category": "api", **f})

        # --- File extension discovery: tech-aware via get_tech_extensions() ---
        _ff_techs = list(getattr(ctx, "technologies", []) or [])
        sensitive_exts = get_tech_extensions(_ff_techs)
        # KRİTİK: -e ile her kelime (1 + uzantı_sayısı) kez denenir. Uzantı listesi
        # DAİMA ≥8 (varsayılan yedek/config seti), çoğu 14-20+. Wordlist'i bölmezsek
        # istek sayısı 9-21x patlar → garantili timeout/kill (uzantı taramasının
        # her seferinde boş dönmesinin sebebi buydu). Tavanı (1+uzantı) ile böl ki
        # toplam istek dizin taramasıyla aynı bütçede kalsın.
        _ext_count = (sensitive_exts.count(",") + 1) if sensitive_exts else 0
        _ext_cap = max(200, _base_word_cap // (1 + _ext_count)) if _ext_count else _base_word_cap
        _ext_wl_built = _ffuf_budgeted_wordlist(_wl_sources, _tor_active, _ext_cap)
        if _ext_wl_built:
            _logger.info(
                f"[FFUF] Extension scan (techs: {_ff_techs or 'generic'}): {sensitive_exts} "
                f"| kelime≤{_ext_cap}×(1+{_ext_count})"
            )
            ext_findings = wrapper.run_scan(
                url,
                wordlist=_ext_wl_built,
                extensions=sensitive_exts,
                custom_args=custom_args,
                proxy=proxy,
                profile_cfg=_ffuf_profile,
            )
            ext_findings = _drop_soft_not_found(ctx, url, ext_findings, "FFUF")
            try:
                from websecure.scanners.js_analyzer import classify_discovered_file
                # FP GUARD: classify_discovered_file YALNIZ URL uzantısına bakar (.bak/
                # .config → "exposed"). Catch-all SPA her yola 200 + HTML index döndürür
                # → her uzantı sahte "High" olur (juice-shop'ta 71 FP). Adayı yeniden
                # çekip GERÇEK dosya mı doğrula (genuine-hit + HTML-shell değil). Gerçek
                # açık .bak/config (gerçek içerik) High kalır; catch-all Info'ya düşer.
                # Bütçeli: doğrulama isteği Tor'da pahalı → en çok _SF_VERIFY_CAP aday.
                _sf_session = getattr(ctx, "session", None) or hardened_session({})
                try:
                    from websecure.core.fp_reducer import SoftNotFoundBaseline as _SNB
                    _sf_baseline = _SNB.for_target(_sf_session, url)
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.phases._tools.run_ffuf_scan", _swallowed)
                    _sf_baseline = None
                _SF_VERIFY_CAP = 80
                _sf_checked = 0
                for f in ext_findings:
                    f_url = f.get("url", "")
                    f_status = f.get("status", 200)
                    classified = classify_discovered_file(f_url, f_status)
                    if not classified:
                        add_result("files_discovered", {"tool": "ffuf", "severity": "Info", **f})
                        continue
                    _genuine = False
                    if _sf_checked < _SF_VERIFY_CAP:
                        _sf_checked += 1
                        _genuine = _sensitive_file_is_genuine(_sf_session, f_url, _sf_baseline)
                    if _genuine:
                        add_result("files_discovered", classified)
                        if classified.get("severity") in ("Critical", "High"):
                            add_result("offensive", classified)
                    else:
                        # Doğrulanamadı (catch-all/HTML shell ya da bütçe doldu) →
                        # High/offensive'e YÜKSELTME, bilgi olarak tut.
                        # Tür adı "Exposed" iddiası TAŞIMAZ (O7b tur-2: juice /api-docs/*
                        # swagger catch-all'ı "Sensitive File Exposed: .config" görünüyordu).
                        _ext = str(classified.get("type", "")).rpartition(":")[2].strip()
                        add_result("files_discovered", {
                            "tool": "ffuf", "severity": "Info",
                            "type": f"Discovered Path (unverified {_ext})" if _ext else "Discovered Path",
                            "url": f_url, "status": f_status,
                            "note": "doğrulanmadı (catch-all/HTML shell olabilir)",
                        })
            except ImportError:
                for f in ext_findings:
                    add_result("files_discovered", {"tool": "ffuf", "severity": "Info", **f})

        # --- Header fuzzing: IP spoofing / auth bypass / WAF bypass ---
        _hdr_fuzz_enabled = _get_config(ctx, "ffuf.header_fuzzing", True)
        if _hdr_fuzz_enabled:
            try:
                hdr_findings = wrapper.fuzz_headers(
                    url=url,
                    proxy=proxy,
                    threads=min(int(_ffuf_profile.get("threads", 20)), 20),
                )
                # FP GUARD: bir header "bypass"ı yalnız baseline'a (header'sız istek)
                # GÖRE erişim durumu değiştiğinde gerçektir. Eskiden ffuf -mc ile dönen
                # HER 200 işaretleniyordu → catch-all/public sayfada 326 sahte "Auth
                # Bypass [Medium]" (aynı URL, payload=N/A). Gerçek bypass (403→200) ve
                # içerik-bazlı bypass korunur; baseline ile aynı yanıtlar elenir.
                _hf_session = getattr(ctx, "session", None) or hardened_session({})
                _hf_base_status, _hf_base_len = _header_fuzz_baseline(_hf_session, url)
                _hf_kept = [hf for hf in hdr_findings
                            if _is_real_header_bypass(_hf_base_status, _hf_base_len, hf)]
                for hf in _hf_kept:
                    hdr_name = hf.get("fuzzed_header", "unknown")
                    hdr_val = hf.get("input", "")
                    hdr_status = hf.get("status", 0)
                    add_result("offensive", {
                        "type": "Header Fuzzing — Potential Auth/IP Bypass",
                        "severity": "Medium",
                        "url": url,
                        "tool": "ffuf",
                        "fuzz_mode": "header_value",
                        "fuzzed_header": hdr_name,
                        "fuzzed_value": hdr_val,
                        "status": hdr_status,
                        "baseline_status": _hf_base_status,
                        "message": (
                            f"Header '{hdr_name}: {hdr_val}' → HTTP {hdr_status} "
                            f"(baseline header'sız: HTTP {_hf_base_status}) — erişim durumu "
                            "değişti, olası auth/IP bypass"
                        ),
                    })
                if _hf_kept:
                    _logger.info(
                        f"[FFUF] Header fuzzing: {len(_hf_kept)} gerçek bypass "
                        f"({len(hdr_findings)} aday, {len(hdr_findings) - len(_hf_kept)} "
                        f"baseline-eşi elendi; baseline=HTTP {_hf_base_status})"
                    )
                elif hdr_findings:
                    _logger.info(
                        f"[FFUF] Header fuzzing: {len(hdr_findings)} aday baseline ile aynı "
                        f"(HTTP {_hf_base_status}) → bypass değil, hepsi elendi"
                    )
            except Exception as _hdr_exc:
                _logger.debug(f"[FFUF] Header fuzzing skipped: {_hdr_exc!r}")

            # --- Gizli header ADI keşfi (FUZZ: 1) ---
            # Değer-fuzz'dan farkı: bilinen header'a değer denemez, header'ın
            # VARLIĞININ davranışı değiştirip değiştirmediğine bakar (debug/iç
            # header'lar). Aynı baseline kuralı: yalnız erişim durumu ya da içerik
            # belirgin değişirse bulgu — yoksa normal sayfada her ad 200 döner.
            try:
                _hn_raw = wrapper.fuzz_header_names(
                    url=url,
                    proxy=proxy,
                    threads=min(int(_ffuf_profile.get("threads", 20)), 20),
                    deadline=_phase_deadline(),
                )
                if _hn_raw:
                    _hn_session = getattr(ctx, "session", None) or hardened_session({})
                    _hn_bs, _hn_bl = _header_fuzz_baseline(_hn_session, url)
                    _hn_kept = [h for h in _hn_raw
                                if _is_real_header_bypass(_hn_bs, _hn_bl, h)]
                    for h in _hn_kept:
                        _hn_name = h.get("input", "") or "unknown"
                        add_result("offensive", {
                            "type": "Hidden Header Changes Response",
                            "severity": "Low",
                            "url": url,
                            "tool": "ffuf",
                            "fuzz_mode": "header_name",
                            "fuzzed_header": _hn_name,
                            "fuzzed_value": "1",
                            "status": h.get("status", 0),
                            "baseline_status": _hn_bs,
                            "message": (
                                f"'{_hn_name}: 1' header'ı yanıtı değiştirdi → HTTP "
                                f"{h.get('status', 0)} / {h.get('length', '?')} bayt "
                                f"(baseline: HTTP {_hn_bs} / {_hn_bl} bayt) — gizli/iç "
                                "header davranışı, elle doğrulayın"
                            ),
                        })
                    _logger.info(
                        f"[FFUF] Header-adı keşfi: {len(_hn_kept)} davranış değiştiren "
                        f"/ {len(_hn_raw)} aday (baseline HTTP {_hn_bs})"
                    )
            except Exception as _hn_exc:
                _logger.debug(f"[FFUF] Header-adı keşfi atlandı: {_hn_exc!r}")

    finally:
        # Cleanup — dizin + API + uzantı bütçeli temp listelerinin hepsi silinmeli.
        for _tmp in (merged_wl_path, _api_wl_built, _ext_wl_built):
            if _tmp and os.path.exists(_tmp):
                try:
                    os.remove(_tmp)
                except OSError:
                    pass
        _logger.debug("FFUF temp wordlists deleted.")


_UNIFORM_MIN_HITS = 20        # ≥ bu kadar farklı yol bayt-bayt AYNI yanıt → şablon
_NOT_FOUND_STATUSES = frozenset({404, 410})


def _is_directory_redirect(f: dict) -> bool:
    """3xx yanıtı istenen yolun SONUNA '/' ekleyen adrese mi gidiyor?

    Apache/nginx gerçek dizinde böyle davranır (/admin → /admin/): varlık kanıtı.
    Tersi (Next.js /x/ → /x, var olmayan yolda da olur) ya da sabit bir yere (giriş
    sayfası) gitmek kanıt değildir."""
    status = f.get("status")
    if not isinstance(status, int) or not 300 <= status < 400:
        return False
    loc = str(f.get("redirect_location") or "").strip()
    if not loc:
        return False
    url = str(f.get("url") or "")
    req_path = urlparse(url).path or "/"
    loc_path = urlparse(urljoin(url, loc)).path or "/"
    return not req_path.endswith("/") and loc_path == req_path + "/"


def _drop_uniform_responses(findings: list, tool: str) -> list:
    """İçerik keşfi isabetlerinden şablon yanıtları ele (ağ gerektirmez).

    1) 404/410 tanımı gereği isabet değildir (feroxbuster 2.14 varsayılanı yazar).
    2) ≥_UNIFORM_MIN_HITS farklı yol bayt-bayt aynı yanıtı (durum + boyut) dönüyorsa
       o yanıt bir şablondur: WAF ban sayfası, catch-all kabuk, boş 403, yol
       normalleştiren yönlendirme. HER böyle grup elenir. Eskiden yalnız EN BÜYÜK grup,
       o da sonuçların %60'ını geçerse eleniyordu: circlecoffee'de (2026-12-13) dört
       şablon yan yana (404×217, 403×149, 403×74, 308×33) olduğundan en büyüğü %46'da
       kaldı, hiçbiri elenmedi → 440 sahte uç (saldırı yüzeyinin %81'i) enjeksiyon
       fazlarına gitti. Taban çizgisi (SoftNotFoundBaseline) tarama başında ölçülür;
       ban sonradan başlarsa onu yalnız bu süzgeç yakalar.
    Gerçek dizin yönlendirmeleri (nginx'te hepsi aynı boyutta 301 /x → /x/) gruptan
    muaftır: varlık kanıtıdırlar."""
    kept = [f for f in findings
            if not (isinstance(f, dict) and f.get("status") in _NOT_FOUND_STATUSES)]
    if len(kept) != len(findings):
        _logger.info("[%s] %d isabet 404/410 ('yok') — elendi", tool, len(findings) - len(kept))
    groups: dict = {}
    for f in kept:
        if (isinstance(f, dict) and f.get("status") is not None
                and f.get("length") is not None and not _is_directory_redirect(f)):
            groups.setdefault((f.get("status"), f.get("length")), []).append(f)
    drop: set = set()
    for (status, length), hits in groups.items():
        if len(hits) >= _UNIFORM_MIN_HITS:
            _logger.info("[%s] %d/%d isabet aynı yanıt (HTTP %s, %s bayt) — şablon "
                         "(catch-all/WAF/normalleştirme), elendi",
                         tool, len(hits), len(findings), status, length)
            drop.update(id(f) for f in hits)
    return [f for f in kept if id(f) not in drop]


def _offensive_targets(findings: list) -> list:
    """Keşif isabetlerinden enjeksiyon fazlarına gidecek URL'ler.

    Yalnız uygulamaya ulaşan yanıtlar hedeftir (2xx, 401, 405, 5xx). 403'te yük
    uygulamaya varmadan reddedilir; yönlendirme saplaması içerik değildir — ikisi de
    raporda keşif olarak kalır (403 atlatmayı bypass_403 kendi keşfiyle yapar).
    Gerçek dizin yönlendirmesi kanonik adrese (/x/) çevrilir."""
    out: list = []
    for f in findings:
        if not isinstance(f, dict) or not f.get("url"):
            continue
        status = f.get("status")
        if _is_directory_redirect(f):
            out.append(urljoin(str(f["url"]), str(f.get("redirect_location")).strip()))
        elif isinstance(status, int) and (200 <= status < 300 or status in (401, 405)
                                          or 500 <= status < 600):
            out.append(str(f["url"]))
    return out


def _drop_soft_not_found(ctx, url: str, findings: list, tool: str) -> list:
    """ffuf/feroxbuster isabetlerinden kök veya DİZİN catch-all "yok" yanıtına eşit
    olanları (aynı durum, tolerans içinde aynı boyut) eler.

    O7b tur-2: juice /api/* ve /rest/* için yola göre boyutu değişen 500 "Unexpected
    path" sayfası döndürür → sabit -fs onu kaçırıyor, ~400 sahte uç enjeksiyon
    fazlarını süre tavanına itiyordu. Dizin örneği SoftNotFoundBaseline'da önbellekli."""
    findings = _drop_uniform_responses(findings, tool)
    session = getattr(ctx, "session", None)
    if session is None or not findings:
        return findings
    try:
        from websecure.core.fp_reducer import SoftNotFoundBaseline
        nf = SoftNotFoundBaseline.for_target(session, url)
    except Exception as exc:
        _logger.debug("[%s] soft-404 baseline alınamadı: %r", tool, exc)
        return findings
    kept = [f for f in findings
            if not (isinstance(f, dict)
                    and nf.matches_status_length(f.get("url", ""), f.get("status"), f.get("length")))]
    if len(kept) != len(findings):
        _logger.info("[%s] %d/%d isabet catch-all 'yok' yanıtıyla aynı — elendi",
                     tool, len(findings) - len(kept), len(findings))
    return kept


def _ferox_catch_all_filters(ctx, url: str) -> list[str]:
    """Her yola aynı sayfayla 200 dönen (catch-all/SPA) hedefte feroxbuster filtreleri.

    Filtrelenmeyen catch-all yanıtı feroxbuster'a "dizin" görünür ve --depth kadar
    özyinelenir: kelime listesi × kelime listesi × … benzersiz URL seli (O7b tur-2:
    juice-shop /wp-admin/umbraco/, /node/components/… → hedef 4 GB bellekle çöktü).
    Kök "yok" sayfasına benzeyen yanıtlar elenir → ne rapora ne özyinelemeye girer.
    Catch-all değilse (normal 404) boş liste: davranış değişmez."""
    session = getattr(ctx, "session", None)
    if session is None:
        return []
    try:
        from websecure.core.fp_reducer import SoftNotFoundBaseline
        nf = SoftNotFoundBaseline.for_target(session, url)
    except Exception as exc:
        _logger.debug("[Feroxbuster] catch-all baseline alınamadı: %r", exc)
        return []
    if not nf.is_catch_all:
        return []
    args = ["--filter-similar-to", url.rstrip("/") + "/ws-nonexistent-" + os.urandom(6).hex()]
    for size in sorted({s.length for s in nf.samples if s.length}):
        args.extend(["--filter-size", str(size)])
    _logger.info("[Feroxbuster] Catch-all hedef — benzer/aynı boyutlu yanıtlar filtreleniyor: %s", args)
    return args


def run_feroxbuster_scan(ctx) -> None:
    """
    Runs Feroxbuster for content discovery.
    """
        
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None) or getattr(ctx, "target", None)
    if not url:
        return

    # ffuf ile aynı kapı: profillerin disabled_modules'u offensive.<araç>.enabled yazar.
    if not (_get_config(ctx, "feroxbuster.enabled", True)
            and _get_config(ctx, "offensive.feroxbuster.enabled", True)):
        return

    wrapper = FeroxbusterWrapper()
    if not wrapper.is_available():
        add_result("feroxbuster", {"status": "skipped", "reason": "Binary not found"})
        return

    _logger.info("Launching Feroxbuster scan...")
    # Correct config paths: feroxbuster.depth takes priority over discovery.feroxbuster.depth
    depth = int(_get_config(ctx, "feroxbuster.depth",
                _get_config(ctx, "discovery.feroxbuster.depth", 3)))
    wordlist = _get_config(ctx, "feroxbuster.wordlist", "")
    # Profil ayarı (_feroxbuster: stealth threads=1 + --rate-limit) config'i ezer.
    _fx_profile = (getattr(ctx, "config", None) or {}).get("_feroxbuster") or {}
    threads = int(_fx_profile.get("threads")
                  or _get_config(ctx, "feroxbuster.threads", 50) or 50)

    extra_args = [str(a) for a in (_fx_profile.get("extra_args") or [])]
    # [Check 5] Proxy
    proxy = _resolve_proxy(ctx)
    if proxy:
        extra_args.extend(["--proxy", proxy])
    _ca_filters = _ferox_catch_all_filters(ctx, url)
    if _ca_filters:
        extra_args.extend(_ca_filters)
        # Catch-all'da alt dizinler de kendi "yok" sayfasını (ör. /api/* 500) üretir;
        # derin özyineleme yeni içerik değil benzersiz-URL seli getirir → derinlik ≤2.
        depth = min(depth, 2)

    findings = wrapper.scan(url, wordlist=wordlist or None, threads=threads, depth=depth,
                            extra_args=extra_args)
    findings = _drop_soft_not_found(ctx, url, findings, "Feroxbuster")

    for f in findings:
        add_result("discovery", {"tool": "feroxbuster", **f})

    # [WS3] FEEDBACK LOOP: yalnız uygulamaya ulaşan isabetler saldırı listesine girer
    # (403/yönlendirme saplaması enjeksiyon hedefi değil — bkz. _offensive_targets).
    new_eps = _offensive_targets(findings)
    if new_eps:
        _n_added = _merge_endpoints(_results_dict(ctx), new_eps)
        if _n_added:
             _logger.info(f"[Feroxbuster] Added {_n_added} new endpoints to offensive context.")


_CONFIRMED_SEVERITIES = {"critical", "high", "medium", "low"}


def _confirmed_param_slots() -> set:
    """Dedike tarayıcıların raporladığı (netloc, yol, parametre) kümesi.

    Bulgu `param` taşımıyorsa (bazı tarayıcılar yalnız URL yazar) URL'in sorgu
    parametrelerinin tamamı o bulguya ait sayılır."""
    slots: set = set()
    try:
        from websecure.core.reporting import get_global_results
        buckets = get_global_results()
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.phases._tools._confirmed_param_slots", _swallowed)
        return slots
    for items in buckets.values():
        if not isinstance(items, list):
            continue
        for f in items:
            if not isinstance(f, dict) or f.get("tool") == "polyglot_probe":
                continue
            sev = str(f.get("severity") or "").lower()
            if sev not in _CONFIRMED_SEVERITIES:
                continue
            try:
                pr = urlparse(str(f.get("url") or ""))
            except ValueError:
                continue
            if not pr.netloc:
                continue
            path = pr.path.rstrip("/") or "/"
            param = f.get("param") or f.get("parameter")
            names = [str(param)] if param else [k for k, _ in parse_qsl(pr.query, keep_blank_values=True)]
            for n in names:
                slots.add((pr.netloc, path, n))
    return slots


def run_polyglot_probe(ctx) -> None:
    """
    Generic Polyglot Injection-Surface Probe — paketli wordlists/values.txt'yi (polyglot
    saldırı-değerleri: SSRF metadata, XXE, sleep, traversal, JWT…) keşfedilen HER query
    parametresine püskürtür ve REAKTİF parametreleri bir TRİYAJ sinyali olarak işaretler:
      • saldırı-şekilli girdide sunucu HATASI (5xx, baseline 5xx değilken)  -> Low
      • payload'ın HAM (escape'siz) YANSIMASI (<...> içeren payload aynen dönerse) -> Info
    Dedike tarayıcılarla (sqli/xss/lfi…) YARIŞMAZ — onaylı zafiyet iddia etmez, yalnız
    "şu parametre saldırı girdisine tepkili, derinlemesine bakılmalı" der. Tor-farkında
    cap'ler ile istek sayısı sınırlı. (Eskiden orphan olan values.txt'nin evi.)
    """
    try:
        url = (getattr(ctx, "base_url", None) or getattr(ctx, "url", None)
               or getattr(ctx, "target", None))
        if not url:
            return
        if not _get_config(ctx, "offensive.polyglot_probe.enabled", True):
            return
        session = getattr(ctx, "session", None)
        if session is None:
            import requests as _rq
            session = _rq.Session()

        from websecure.core.payloads import load_external_payloads
        polyglots = [p.strip() for p in (load_external_payloads("values") or [])
                     if p and p.strip() and not p.strip().startswith("#")]
        if not polyglots:
            add_result("meta", {"stage": "polyglot_probe", "status": "skipped:no-values"})
            return

        tor = bool(_resolve_proxy(ctx)) or os.environ.get("WEBSECURE_TOR_ACTIVE") == "1"
        max_params = 15 if tor else 40
        max_vals = 8 if tor else 15
        polyglots = polyglots[:max_vals]

        from urllib.parse import urlparse, parse_qsl, urlencode

        results = getattr(ctx, "results", {}) or {}
        # Çerçeve görüntü proxy'si (/_next/image?url=&w=&q=) enjeksiyon yüzeyi
        # değil: parametreleri yalnız görüntü boyutlandırır (yalnız SSRF anlamlı).
        from websecure.core.utils.net import is_framework_media_proxy
        endpoints = [e for e in (results.get("endpoints", []) or [])
                     if not (isinstance(e, str) and is_framework_media_proxy(e))]
        if url not in endpoints:
            endpoints.insert(0, url)

        # Dedike bir tarayıcının ZATEN raporladığı (yol, parametre) çiftleri:
        # triyaj sinyali orada yeni bilgi taşımaz, yalnız aynı açığı ikinci kez
        # (doğrulanmamış) bulgu olarak yazar → atlanır.
        confirmed = _confirmed_param_slots()

        # Aday (endpoint, param) çiftleri — yalnız query parametresi olanlar
        candidates = []
        seen_pairs = set()
        for ep in endpoints:
            try:
                pr = urlparse(ep)
                for (k, _v) in parse_qsl(pr.query, keep_blank_values=True):
                    key = (pr.scheme, pr.netloc, pr.path, k)
                    if key in seen_pairs:
                        continue
                    if (pr.netloc, pr.path.rstrip("/") or "/", k) in confirmed:
                        seen_pairs.add(key)
                        continue
                    seen_pairs.add(key)
                    candidates.append((ep, k))
                    if len(candidates) >= max_params:
                        break
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.phases._tools.run_polyglot_probe", _swallowed)
                continue
            if len(candidates) >= max_params:
                break
        if not candidates:
            add_result("meta", {"stage": "polyglot_probe", "status": "completed",
                                "params_probed": 0, "flagged": 0})
            return

        _to = 12
        flagged = 0
        for ep, param in candidates:
            try:
                pr = urlparse(ep)
                base_q = dict(parse_qsl(pr.query, keep_blank_values=True))
                # baseline (benign deger)
                bq = dict(base_q); bq[param] = "wsbenign1"
                try:
                    b_resp = session.get(pr._replace(query=urlencode(bq)).geturl(),
                                         timeout=_to, allow_redirects=False)
                    base_status = b_resp.status_code
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.phases._tools.run_polyglot_probe", _swallowed)
                    base_status = None

                hit = None
                for v in polyglots:
                    q = dict(base_q); q[param] = v
                    try:
                        r = session.get(pr._replace(query=urlencode(q)).geturl(),
                                        timeout=_to, allow_redirects=False)
                    except Exception as _swallowed:
                        _logger.debug("%s yutuldu: %r", "core.phases._tools.run_polyglot_probe", _swallowed)
                        continue
                    # 1) error-reactive (en guclu sinyal)
                    if r.status_code >= 500 and (base_status is None or base_status < 500):
                        hit = ("error", v, r.status_code); break
                    # 2) HAM (escape'siz) yansima: <...> iceren payload aynen donduyse
                    if ("<" in v and ">" in v) and v in (r.text or ""):
                        hit = ("reflect", v, r.status_code)
                        # error daha guclu — taramaya devam, error bulunca ustune yaz
                        continue
                if hit:
                    kind, v, code = hit
                    sev = "Low" if kind == "error" else "Info"
                    signal = ("saldırı girdisinde sunucu hatası (5xx)" if kind == "error"
                              else "payload ham/escape'siz yansıdı (olası enjeksiyon yüzeyi)")
                    add_result("offensive", {
                        "type": "Injection Surface (Polyglot Probe)",
                        "severity": sev,
                        "url": ep,
                        "param": param,
                        "tool": "polyglot_probe",
                        "verified": False,
                        "evidence": {
                            "signal": signal,
                            "payload": v[:120],
                            "status": code,
                            "baseline_status": base_status,
                        },
                        "message": (
                            f"Parametre '{param}' polyglot saldırı girdisine tepki verdi: {signal}. "
                            "TRİYAJ sinyali — onaylı zafiyet DEĞİL; dedike tarayıcı doğrulamalı."
                        ),
                    })
                    flagged += 1
            except Exception as exc:
                _logger.debug(f"[polyglot_probe] {ep} [{param}]: {exc!r}")

        add_result("meta", {"stage": "polyglot_probe", "status": "completed",
                            "params_probed": len(candidates), "flagged": flagged})
        _logger.info(f"[polyglot_probe] {len(candidates)} parametre tarandı, {flagged} reaktif")
    except Exception as e:
        _logger.debug(f"[polyglot_probe] error: {e!r}")
        add_result("meta", {"stage": "polyglot_probe", "status": "skipped:error",
                            "error": str(e)[:200]})


def run_nuclei_scan(ctx) -> None:
    """
    Nuclei vulnerability scanner — tam entegrasyon.

    Özellikler:
      - Tech-aware template seçimi (ctx.technologies)
      - Stealth / Agresif profil (rate-limit + concurrency)
      - OAST/interactsh entegrasyonu (ctx.oast_domain → -iserver/-interactsh-url)
      - Mevcut WebSecure bulgularıyla deduplication (fingerprint bazlı)
      - Tespit edilen yeni teknolojileri ctx.technologies'e ekler
      - Şablon güncelleme (stealth'te atlanır)
    """
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None)
    if not url:
        return

    if not _get_config(ctx, "nuclei.enabled", True):
        add_result("nuclei", {"status": "skipped", "reason": "Disabled in config"})
        return

    wrapper = NucleiWrapper()
    if not wrapper.is_available():
        add_result("nuclei", {"status": "skipped", "reason": "nuclei binary not found"})
        _logger.warning(
            "[Nuclei] Binary bulunamadı. "
            "tools/nuclei/nuclei (Linux/macOS) veya tools/nuclei/nuclei.exe (Windows) "
            "yoluna koyun ya da PATH'e ekleyin."
        )
        return

    # ------------------------------------------------------------------
    # Profil tespiti: stealth / aggressive / normal
    # ------------------------------------------------------------------
    cfg = getattr(ctx, "config", {}) or {}
    _scan_profile = str(
        (cfg.get("settings") or {}).get("scan_profile", "normal")
    ).lower()
    if _scan_profile not in ("stealth", "aggressive", "normal"):
        _scan_profile = "normal"

    # ------------------------------------------------------------------
    # Parametre toplama
    # ------------------------------------------------------------------
    tech_stack   = list(getattr(ctx, "technologies", []) or [])
    proxy        = _resolve_proxy(ctx)
    # Profil (_nuclei: cicd/bug_bounty "critical,high", api_only tags="api") önceliklidir.
    nuclei_cfg   = cfg.get("_nuclei", {}) or {}
    severity     = (nuclei_cfg.get("severity")
                    or _get_config(ctx, "nuclei.severity", "low,medium,high,critical"))
    extra_tags   = str(nuclei_cfg.get("tags") or _get_config(ctx, "nuclei.tags", "") or "")
    auto_update  = bool(_get_config(ctx, "nuclei.auto_update", True))
    tags         = extra_tags.strip() if extra_tags.strip() else None

    # OAST domain (interactsh subdomain — kör SSRF/RCE tespiti)
    interactsh_url: Optional[str] = None
    oast_domain = getattr(ctx, "oast_domain", None)
    if oast_domain:
        # Tam URL formatı: https://xyz.oast.pro veya dns://xyz.oast.pro
        interactsh_url = oast_domain if "://" in oast_domain else f"https://{oast_domain}"
        _logger.info(f"[Nuclei] OAST callback URL: {interactsh_url}")

    # ------------------------------------------------------------------
    # Deduplication: mevcut WebSecure fingerprint'leri topla
    # ------------------------------------------------------------------
    existing_fps: set = set()
    try:
        results_dict = getattr(ctx, "results", {}) or {}
        for bucket in ("offensive", "xss", "sqli", "ssrf", "nuclei"):
            for item in (results_dict.get(bucket) or []):
                if isinstance(item, dict):
                    key = f"{item.get('template_id','')}{item.get('url','')}"
                    if key:
                        import hashlib as _h
                        existing_fps.add(
                            _h.md5(key.encode(), usedforsecurity=False).hexdigest()
                        )
    except Exception as _dedup_exc:
        _logger.debug(f"[Nuclei] Dedup fingerprint toplama hatası: {_dedup_exc!r}")

    # ------------------------------------------------------------------
    # Şablon güncelleme (stealth'te atla)
    # ------------------------------------------------------------------
    if auto_update and _scan_profile != "stealth":
        _logger.info("[Nuclei] Şablon güncelliği kontrol ediliyor...")
        try:
            wrapper.update_templates(force=False, timeout=60)
            ver = wrapper.get_template_version()
            if ver:
                _logger.info(f"[Nuclei] Şablonlar hazır: {ver}")
        except Exception as _nu_exc:
            _logger.debug(f"[Nuclei] Şablon güncelleme kontrolü başarısız: {_nu_exc!r}")

    # ------------------------------------------------------------------
    # Tarama
    # ------------------------------------------------------------------
    _logger.info(
        f"[Nuclei] Tarama başlıyor → {url} "
        f"(profil={_scan_profile}, tech={tech_stack or 'auto'}, "
        f"oast={'evet' if interactsh_url else 'hayır'})"
    )

    findings = wrapper.scan(
        target=url,
        tags=tags,
        severity=severity,
        proxy=proxy,
        tech_stack=tech_stack,
        profile_cfg=nuclei_cfg,
        profile=_scan_profile,
        interactsh_url=interactsh_url,
        auto_update=False,           # Yukarıda zaten ele alındı
        deduplicate_fps=existing_fps,
    )

    # ------------------------------------------------------------------
    # Sonuçları dağıt
    # ------------------------------------------------------------------
    crit_high_count = 0
    new_techs: list = []

    for finding in findings:
        sev = finding.get("severity", "Info")
        add_result("nuclei", finding)

        # Critical / High / Medium → offensive bucket'a da ekle
        if sev in ("Critical", "High", "Medium"):
            add_result("offensive", finding)
            crit_high_count += 1

        # Tech detection bulguları CVE değil — technologies listesine ekle
        if finding.get("is_tech_detection"):
            new_techs.append(finding.get("vuln_type", "").lower())

    # Yeni teknolojileri ctx.technologies'e ekle
    if new_techs:
        existing_techs = list(getattr(ctx, "technologies", []) or [])
        merged = list(set(existing_techs + new_techs))
        try:
            ctx.technologies = merged
        except AttributeError:
            pass
        _logger.info(f"[Nuclei] Yeni teknoloji tespiti: {new_techs}")

    # CVE özeti meta'ya
    cve_list = [
        cve
        for f in findings
        for cve in (f.get("cve_ids") or [])
        if cve
    ]

    add_result("meta", {
        "stage":        "nuclei",
        "findings":     len(findings),
        "crit_high":    crit_high_count,
        "cve_count":    len(cve_list),
        "cve_ids":      sorted(set(cve_list))[:20],  # ilk 20 CVE
        "profile":      _scan_profile,
        "oast_enabled": bool(interactsh_url),
        "template_ver": wrapper.get_template_version() or "unknown",
    })

    _logger.info(
        f"[Nuclei] Tamamlandı: {len(findings)} bulgu "
        f"({crit_high_count} Kritik/Yüksek, {len(cve_list)} CVE)"
    )


def run_js_analysis(ctx) -> None:
    """
    Discovers and analyses JavaScript files on the target:
    - Extracts hidden API endpoints / internal paths
    - Detects hardcoded secrets, tokens, API keys
    """
    url = getattr(ctx, "base_url", None) or getattr(ctx, "url", None) or getattr(ctx, "target", None)
    if not url:
        return

    if not _get_config(ctx, "offensive.scanners.js_analysis.enabled", True):
        add_result("js", {"status": "skipped", "reason": "Disabled in config"})
        return

    from websecure.scanners.js_analyzer import JSAnalyzer

    _logger.info("[JSAnalyzer] Starting JavaScript file analysis...")
    results_bucket = getattr(ctx, "results", {}) or {}
    session = getattr(ctx, "session", None)

    analyzer = JSAnalyzer(session=session, results=results_bucket, debug=False)
    findings = analyzer.run(url)

    for f in findings:
        add_result("js", f)
        if f.get("severity") in ("High", "Critical"):
            add_result("offensive", f)

    # JS'ten çıkan gerçek API uçları saldırı listesine (O7b): eskiden yalnız rapora
    # yazılıyordu → SPA'nın /rest API'si hiç taranmıyordu (juice-shop SQLi kaçtı).
    surface = JSAnalyzer.attack_surface_urls(findings, url)
    # JS'ten okunan HTTP yöntemleri (PATCH/PUT gövdeli API'ler) → yöntem-farkında
    # tarayıcılar (nosqli) results["api_methods"]'tan okur.
    hints = JSAnalyzer.api_method_hints(findings, url)
    if hints:
        _rd = _results_dict(ctx)
        if isinstance(_rd, dict):
            _am = _rd.setdefault("api_methods", {})
            for _u, _ms in hints.items():
                _am[_u] = sorted(set(_am.get(_u, [])) | set(_ms))
    if surface:
        _n = _merge_endpoints(_results_dict(ctx), surface)
        add_result("meta", {"stage": "js_analysis", "attack_surface": len(surface), "added": _n})
        _logger.info("[JSAnalyzer] %d JS endpoint(s) → saldırı listesi (%d yeni)", len(surface), _n)

    _logger.info(f"[JSAnalyzer] Done. {len(findings)} finding(s) recorded.")
