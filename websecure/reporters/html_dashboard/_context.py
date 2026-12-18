"""Rapor baglami: meta/hedef cozumu, bulgu kovalari (_FINDING_BUCKETS), bulgu toplama/dedup/istatistik, hedef IP.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations
import logging

from datetime import datetime
from datetime import timezone
from websecure.reporters import finding_dedup_key
from websecure.reporters import severity_rank
from websecure.reporters.html_dashboard._common import (
    _HTML_SEV_NORM,
)


# Gerçek "bulgu" taşıyan kovalar. Rapor agregasyonu YALNIZ bunları toplar; böylece
# 'endpoints' (binlerce URL), 'charts', 'meta', '*_summary' gibi keşif/meta kovaları
# bulgu sayısını şişirmez. Bir tarayıcı kovasını buraya eklemek = rapora bağlamak.
_FINDING_BUCKETS: tuple = (
    "final", "offensive", "xss", "csrf", "jwt", "sqli", "nosqli",
    "ssrf", "xxe", "graphql", "file_upload", "auth", "auth_matrix",
    "headers", "security_headers", "rate_limit", "request_smuggling",
    "session_scanner", "mass_assignment", "ws_fuzz", "infrastructure",
    "sqlmap", "feroxbuster", "ffuf", "nuclei", "owasp",
    "discovery", "passive", "subdomains", "vulnerability",
    "portscan", "nmap", "tls", "tls_findings", "js_analysis", "files_discovered",
    "httpx", "http_probe", "katana", "crawl", "dalfox", "amass", "subfinder",
    "interactsh", "oast",
    "clickjacking", "param_pollution", "bypass_403", "business_logic",
    "oauth2", "cache_poisoning", "host_header",
    # --- Eskiden HTML agregasyon listesinde EKSİK olan gerçek bulgu kovaları ---
    # Bunlar olmadan CORS/DOM XSS dışı (owasp-kategorize) bulgular ve doğrudan-kova
    # tarayıcıları raporda görünmüyordu.
    "cors", "dom_xss", "crlf_injection", "lfi", "cmdi", "ssti", "idor",
    "subdomain_takeover", "prototype_pollution", "deserialization", "secrets",
    "open_redirect", "ssl", "tls_summary",
    "a01_broken_access_control", "a02_crypto_failures", "a03_injection",
    "a04_insecure_design", "a05_backup_scan", "a05_backup_scan_ext",
    "a06_vulnerable_components",
    "a07_authentication", "a08_integrity_failures", "a09_logging_failures",
    "a10_ssrf",
)


def _max_finding_bucket_len(results: dict, exclude: str = "final") -> int:
    """En kalabalık TEK bulgu-kovasının (final hariç) eleman sayısı.

    'final' kovasının OTORİTER (tam, konsolide) liste olup olmadığını anlamak için
    kullanılır: gerçek bir final, herhangi bir tek ham kovadan küçük OLAMAZ. Küçükse
    → final kısmi/kirli (ör. yalnız TLS yazmış, kesintiye uğramış tarama) demektir.
    """
    _mx = 0
    for _b in _FINDING_BUCKETS:
        if _b == exclude:
            continue
        _v = results.get(_b)
        if isinstance(_v, list):
            _mx = max(_mx, len(_v))
    return _mx


def _derive_target_from_results(results: dict) -> str:
    """meta.target kaybolduğunda hedef adını bulgulardan/nmap/sertifikadan türet."""
    if not isinstance(results, dict):
        return ""
    # 1) TLS sertifika subject CN (en güvenilir host adı)
    for _k in ("tls", "ssl", "certificate"):
        _c = results.get(_k)
        if isinstance(_c, dict):
            _cn = _c.get("subject_CN") or _c.get("subject_cn") or _c.get("host")
            if _cn:
                return f"https://{_cn}" if "://" not in str(_cn) else str(_cn)
        elif isinstance(_c, list):
            for _it in _c:
                if isinstance(_it, dict) and (_it.get("subject_CN") or _it.get("host")):
                    _cn = _it.get("subject_CN") or _it.get("host")
                    return f"https://{_cn}" if "://" not in str(_cn) else str(_cn)
    # 2) İlk gerçek bulgunun URL host'u
    for _b in _FINDING_BUCKETS:
        _v = results.get(_b)
        if isinstance(_v, list):
            for _it in _v:
                if isinstance(_it, dict):
                    _u = _it.get("url") or _it.get("target") or _it.get("host")
                    if _u and "://" in str(_u):
                        try:
                            from urllib.parse import urlparse as _up
                            _p = _up(str(_u))
                            if _p.scheme and _p.hostname:
                                return f"{_p.scheme}://{_p.hostname}"
                        except Exception as _swallowed:
                            logging.getLogger(__name__).debug("%s yutuldu: %r", "reporters.html_dashboard._context._derive_target_from_results", _swallowed)
    return ""


def _prepare_meta(results):
    """meta/hedef/tarih ve kanonik sayilabilirlik kapisi (_is_countable)."""
    # --- Data Prep ---
    # Kanonik bulgu-sayılabilirlik kapısı (reporting ile birebir aynı) — lazy import
    # (reporting çok geç-yüklenen modülleri çeker; döngüsel import riskini önler).
    try:
        from websecure.core.reporting import _is_countable_finding as _is_countable
    except Exception as _swallowed:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "reporters.html_dashboard._context._prepare_meta", _swallowed)
        def _is_countable(_item):  # pragma: no cover — reporting yoksa eski davranış
            return True

    meta = results.get("meta") or {}
    if isinstance(meta, list):
         meta = next((x for x in meta if isinstance(x, dict)), {})

    # Hedef adı çözümü — meta.target çoğu zaman set edilir, ama kesintiye uğramış
    # (Ctrl+C) taramalarda meta yalnız {egress, scan_profile, scan_start} taşıyıp
    # target'ı KAYBEDEBİLİR → eski kod "Unknown Target" yazıyordu. Bulgulardan /
    # nmap host'undan / TLS sertifika CN'inden türeterek bunu telafi et.
    target = (
        (meta.get("target") if isinstance(meta, dict) else None)
        or (meta.get("url") if isinstance(meta, dict) else None)
        or results.get("target") or results.get("url")
        or _derive_target_from_results(results)
        or "Unknown Target"
    )
    scan_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return _is_countable, meta, scan_date, target


def _collect_findings(results, _is_countable, target):
    """Kovalardan bulgulari duzlestirir, dedup eder, kimlik ve severity istatistigi uretir."""
    # Flatten findings for the table
    findings = []

    # 'final' kovası tarama-sonu konsolidasyonunun (verify_and_score) OTORİTER tam
    # listesidir; varsa onu kullanmak MD/HTML/SARIF sayımlarını hizalar. ANCAK 'final'
    # GÜVENİLİR olmalı: kesintiye uğramış (Ctrl+C) tarama ya da bir tarayıcının
    # doğrudan yazması yüzünden 'final' KISMİ olabilir (ör. yalnız 6 TLS bulgusu),
    # bu sırada 76 gerçek bulgu 'offensive' kovasında bekliyor olabilir. Eski kod
    # "final boş değilse SADECE final" diyerek bu 76 bulguyu RAPORDAN GİZLİYORDU.
    # Guard: final'i ancak ya açıkça otoriter işaretliyse (_final_authoritative) ya da
    # en kalabalık tek ham kovadan KÜÇÜK değilse otoriter say; aksi halde tüm bulgu
    # kovalarını topla (dedup zaten çift kaydı eler).
    _final_items = results.get("final")
    _final_nonempty = isinstance(_final_items, list) and len(_final_items) > 0
    _final_authoritative = bool(results.get("_final_authoritative"))
    _use_final_only = _final_nonempty and (
        _final_authoritative
        or len(_final_items) >= _max_finding_bucket_len(results, exclude="final")
    )

    all_buckets = (["final"] if _use_final_only else list(_FINDING_BUCKETS))

    _id_counter = 1

    for bucket in all_buckets:
        items = results.get(bucket)
        if not items:
            continue

        if isinstance(items, dict):
            items = [items] # Normalize single dict to list

        if not isinstance(items, list):
            continue

        for item in items:
            if not isinstance(item, dict): continue

            # Build meaningful type label
            if bucket == "nmap" and item.get("port"):
                _svc = item.get("service") or item.get("name") or "?"
                _prod = item.get("product") or ""
                f_type = f"Open Port {item['port']}/{item.get('proto','tcp')} ({_svc}{' '+_prod if _prod else ''})"
            elif bucket == "portscan" and not item.get("type"):
                f_type = item.get("message") or "Port Scan Note"
            else:
                # Bazı tarayıcılar 'type' yerine alternatif alan adları kullanır:
                #   TLS deep scanner → 'vuln_type'; OWASP a0X tarayıcıları → 'issue'.
                # Bunları tanımazsak bu GERÇEK bulgular "Generic" olur ve _has_label
                # filtresinde DÜŞER (HSTS Missing, Sensitive File, Broken Access… kaybı).
                f_type = (
                    item.get("type") or item.get("vuln_type") or item.get("title")
                    or item.get("issue") or item.get("message") or "Generic"
                )
            _raw_sev = (item.get("severity") or "Info").lower()
            f_sev = _HTML_SEV_NORM.get(_raw_sev, "Info")

            # ---------------------------------------------------------------
            # Gürültü filtresi — bulgu tablosunu kirleten kayıtları ele.
            # (a) Etiketi olmayan crawl/tech zenginleştirme artıfaktları:
            #     katana ile bulunan /static/chunks/*.js gibi URL'ler 'final'
            #     kovasına type'sız düşüp sahte CVSS 6.1/Medium damgası yiyor.
            #     Bunlar zafiyet değil — keşfedilen endpoint'ler (crawl bölümünde).
            # (b) Tarama-süreci olayları (phase_error vb.) ayrı tanı bölümünde.
            # ---------------------------------------------------------------
            _has_label = bool(
                item.get("type") or item.get("vuln_type") or item.get("title")
                or item.get("issue") or item.get("message")
            )
            if not _has_label:
                continue
            _proc_noise = {
                "phase_error", "phase_timeout", "circuit_breaker_trip",
                "phase_metrics", "anti_block_event",
            }
            if str(item.get("type") or item.get("vuln_type") or "").strip().lower() in _proc_noise:
                continue

            # Drop contentless "ghost" findings: a category marker that leaked into
            # the findings stream carrying only a type+severity but NO url, NO
            # evidence, NO description/message and NO count (e.g. the empty
            # "File Upload" / "GraphQL Attacks" Info entries observed in the wild).
            # A real finding always has at least a target or some evidence; these
            # are pure placeholders that inflate the count and clutter the table.
            _has_substance = bool(
                item.get("url") or item.get("target") or item.get("host")
                or item.get("evidence") or item.get("description")
                or item.get("message") or item.get("payload") or item.get("count")
                or item.get("port") or item.get("parameter") or item.get("param")
                # OWASP a0X bulguları url yerine path/why/issue taşır — bunları
                # içeriksiz "hayalet" sanıp düşürme.
                or item.get("path") or item.get("why") or item.get("issue")
            )
            if not _has_substance:
                continue

            # SAYIM BİRLİĞİ (2026-06-21): report.html == summary.json == SARIF olması
            # için bulgu kümesini reporting.build_summary ile AYNI kanonik kapıdan
            # geçir. Eski kod kendi _has_label/_has_substance filtresini + kendi
            # dedup'ını kullanıyordu; _is_countable_finding'ın type'sız (yalnız
            # title/issue taşıyan) artefakt elemesini KAÇIRIYORDU → 145 vs 141 çelişki.
            if not _is_countable(item):
                continue

            # Skip status/meta-only items
            if bucket == "sqlmap" and item.get("status") in ("skipped", "finished") and "findings" in item:
                continue
            if bucket == "feroxbuster" and item.get("status") in ("skipped", "finished"):
                continue
            if bucket == "nuclei" and item.get("status") in ("skipped", "completed"):
                continue
            # phase_error items get their own section below, not the findings table
            if bucket == "phase_error":
                continue
            # Skip subdomains items that are plain strings (not finding dicts)
            if bucket == "subdomains" and not item.get("type") and not item.get("severity"):
                continue
            # Nmap/portscan port records have their own dedicated section — skip from main findings table
            # (they'd appear with IP-only URL and Info severity, polluting the table)
            if bucket in ("nmap", "port_scan", "portscan", "ports") and item.get("port"):
                continue
            # HTTP probe results have their own section — only include if they have a vuln type
            if bucket in ("httpx", "http_probe") and not item.get("type"):
                continue
            # Katana crawl endpoints are informational — skip unless they carry a finding type
            if bucket in ("katana", "crawl") and not item.get("type"):
                continue

            # Resolve URL — prefer clean URL, fall back to target, avoid bare IPs
            _raw_url = item.get("url") or item.get("target") or item.get("host") or ""
            # OWASP a0X bulguları yalnız 'path' taşıyabilir (ör. ".env.backup",
            # "/admin") → hedefe göre tam URL'ye çevir, böylece "http://.env.backup"
            # gibi bozuk URL üretmeyiz.
            if not _raw_url and item.get("path") and isinstance(target, str) and "://" in target:
                _p = str(item["path"]).lstrip("/")
                _raw_url = target.rstrip("/") + "/" + _p
            # Normalize: if it looks like a bare IP or hostname (no scheme), add http://
            if _raw_url and "://" not in _raw_url and not _raw_url.startswith("-"):
                _raw_url = "http://" + _raw_url
            f_url = _raw_url or "-"

            f = {
                "id": _id_counter,
                "severity": f_sev,
                "type": f"{f_type} ({bucket})", # Show tool source
                "url": f_url,
                "method": item.get("method") or "GET",
                "param": item.get("param") or item.get("parameter") or "-",
                "status": "Open",
                "detail": item
            }
            findings.append(f)
            _id_counter += 1

    # SAYIM BİRLİĞİ: reporting._dedupe_findings ile AYNI anahtar (reporters.finding_dedup_key)
    # → summary.json ve report.html aynı kümeye çöker; en yüksek severity'li temsilci kalır.
    _dedup_map: dict = {}
    for _f in findings:
        # YALNIZ HTML'in eklediği son " (bucket)" ekini at — meşru parantezli
        # niteleyiciyi (örn. "JS Secret Exposure (Google OAuth)" vs "(Password)")
        # KORU. Eski .split(" (")[0] ilk parantezden bölüp iki FARKLI sırrı tek
        # bulguya çöküyordu (H10→H9 sayım sapması).
        _base = _f["type"].rsplit(" (", 1)[0].strip()
        _detail = _f.get("detail") if isinstance(_f.get("detail"), dict) else {}
        _key = finding_dedup_key({**_detail, "url": _f["url"]}, vtype=_base)
        _ex = _dedup_map.get(_key)
        if _ex is None:
            _dedup_map[_key] = _f
        elif severity_rank(_f["severity"]) > severity_rank(_ex["severity"]):
            _f2 = dict(_f)
            _f2["id"] = _ex["id"]
            _dedup_map[_key] = _f2
    findings = list(_dedup_map.values())
    for _idx, _f in enumerate(findings, 1):
        _f["id"] = _idx

    # Calculate Summary Stats
    stats = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f["severity"]
        if sev in stats:
            stats[sev] += 1
        else:
            stats["Info"] += 1

    total_issues = sum(stats.values())
    return findings, stats, total_issues


def _resolve_discovery(results, meta):
    """discovery/dns verisinden hedef IP'yi cozer."""
    # Discovery Info (IP)
    # "discovery" bucket is a list of finding dicts; DNS info lives in meta or dedicated keys
    _disc_raw = results.get("discovery")
    if isinstance(_disc_raw, dict):
        _disc_dict = _disc_raw
    elif isinstance(_disc_raw, list):
        # Try to find a dict entry that carries dns/ip info
        _disc_dict = next(
            (x for x in _disc_raw if isinstance(x, dict) and ("dns" in x or "ip" in x)),
            {}
        )
    else:
        _disc_dict = {}
    dns = _disc_dict.get("dns") or {}
    if isinstance(dns, list):
        dns = next((x for x in dns if isinstance(x, dict)), {})
    # Fallback: look for ip directly in meta or top-level results
    target_ip = (
        dns.get("ip")
        or (meta.get("ip") if isinstance(meta, dict) else None)
        or results.get("target_ip")
        or "N/A"
    )
    return target_ip
