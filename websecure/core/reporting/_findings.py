"""Bulgu modeli yardımcıları: severity normalizasyonu/sıralama, dedup/birleştirme, sayılabilirlik, CVSS/CWE zenginleştirme, kova filtreleri.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple
from websecure.reporters import finding_dedup_key, severity_rank


RULES_REGISTRY: dict[str, dict] = {
    'SQL Injection': {'id': 'WS-SQLI', 'cwe': ['CWE-89'], 'help': 'Parametreli sorgu ve ORM kalkanlarını kullanın.'},
    'XSS': {'id': 'WS-XSS', 'cwe': ['CWE-79'], 'help': 'Çıktı kodlama (HTML/JS/CSS) ve CSP uygulayın.'},
    'SSRF': {'id': 'WS-SSRF', 'cwe': ['CWE-918'], 'help': 'Çıkış yapan istekleri allowlist ile kısıtlayın.'},
    'Open Redirect': {'id': 'WS-OR', 'cwe': ['CWE-601'],
                      'help': 'Yönlendirme hedefinde allowlist ve tam URL doğrulaması yapın.'},
    'Insecure Headers': {'id': 'WS-HDR', 'cwe': ['CWE-693'],
                         'help': 'Güvenlik başlıklarını (CSP, HSTS, XFO, X-Content-Type-Options) ayarlayın.'},
    'TLS Misconfiguration': {'id': 'WS-TLS', 'cwe': ['CWE-327', 'CWE-326'],
                             'help': 'Güçlü TLS sürümleri ve şifre kümeleri kullanın.'},
    'Authentication': {'id': 'WS-AUTH', 'cwe': ['CWE-287'],
                       'help': 'Güçlü kimlik doğrulama ve oturum yönetimi uygulayın.'},
    'Authorization': {'id': 'WS-AZ', 'cwe': ['CWE-285'],
                      'help': 'Yetki kontrollerini her endpoint seviyesinde zorunlu kılın.'},
    'Information Disclosure': {'id': 'WS-INFO', 'cwe': ['CWE-200'],
                               'help': 'Hata/sürüm bilgilerini son kullanıcıya göstermeyin.'},
}


def rule_for(finding: dict) -> dict:
    t = str(finding.get('type') or finding.get('title') or '').strip()
    if not t:
        return {'id': 'WS-GEN', 'cwe': [], 'help': ''}
    # normalize a few common prefixes
    norm = (t.replace('OWASP:', '').replace('OWASP ', '').strip())
    for key, meta in RULES_REGISTRY.items():
        if key.lower() in norm.lower():
            return meta | {'name': key}
    return {'id': 'WS-GEN', 'name': t, 'cwe': [], 'help': ''}


def _normalize_item(item: Any) -> Dict[str, Any]:
    """Coerce arbitrary payloads into a dict for safe reporting."""
    if item is None:
        return {}

    if isinstance(item, dict):
        out = dict(item)
        # Tek kanonik başlık alanı `type`: tarayıcıların bir kısmı `vuln_type`
        # yazıyor; eksikse canlı panel ve rapor kova adını ("offensive",
        # "race_condition") başlık sanıyor, tekilleştirme de aynı açığı ayrı
        # sayıyordu. (`title` bilerek alınmaz: keşif kayıtlarında sayfa başlığıdır.)
        if not out.get("type") and out.get("vuln_type"):
            out["type"] = str(out["vuln_type"])
        return out

    # Dataclass benzeri nesne: __dataclass_fields__ ipucuyla alanları çıkar
    flds = getattr(item, "__dataclass_fields__", None)
    if isinstance(flds, dict):
        return {name: getattr(item, name, None) for name in flds.keys()}

    # Genel Python nesnesi (__dict__ varsa)
    if hasattr(item, "__dict__") and isinstance(item.__dict__, dict):
        return dict(vars(item))

    # Bytes -> metin (hatasız, ignore)
    if isinstance(item, (bytes, bytearray)):
        return {"message": bytes(item).decode("utf-8", "ignore")}

    # Düz string
    if isinstance(item, str):
        return {"message": item}

    # Sıralılar
    if isinstance(item, (list, tuple, set)):
        seq = list(item)
        if all(isinstance(x, dict) for x in seq):
            return {"items": [dict(x) for x in seq]}
        if all(isinstance(x, (list, tuple)) and len(x) == 2 for x in seq):
            # Anahtarların sözlüğe uygunluğunu önceden doğrula (hashlenebilir ve basit türler)
            simple_key = (str, int, float, bool)
            if all(isinstance(kv[0], simple_key) for kv in seq):
                return {kv[0]: kv[1] for kv in seq}
            return {"items": [repr(x) for x in seq]}
        return {"items": [x if isinstance(x, (int, float, str)) else repr(x) for x in seq]}

    # Geriye kalanlar için temsil
    return {"value": repr(item)}


# -------------------- Markdown Render --------------------
MAX_POC_LEN = 4000


def _short_poc(s: str) -> str:
    s = (s or "").strip()
    return (s[:MAX_POC_LEN] + " …") if len(s) > MAX_POC_LEN else s


def _coerce_final(results: Dict) -> List[Dict]:

    fin = results.get("final")
    # _final_authoritative: severity filtresi 'final'i otoritatif kıldıysa (boş olsa
    # bile) bucket'lardan YENİDEN inşa etme — yoksa "min_severity=critical + tümü
    # düşük" durumunda filtre baypas edilir, elenen bulgular geri sızardı.
    if isinstance(fin, list) and (len(fin) > 0 or results.get("_final_authoritative")):
        return fin
    merged: List[Dict] = []
    for key, val in list(results.items()):
        if key.endswith("_summary"):
            continue
        if isinstance(val, list) and all(isinstance(x, dict) for x in val):
            for _it in val:
                it2 = dict(_it)
                if 'module' not in it2 and isinstance(key, str):
                    it2['module'] = key
                merged.append(it2)
    return merged


def _dedupe_findings(items: List[Dict]) -> List[Dict]:
    """reporters.finding_dedup_key bazında tekilleştir (aynı enjeksiyon noktasındaki farklı
    teknikler dahil). Temsilci en yüksek severity'li bulgudur (severity ile kanıtı/PoC'u
    tutarlı kalır); diğerlerinin payload/evidence/teknik adı ona birleştirilir."""
    bykey: Dict[Tuple, Dict] = {}
    for it in (items or []):
        if not isinstance(it, dict):
            continue
        key = finding_dedup_key(it)
        cur = bykey.get(key)
        if cur is None:
            bykey[key] = dict(it)
            continue
        if severity_rank(it.get("severity")) > severity_rank(cur.get("severity")):
            cur, it = dict(it), cur
            bykey[key] = cur
        _merge_finding_into(cur, it)
    return list(bykey.values())


def _unique_in_order(values) -> List[Any]:
    """Sırayı koruyarak tekilleştir; dict/list gibi hashlenemeyen değerleri de kabul
    eder. JSON gövdeli saldırılar ``payload``'ı dict olarak verir; eskiden
    ``dict.fromkeys`` burada TypeError atıp tüm rapor + skorlamayı çökertiyordu
    (O7b, juice-shop taraması: rapor hiç yazılmadı, çıkış kodu 1)."""
    import json as _json
    seen: set = set()
    out: List[Any] = []
    for v in values:
        try:
            key: Any = ("h", v) if isinstance(v, (str, int, float, bool, type(None), tuple)) else (
                "j", _json.dumps(v, sort_keys=True, default=str))
            hash(key)
        except TypeError:
            key = ("r", repr(v))
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out


def _merge_finding_into(cur: Dict, it: Dict) -> None:
    """``it``'in tamamlayıcı bilgisini temsilci ``cur``'a birleştir (cur severity'si ≥ it)."""
    # teknik adları: aynı noktada farklı türle gelen bulgular kaybolmasın
    if it.get("type") and it.get("type") != cur.get("type"):
        techs = list(cur.get("techniques") or [cur.get("type")])
        techs += [t for t in (it.get("techniques") or [it.get("type")]) if t not in techs]
        cur["techniques"] = techs
    if it.get("verified"):
        cur["verified"] = True
    if it.get("payload") and it.get("payload") != cur.get("payload"):
        cur["payloads"] = _unique_in_order(list(cur.get("payloads") or []) + [it.get("payload")])

    # score: maksimum
    cur_score = cur.get("score") or 0
    it_score = it.get("score") or 0
    if it_score > cur_score:
        cur["score"] = it_score

    # reason: daha uzun açıklama
    if len(str(it.get("reason", ""))) > len(str(cur.get("reason", ""))):
        cur["reason"] = it.get("reason")

    # payloads / similar_params: sırayı koruyarak tekilleştir
    for fld in ("payloads", "similar_params"):
        if it.get(fld):
            cur[fld] = _unique_in_order(list(cur.get(fld) or []) + list(it.get(fld) or []))

    # evidence: temsilcinin kanıtı korunur; yalnız eksik anahtarlar tamamlanır
    ev_new = it.get("evidence")
    if ev_new is not None:
        cur_ev = cur.get("evidence")
        if isinstance(cur_ev, dict) and isinstance(ev_new, dict):
            cur["evidence"] = {**ev_new, **cur_ev}
        elif cur_ev is None:
            cur["evidence"] = ev_new

    # poc: kısa gösterimde daha “zengin” olanı al
    if len(str(_short_poc(it.get("poc") or ""))) > len(str(_short_poc(cur.get("poc") or ""))):
        cur["poc"] = it.get("poc")


def _count_status(results: Dict[str, Any], code: int) -> int:
    n = 0
    for it in (results.get("http_timing") or []):
        if int(it.get("status") or 0) == int(code):
            n += 1
    return n


def _is_countable_finding(item: Dict[str, Any]) -> bool:
    """HTML panosunun bulgu tablosuna ALDIĞI kayıt mı? (Fix-5 sayım birliği)

    summary.json eskiden HAM `final`'i (218) sayıyordu; HTML ise aynı listeyi
    `_has_label`/`_proc_noise`/`_has_substance`/port-status filtreleriyle 150'ye
    indirip gösteriyordu → iki rapor çelişiyordu. Bu fonksiyon HTML'in filtresinin
    bucket-bağımsız özüdür; build_summary onu kullanır → summary == HTML.
    Etiketsiz crawl/port/durum artefaktları (zafiyet değil) sayılmaz.
    """
    if not isinstance(item, dict):
        return False
    has_label = bool(
        item.get("type") or item.get("vuln_type") or item.get("title")
        or item.get("issue") or item.get("message")
    )
    if not has_label:
        return False
    t = str(item.get("type") or item.get("vuln_type") or "").strip().lower()
    if t in {"phase_error", "phase_timeout", "circuit_breaker_trip",
             "phase_metrics", "anti_block_event"}:
        return False
    has_substance = bool(
        item.get("url") or item.get("target") or item.get("host")
        or item.get("evidence") or item.get("description") or item.get("message")
        or item.get("payload") or item.get("count") or item.get("port")
        or item.get("parameter") or item.get("param") or item.get("path")
        or item.get("why") or item.get("issue")
    )
    if not has_substance:
        return False
    # Nmap/port kayıtları kendi bölümünde — type'sız port kaydını bulgu sayma.
    if item.get("port") and not item.get("type"):
        return False
    # Araç durum-mesajları (sqlmap/ferox/nuclei "finished/skipped") bulgu değil.
    if item.get("status") in ("skipped", "finished", "completed") and (
        "findings" in item or not t or t in ("sqlmap", "feroxbuster", "nuclei")
    ):
        return False
    return True


def _canonical_report_findings(results: Dict[str, Any]) -> List[Dict]:
    """Tek kanonik bulgu kümesi — report.html / summary.json / SARIF / JUnit AYNI
    sayıyı göstersin diye (SAYIM BİRLİĞİ).

    _coerce_final (otoriter 'final' ya da tüm kovaların birleşimi) → _dedupe_findings
    → _is_countable_finding (etiketsiz crawl/port/durum artefaktları elenir).
    build_summary, to_sarif ve to_junit bu TEK kaynağı kullanır. Aksi halde SARIF/JUnit
    ham `_iter_findings` ile recon kovalarını (nmap portları, ffuf 'discovery' hit'leri,
    subdomain'ler, passive recon) bulgu sayıp DEDUP de yapmadan summary.json/report.html
    ile çelişiyordu (FAZ14: tek gerçek bulgu + recon → SARIF 24, summary 1)."""
    return [
        f for f in _dedupe_findings(_coerce_final(results))
        if _is_countable_finding(f)
    ]


# -------------------- CVSS/CWE Enrichment --------------------
_CVSS_DEFAULTS = {
    "critical": 9.0, "high": 7.5, "medium": 5.0, "low": 3.1
}

def _norm_sev_en(s: Optional[str]) -> str:
    s = (s or "").strip().lower()
    if s in ("critical", "crit", "severe", "kritik"):
        return "critical"
    if s in ("high", "yüksek", "yuksek"):
        return "high"
    if s in ("medium", "med", "orta"):
        return "medium"
    if s in ("low", "düşük", "dusuk", "düsük"):
        return "low"
    return "info"

def _cvss_for_item(it: Dict[str, Any], cfg: Dict[str, Any] | None) -> dict:
    # Allow explicit override on item
    cvss = it.get("cvss")
    if isinstance(cvss, dict) and "score" in cvss:
        _raw_score = cvss.get("score")
        try_score = float(_raw_score) if isinstance(_raw_score, (int, float, str)) else None
        if try_score is not None:
            return {"score": try_score, "version": "3.1", "vector": cvss.get("vector") or ""}
    # Heuristic based on severity and rule-type
    sev = _norm_sev_en(str(it.get("severity") or "low"))
    score = _CVSS_DEFAULTS.get(sev, 3.1)
    rule = str(it.get("type") or it.get("title") or "").strip()
    # Optional tweak: give IDOR/SSRF/SQLi a small bump to align with common baselines
    if rule.upper() in ("IDOR", "SSRF", "SQL INJECTION", "SQLI"):
        score = max(score, 7.5 if sev in ("high","critical") else 6.5)
    return {"score": float(score), "version": "3.1", "vector": ""}

def _cwe_for_item(it: Dict[str, Any]) -> list[str]:
    rule = str(it.get("type") or it.get("title") or "").strip()
    reg = RULES_REGISTRY.get(rule) or {}
    cwe = reg.get("cwe") or []
    if isinstance(cwe, (list, tuple)):
        return [str(x) for x in cwe]
    if isinstance(cwe, str):
        return [cwe]
    return []

def _build_poc_curl(finding: Dict[str, Any]) -> str:
    """Her bulgu için hazır çalıştırılabilir curl komutu üretir."""
    url     = finding.get("url") or ""
    method  = (finding.get("method") or finding.get("http_method") or "GET").upper()
    param   = finding.get("parameter") or finding.get("param") or ""
    payload = finding.get("payload") or ""
    headers = finding.get("headers") or {}

    header_str = " ".join(f'-H "{k}: {v}"' for k, v in headers.items())

    if method == "POST":
        data_arg = f'-d "{param}={payload}"' if param else f'-d "{payload}"'
        return f'curl -sk -X POST "{url}" {header_str} {data_arg}'.strip()

    if param and payload and url:
        sep = "&" if "?" in url else "?"
        injected_url = f"{url}{sep}{param}={payload}"
        return f'curl -sk "{injected_url}" {header_str}'.strip()

    return f'curl -sk "{url}" {header_str}'.strip()


def enrich_cvss_cwe(results: Dict[str, Any], cfg: Dict[str, Any] | None = None) -> Dict[str, Any]:
    if not isinstance(results, dict):
        return results
    out = {k: (v[:] if isinstance(v, list) else (dict(v) if isinstance(v, dict) else v)) for k, v in results.items()}
    items = _iter_findings(out)
    for it in items:
        if "cvss" not in it or not isinstance(it.get("cvss"), dict):
            it["cvss"] = _cvss_for_item(it, cfg)
        if "cwe" not in it:
            it["cwe"] = _cwe_for_item(it)
        if "poc_curl" not in it:
            it["poc_curl"] = _build_poc_curl(it)
        # Çözüm (remediation) metni + kural kimliği — RULES_REGISTRY'den.
        # _cwe_for_item yalnız CWE verir; 'help' rehberliği buradan gelir.
        if not it.get("remediation"):
            _rule = rule_for(it)
            if _rule.get("help"):
                it["remediation"] = _rule["help"]
            if _rule.get("id") and not it.get("rule_id"):
                it["rule_id"] = _rule["id"]
    # prefer to expose enriched list as 'final' for downstream exporters
    out["final"] = items
    return out


# -------------------- SARIF / JUnit / Delta yardımcıları --------------------


def _diff_findings(base: Dict, cur: Dict) -> Dict:
    def _key(x: Dict) -> str:
        return f"{x.get('type')}|{x.get('url')}|{x.get('param')}|{x.get('location')}"

    bset = {_key(x) for x in _coerce_final(base)}
    cset = {_key(x) for x in _coerce_final(cur)}
    return {
        "new": sorted(list(cset - bset)),
        "gone": sorted(list(bset - cset)),
        "same": sorted(list(cset & bset)),
    }


def summarize_by_severity(results: Dict) -> Dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    items = []
    if isinstance(results, dict) and "final" in results and isinstance(results["final"], list):
        items = list(results["final"])
    else:
        for arr in (results or {}).values():
            if not isinstance(arr, list):
                continue
            for it in arr:
                if isinstance(it, dict):
                    items.append(it)
    for it in items:
        sev = _norm_sev_en(it.get("severity") or "")
        if sev == "critical":
            counts["Critical"] += 1
        elif sev == "high":
            counts["High"] += 1
        elif sev == "medium":
            counts["Medium"] += 1
        elif sev == "low":
            counts["Low"] += 1
        else:
            counts["Informational"] += 1
    return counts


# ===================== SARIF / JUnit Export =====================

# Bulgu OLMAYAN (keşif/özet/meta) kovalar — _iter_findings agregasyonu bunları
# ATLAR. Aksi halde 'endpoints' (binlerce URL), '*_summary', 'charts', 'meta' vb.
# bulgu sayısını şişirir ve SARIF/JSON çıktısını kirletir.
_NON_FINDING_BUCKETS: frozenset = frozenset({
    "endpoints", "charts", "meta", "sitemap", "tech_stack", "crawl_map",
    "forms_meta", "open_ports", "ports", "payload_metrics", "metrics",
    "owasp_mapping", "compliance_report", "egress_health",
    "phase_timings", "endpoint_counts", "endpoint_fingerprints",
    "discovered_params", "param_candidates", "assets", "ws_endpoints",
    "js_endpoints", "api_endpoints", "sse_endpoints", "graphql_hints",
    "json_keys", "coverage", "sections", "delta", "scan_meta",
    # Saldırı-denemesi telemetrisi (denenen payloadlar + sonuç) bir RAPOR paneli;
    # bulgu/severity sayısına KATILMAZ (başarılı denemeler zaten offensive'de bulgu).
    "attack_attempts",
    # httpx host-probe verisi RECON'dur (canlı host/status/tech), zafiyet değil —
    # rapordaki dedike "HTTP Probe Sonuçları" tablosunda gösterilir; bulgu/severity
    # sayısına KATILMAMALI (gerçek httpx bulguları zaten 'meta'ya yazılıyor).
    "httpx", "http_probe",
    # Tarama TEŞHİSİ (faz zaman aşımı / watchdog hatası / atlanan istek) — bulgu
    # değil; raporda "Tamamlanamayan Fazlar" ve "Engelleme" tablolarında gösterilir.
    "errors", "phase_error", "http_skipped", "block_summary",
})


_DIAGNOSTIC_TYPES: frozenset = frozenset({"phase_timeout", "phase_error"})
# Açıklama metninin aranacağı alanlar (tarayıcılar farklı adlar kullanıyor).
_DESCRIPTION_KEYS = ("description", "detail", "details", "message", "reason", "note",
                     "verification_note")


def finding_title(it: Dict[str, Any]) -> str:
    """Bulgunun görünen başlığı: type → vuln_type → name → title → message."""
    for k in ("type", "vuln_type", "name", "title"):
        v = it.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    msg = it.get("message")
    if isinstance(msg, str) and msg.strip():
        return msg.strip()[:100]
    return "Bulgu"


def finding_description(it: Dict[str, Any]) -> str:
    """Bulgunun açıklama metni. Tarayıcıların çoğu ``detail``/``message`` yazar;
    yalnız ``description`` okumak raporda boş "Açıklama: —" üretiyordu."""
    for k in _DESCRIPTION_KEYS:
        v = it.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def is_reportable_finding(bucket: str, it: Dict[str, Any]) -> bool:
    """Kayıt rapordaki bulgu listesine (``final``) girmeli mi?

    Girmez: keşif/özet/meta ve teşhis kovaları, faz zaman aşımı kayıtları, nmap'in
    tipsiz port satırları (Açık Portlar tablosunda gösterilir) ve hiçbir kimlik
    alanı olmayan durum kayıtları ({stage, error})."""
    if not isinstance(it, dict):
        return False
    if not _is_finding_bucket(bucket):
        return False
    if str(it.get("type") or "") in _DIAGNOSTIC_TYPES:
        return False
    if not (it.get("type") or it.get("vuln_type")) and it.get("port") and it.get("state"):
        return False
    return any(it.get(k) for k in ("type", "vuln_type", "title", "message", "severity", "name", "vuln"))


def coerce_meta(raw: Any, **base: Any) -> Dict[str, Any]:
    """``meta`` kovasını (add_result("meta", …) kayıt listesi ya da sözlük) tek sözlüğe
    indirger: aşama kayıtları (``stage`` taşıyanlar) ``stages`` listesinde korunur,
    diğer skaler alanlar birleştirilir, ``base`` alanları üstüne yazılır."""
    out: Dict[str, Any] = {}
    stages: List[Dict[str, Any]] = []
    records = raw if isinstance(raw, list) else ([raw] if isinstance(raw, dict) else [])
    for rec in records:
        if not isinstance(rec, dict):
            continue
        prev = rec.get("stages")
        if isinstance(prev, list):
            stages.extend(x for x in prev if isinstance(x, dict))
        if rec.get("stage"):
            stages.append(dict(rec))
            continue
        out.update({k: v for k, v in rec.items() if k != "stages"})
    out.update({k: v for k, v in base.items() if v is not None})
    out["stages"] = stages
    return out


def _is_finding_bucket(name: str) -> bool:
    """Kova gerçek bulgu taşıyor mu (keşif/özet/meta değil)?"""
    n = str(name or "")
    if n in _NON_FINDING_BUCKETS:
        return False
    if n.endswith("_summary"):
        return False
    return True


def _max_finding_bucket(results: Dict, exclude: str = "final") -> int:
    """En kalabalık TEK bulgu-kovasının (exclude hariç) uzunluğu — 'final'in
    OTORİTER (tam) mı yoksa KISMİ mi olduğunu anlamak için. Gerçek bir final,
    herhangi bir tek ham kovadan küçük olamaz."""
    _mx = 0
    if isinstance(results, dict):
        for _k, _v in results.items():
            if _k == exclude or not _is_finding_bucket(_k):
                continue
            if isinstance(_v, list):
                _mx = max(_mx, len(_v))
    return _mx


def _iter_findings(results: Dict) -> list[Dict]:
    """
    'results' içinde hangi kovada olursa olsun bulgu benzeri elemanları normalize ederek döndürür.
    - Her eleman _normalize_item ile sözlüğe çevrilir.
    - 'final' kovası OTORİTER ise öncelik verilir; KISMİ/kirli ise tüm bulgu kovaları toplanır.
    - Liste olmayan ama sözlük olan kova değerleri tek kayıt gibi ele alınır.
    - Hatalı/uygunsuz öğeler (str, tek elemanlı tuple vs.) yutulmaz; normalize edilip 'items' alanıyla taşınır.
    """
    items: list[dict] = []

    def _push(bucket: str, it):
        it2 = _normalize_item(it)
        it2["_bucket"] = bucket
        items.append(it2)

    # 'final' kovasına ancak GÜVENİLİRSE (otoriter ya da en kalabalık ham kovadan
    # küçük değilse) tek-kaynak olarak güven. Kesintiye uğramış/kirletilmiş bir
    # tarama 'final'e kısmi (ör. 6 TLS) yazıp diğer kovalardaki onlarca bulguyu
    # GİZLEYEBİLİR; bu durumda tüm bulgu kovalarını topla (dedup sonradan eler).
    _fin = results.get("final") if isinstance(results, dict) else None
    if isinstance(_fin, list) and _fin:
        if results.get("_final_authoritative") or len(_fin) >= _max_finding_bucket(results, "final"):
            for it in _fin:
                _push("final", it)
            return items

    if isinstance(results, dict):
        for bucket, arr in (results or {}).items():
            # Keşif/özet/meta kovalarını (endpoints, *_summary, charts…) atla —
            # bunlar bulgu değil, sayıyı şişirir.
            if not _is_finding_bucket(bucket):
                continue
            if isinstance(arr, list):
                for it in arr or []:
                    _push(bucket, it)
            elif isinstance(arr, dict):
                _push(bucket, arr)
            else:
                # tekil skaler/tuple vs. — normalize ederek geçir
                _push(bucket, arr)
    return items
