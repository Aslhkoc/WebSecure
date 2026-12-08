"""Çıktı biçimleri: JSON/SARIF/JUnit, kanıt (proof) ve evidence bundle, özet, grafikler.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from urllib.parse import urlparse
from websecure.core.reporting._state import (
    get_counters,
)
from websecure.core.reporting._findings import (
    _canonical_report_findings,
    _coerce_final,
    _count_status,
    _cwe_for,
    _dedupe_findings,
    _norm_sev_en,
    _norm_sev_tr,
)


# -------------------- Grafik Üretimi (Matplotlib) --------------------
def _generate_charts(results: Dict, out_dir: str) -> List[Dict[str, str]]:
    """
    3 pasta grafik üretir ve yan yana galeride gösterilir:
    - Risk Seviyesi Dağılımı (Bilgi -> 'Güvenli' olarak birleştirilir)
    - Saldırı Başarı Grafiği (faz başlıklarıyla birebir eşleşme; 12.5% bug fix)
    - Saldırı Başarısız Grafiği (başarısı 0 olan denemeler; yoksa 'Başarısız Yok')
    """
    import importlib.util as _iul
    if _iul.find_spec("matplotlib") is None:
        return []
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from collections import OrderedDict

    charts_meta: List[Dict[str, str]] = []
    img_dir = os.path.join(out_dir, "images")
    os.makedirs(img_dir, exist_ok=True)

    items = _coerce_final(results)

    # --- 1) Risk pie (Info -> Safe in chart)
    base_counts = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Info")}
    for it in items:
        base_counts[_norm_sev_tr(it.get("severity"))] = base_counts.get(_norm_sev_tr(it.get("severity")), 0) + 1
    risk_labels = ["Critical", "High", "Medium", "Low", "Safe"]
    risk_values = [
        base_counts["Critical"],
        base_counts["High"],
        base_counts["Medium"],
        base_counts["Low"],
        base_counts["Info"],  # Info shown as Safe in chart
    ]
    if sum(risk_values) > 0:
        fig = plt.figure(figsize=(4, 4))
        ax = fig.add_subplot(111)
        ax.pie(risk_values, labels=risk_labels, autopct=lambda p: f"{p:.1f}%" if p > 0 else "", startangle=90)
        ax.axis('equal')
        ax.set_title("Risk Seviyesi Dağılımı")
        fig.tight_layout()
        pth = os.path.join(img_dir, "risk_severity.png")
        fig.savefig(pth, dpi=150, bbox_inches="tight")
        plt.close(fig)
        charts_meta.append(
            {"title": "Risk Seviyesi Dağılımı", "path": pth, "rel_path": "images/risk_severity.png", "kind": "risk"})

    # --- Denenen yöntemleri oku (phase_plan.visible[].title/id)
    tried_map: "OrderedDict[str,str]" = OrderedDict()
    for bucket, arr in (results or {}).items():
        if bucket != "phase_plan":
            continue
        for it in arr or []:
            for v in it.get("visible", []) or []:
                if v.get("enabled"):
                    raw = str(v.get("title") or v.get("id") or "").strip()
                    if not raw:
                        continue
                    key = re.sub(r"[^a-z0-9]+", "", raw.lower())
                    if key and key not in tried_map:
                        tried_map[key] = raw

    def _alias_norm(s: str) -> str:
        s = re.sub(r"[^a-z0-9]+", "", (s or "").lower())
        aliases = {
            "nosqli": "nosqlinjection",
            "sqlinjection": "sqli",
            "fileupload": "fileupload",
            "securityheaders": "headers",
            "headers": "headers",
            "xss": "xss",
            "oast": "oast",
        }
        return aliases.get(s, s)

    # --- Success count (exclude Info-level) — STRICT match
    success_per: "OrderedDict[str,int]" = OrderedDict((k, 0) for k in tried_map.keys())
    for it in items:
        sev = _norm_sev_en(it.get("severity"))
        if sev == "Info":
            continue
        typ_norm = _alias_norm(str(it.get("type") or it.get("title") or ""))
        if not typ_norm:
            continue
        for k in success_per.keys():
            if _alias_norm(k) == typ_norm:  # yalnızca birebir eşleşme
                success_per[k] += 1

    # --- 2) Başarı pie
    if success_per:
        labels2 = [tried_map[k] for k in success_per.keys()]
        values2 = [success_per[k] for k in success_per.keys()]
        if sum(values2) == 0:
            labels2, values2 = ["Başarı Yok"], [1]
        fig2 = plt.figure(figsize=(4, 4))
        ax2 = fig2.add_subplot(111)
        ax2.pie(values2, labels=labels2, autopct=lambda p: f"{p:.1f}%" if p > 0 else "", startangle=90)
        ax2.axis('equal')
        ax2.set_title("Saldırı Başarı Grafiği")
        fig2.tight_layout()
        pth2 = os.path.join(img_dir, "attacks_success.png")
        fig2.savefig(pth2, dpi=150, bbox_inches="tight")
        plt.close(fig2)
        charts_meta.append(
            {"title": "Kullanılan Saldırıların Başarı Grafiği", "path": pth2, "rel_path": "images/attacks_success.png",
             "kind": "success"})

    # --- 3) Başarısız pie (başarısı 0 olan denemeler; hiç yoksa tek dilim)
    failed_keys = [k for k, v in (success_per.items() if success_per else []) if v == 0]
    labels3 = [tried_map[k] for k in failed_keys] if failed_keys else ["Başarısız Yok"]
    values3 = [1 for _ in labels3]
    fig3 = plt.figure(figsize=(4, 4))
    ax3 = fig3.add_subplot(111)
    ax3.pie(values3, labels=labels3, autopct=lambda p: f"{p:.1f}%" if p > 0 else "", startangle=90)
    ax3.axis('equal')
    ax3.set_title("Kullanılan Saldırıların Başarısız Grafiği")
    fig3.tight_layout()
    pth3 = os.path.join(img_dir, "attacks_failed.png")
    fig3.savefig(pth3, dpi=150, bbox_inches="tight")
    plt.close(fig3)
    charts_meta.append(
        {"title": "Kullanılan Saldırıların Başarısız Grafiği", "path": pth3, "rel_path": "images/attacks_failed.png",
         "kind": "failed"})

    return charts_meta


def _write(path: str, data: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)
    return path


def _sanitize_json_keys(obj: Any, _depth: int = 0) -> Any:
    """
    Recursively coerce dict keys to JSON-legal types.

    json.dump's ``default=`` hook only rescues non-serialisable *values*; a
    dict *key* that is not str/int/float/bool/None aborts the whole dump with
    ``TypeError: keys must be str, int, float, bool or None, not <X>``. In the
    wild this happened when a urllib3 ``PoolKey`` namedtuple leaked into the
    results tree (via a raw requests/connection object whose ``__dict__`` was
    expanded), crashing report generation at the very end of a 5-hour scan.

    This walks the structure once at report time and rewrites any offending key
    as ``str(key)`` so the report can never be lost to a stray internal object.
    A depth guard prevents runaway recursion on pathological/cyclic structures.
    """
    if _depth > 200:
        return obj
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if not isinstance(k, (str, int, float, bool)) and k is not None:
                k = str(k)
            out[k] = _sanitize_json_keys(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [_sanitize_json_keys(v, _depth + 1) for v in obj]
    return obj


def _json_dump(path: str, obj: Any) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)

    def _default(o):
        # Do NOT blindly expand library/transport internals (requests, urllib3,
        # http.client, sockets …): their __dict__ holds connection pools keyed
        # by non-serialisable objects (PoolKey) and can be huge. Render a repr
        # instead so nothing leaks into — or crashes — the report.
        mod = type(o).__module__ or ""
        if mod.split(".", 1)[0] in {"requests", "urllib3", "http", "socket", "ssl"}:
            return repr(o)
        if hasattr(o, "to_dict"):
            return o.to_dict()
        if hasattr(o, "name") and hasattr(o, "value"):  # Enum-like
            return o.value
        if hasattr(o, "__dict__"):
            return o.__dict__
        return str(o)

    safe = _sanitize_json_keys(obj)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(safe, f, ensure_ascii=False, indent=2, default=_default)
    return path


# -------------------- Üst seviye API --------------------


def _finding_id(it: Dict[str, Any]) -> str:
    t = str(it.get("type") or "")
    u = str(it.get("url") or "")
    p = str(it.get("param") or "")
    m = str(it.get("method") or "")
    loc = str(it.get("location") or "")
    raw = (t + "|" + u + "|" + p + "|" + m + "|" + loc).encode("utf-8", "ignore")
    return hashlib.sha1(raw).hexdigest()[:12]


def _collect_http_proofs(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    arr = results.get("http_proof") or []
    if isinstance(arr, list):
        return [dict(x or {}) for x in arr]
    return []


def _pick_best_proof(f: Dict[str, Any], proofs: List[Dict[str, Any]]) -> Dict[str, Any] | None:
    url = str(f.get("url") or "")
    m = str((f.get("method") or "GET")).upper()
    best = None
    for x in proofs:
        if str(x.get("url") or "") == url and str(x.get("method") or "").upper() == m:
            best = x
    if best is None:
        for x in proofs:
            if str(x.get("url") or "") == url:
                best = x
    return best


def _write_text(path: str, data: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)
    return path


def _write_json(path: str, obj: Any) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    return path


def build_proofs(results: Dict[str, Any], out_dir: str) -> Dict[str, Any]:
    proofs_index: Dict[str, Dict[str, str]] = {}
    proofs = _collect_http_proofs(results)
    items = _dedupe_findings(_coerce_final(results))
    base = os.path.join(out_dir, "proofs")
    for it in items:
        fid = _finding_id(it)
        fdir = os.path.join(base, fid)
        os.makedirs(fdir, exist_ok=True)
        # request.txt / response.head.txt / timing.json
        best = _pick_best_proof(it, proofs)
        if best is not None:
            _write_text(os.path.join(fdir, "request.txt"), str(best.get("request") or ""))
            _write_text(os.path.join(fdir, "response.head.txt"), str(best.get("response_head") or ""))
            _write_json(os.path.join(fdir, "timing.json"),
                        {"url": best.get("url"), "method": best.get("method"), "status": best.get("status"),
                         "rt_ms": best.get("rt_ms")})
        else:
            # Minimal fallback using fields on the finding itself
            req = str(it.get("poc") or it.get("payload") or "")
            if not req:
                req = (str(it.get("method") or "GET") + " " + str(it.get("url") or ""))
            _write_text(os.path.join(fdir, "request.txt"), req)
            _write_text(os.path.join(fdir, "response.head.txt"), "")
            _write_json(os.path.join(fdir, "timing.json"), {"url": it.get("url"), "method": it.get("method") or "GET"})
        # oast.txt if exists
        oast_items = results.get("oast") or []
        if isinstance(oast_items, list):
            rels = []
            u = str(it.get("url") or "")
            for x in oast_items:
                if str((x or {}).get("url") or "") == u:
                    rels.append(x)
            if rels:
                _write_text(os.path.join(fdir, "oast.txt"), json.dumps(rels, ensure_ascii=False, indent=2))
        proofs_index[fid] = {"dir": fdir}
    return proofs_index


def build_summary(results: Dict[str, Any], proofs_index: Dict[str, Any]) -> Dict[str, Any]:
    counters = get_counters()
    rl = results.get("rate_limit_obs") or []
    abe = results.get("anti_block_event") or []
    cov = results.get("input_coverage") or []

    # Güven seviyesi ve ciddiyet özeti
    confidence_counts: Dict[str, int] = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
    severity_counts: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    verified_count = 0
    # [Fix-5 / FAZ14] Kanonik TEK bulgu kümesi — summary.json / report.html / SARIF /
    # JUnit hepsi AYNI sayıyı göstersin (sayım birliği). Aynı _canonical_report_findings
    # helper'ını to_sarif/to_junit de kullanır; eskiden HTML dedup'lu (150), summary ham
    # (218) çatışıyordu, SARIF/JUnit ise recon kovalarını da sayıyordu.
    all_findings = _canonical_report_findings(results)
    # Honest FP/zayıflık ölçümü için non-Info bulguları izle.
    scored_total = 0      # severity >= Low olan gerçek "bulgu"lar (Info recon hariç)
    weak_count = 0        # doğrulanmamış VE kanıtsız (evidence/proof/payload yok)
    for f in all_findings:
        conf = str(f.get("confidence") or "unknown").lower()
        if conf not in confidence_counts:
            conf = "unknown"
        confidence_counts[conf] += 1
        sev = str(f.get("severity") or "Info")
        sev = sev.capitalize() if sev.lower() not in ("critical",) else "Critical"
        if sev not in severity_counts:
            sev = "Info"
        severity_counts[sev] += 1
        if f.get("verified"):
            verified_count += 1
        if sev != "Info":
            scored_total += 1
            _has_ev = bool(f.get("evidence") or f.get("proof") or f.get("payload")
                           or f.get("payloads") or f.get("request"))
            if not f.get("verified") and not _has_ev:
                weak_count += 1

    total = len(all_findings)
    # [Fix-5] estimated_fp_rate ARTIK anlamlı: eski "low-confidence/total" hep 0.0
    # çıkıyordu (tarayıcılar FP'leri confidence=high işaretliyor). Yeni ölçü:
    # non-Info bulgular içinde DOĞRULANMAMIŞ + KANITSIZ olanların oranı = "ne kadarı
    # teyitsiz". 0.0 artık "FP yok" yanılgısı vermez.
    fp_rate_est = round(weak_count / scored_total, 3) if scored_total else 0.0

    # [Fix-5] Gerçek HTTP trafiği canlı sayaçlardan (HTTP_METRICS) — eski
    # counters.http_requests=1, 403_count=0 gösteriyordu; gerçek 2324 istek / 1558
    # ban. _count_status yalnız http_timing kovasına bakıyordu (neredeyse boş).
    _http_total = int(counters.get("http_requests", 0))
    _http_403 = _count_status(results, 403)
    _http_429 = _count_status(results, 429)
    try:
        from websecure.core.http import HTTP_METRICS as _HM
        _http_total = int(_HM.get("total", 0) or _http_total)
        _http_403 = int(_HM.get("ban_403", 0) or _http_403)
        _http_429 = int(_HM.get("throttle_429", 0) or _http_429)
    except Exception:
        pass

    return {
        "http": {
            "requests": _http_total,
            "bytes": int(counters.get("http_bytes", 0)),
            "429_count": _http_429,
            "403_count": _http_403,
            "rate_limit_obs": len(rl),
            "anti_block_events": len(abe),
        },
        "coverage": cov,
        # `findings` = GERÇEK bulgu sayısı (scan_meta.total_findings ile birebir).
        # Eskiden len(proofs_index) yazılıyordu → bir bulgunun birden çok kanıt
        # paketi olabildiği için summary.json içinde tutarsız iki sayı çıkıyordu
        # (örn. artefacts.findings=143 ≠ total_findings=135). Kanıt-paketi sayısı
        # ayrı `proof_bundles` alanında verilir.
        "artefacts": {"findings": total, "proof_bundles": len(proofs_index), "paths": proofs_index},
        "scan_meta": {
            "total_findings": total,
            "verified_findings": verified_count,
            "unverified_unevidenced_findings": weak_count,
            "scored_findings": scored_total,
            "confidence_summary": confidence_counts,
            "severity_summary": severity_counts,
            "estimated_fp_rate": fp_rate_est,
        },
    }


def _sha256_bytes(b: bytes) -> str:
    import hashlib as _h
    return _h.sha256(b).hexdigest()


def _write_evidence_bundle(results: Dict, out_dir: str) -> Optional[str]:
    from pathlib import Path as _P
    ev_dir = _P(out_dir) / 'evidence'
    ev_dir.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, List[Any]] = {'files': []}
    copied = 0
    # artifacts (accept both list[str] and list[dict] and dict{'files': [...]})
    _arts = results.get('artifacts') or []
    _items: list[dict] = []
    if isinstance(_arts, dict):
        _files = _arts.get('files') or []
        for _el in _files:
            if isinstance(_el, str):
                _items.append({'artifact_path': _el})
            elif isinstance(_el, dict):
                _items.append(_el)
        # also allow stray string paths under arbitrary keys
        for _k, _v in _arts.items():
            if isinstance(_v, str):
                _items.append({'artifact_path': _v})
    elif isinstance(_arts, list):
        for _el in _arts:
            if isinstance(_el, str):
                _items.append({'artifact_path': _el})
            elif isinstance(_el, dict):
                _items.append(_el)
    for it in _items:
        p = str(it.get('artifact_path') or '').strip()
        if not p:
            continue
        src = _P(p)
        if not src.exists():
            continue
        dst = ev_dir / src.name
        data = src.read_bytes()
        if (not dst.exists()) or dst.read_bytes() != data:
            dst.write_bytes(data)
        manifest['files'].append({'name': src.name, 'sha256': _sha256_bytes(data), 'kind': 'artifact'})
        copied += 1
    # verification curls
    ver = (results.get('verification') or [])
    if ver:
        vf = ev_dir / 'verification.ndjson'
        lines = []
        for v in ver:
            lines.append(json.dumps({'url': v.get('url'), 'method': v.get('method'), 'status': v.get('status'),
                                     'curl': (v.get('repro') or {}).get('curl', '')}))
        data = ('\n'.join(lines) + '\n').encode('utf-8')
        vf.write_bytes(data)
        manifest['files'].append({'name': vf.name, 'sha256': _sha256_bytes(data), 'kind': 'verification'})
        copied += 1
    # inputs summary
    inp = (results.get('inputs') or [])
    if inp:
        ip = ev_dir / 'inputs.ndjson'
        data = ('\n'.join(json.dumps(x) for x in inp) + '\n').encode('utf-8')
        ip.write_bytes(data)
        manifest['files'].append({'name': ip.name, 'sha256': _sha256_bytes(data), 'kind': 'inputs'})
        copied += 1
    # manifest
    mf = ev_dir / 'manifest.json'
    mdata = json.dumps(manifest, ensure_ascii=False, indent=2).encode('utf-8')
    mf.write_bytes(mdata)
    return str(ev_dir) if copied > 0 else None

def to_sarif(results: Dict, tool_name: str = "WebSec") -> Dict:
    # SAYIM BİRLİĞİ: summary.json/report.html ile AYNI kanonik kümeyi kullan — ham
    # _iter_findings recon kovalarını (nmap port/discovery/subdomain/passive) ve
    # tekrarları da SARIF'a yazıp sayıyı şişiriyordu.
    items = _canonical_report_findings(results)
    rule_ids = sorted(set(str(i.get("type") or i.get("title") or "finding") for i in items))

    def _make_rule(rid: str) -> Dict:
        cwe = _cwe_for(rid)
        rule: Dict = {
            "id":               rid,
            "name":             rid.replace(" ", "").replace("(", "").replace(")", ""),
            "shortDescription": {"text": rid},
            "fullDescription":  {"text": f"WebSecure detected: {rid}"},
            "help": {
                "text":     f"Vulnerability: {rid}" + (f" ({cwe})" if cwe else ""),
                "markdown": f"**{rid}**" + (f"\n\nCWE: [{cwe}](https://cwe.mitre.org/data/definitions/{cwe[4:]}.html)" if cwe else ""),
            },
            "properties": {
                "tags": ([cwe] if cwe else []) + ["security", "websecure"],
            },
        }
        if cwe:
            rule["relationships"] = [{
                "target": {
                    "id":    cwe,
                    "index": 0,
                    "toolComponent": {"name": "CWE", "index": 0},
                },
                "kinds": ["superset"],
            }]
        return rule

    rules = [_make_rule(rid) for rid in rule_ids]

    def _sev_to_level(s: str) -> str:
        s = (s or "").lower()
        if s in ("Critical", "High", "high", "critical"): return "error"
        if s in ("Medium", "medium"): return "warning"
        return "note"

    sarif_results = []
    for it in items:
        rid   = str(it.get("type") or it.get("title") or "finding")
        msg   = it.get("description") or it.get("evidence") or it.get("title") or rid
        loc   = it.get("url") or it.get("location") or "n/a"
        param = it.get("param") or ""
        sev   = it.get("severity") or "Info"

        # Parse URL for logicalLocation
        try:
            _parsed = urlparse(loc)
            logical_name = _parsed.path or loc
        except Exception:
            logical_name = loc

        entry: Dict = {
            "ruleId":  rid,
            "level":   _sev_to_level(sev),
            "message": {
                "text": (
                    f"{msg}"
                    + (f" | param: {param}" if param else "")
                    + (f" | severity: {sev}" if sev else "")
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri":         loc,
                        "uriBaseId":   "%SRCROOT%",
                        "description": {"text": f"Vulnerable endpoint: {loc}"},
                    },
                    "region": {
                        "startLine":   1,
                        "startColumn": 1,
                        "message":     {"text": f"Parameter: {param}" if param else "Endpoint"},
                    },
                },
                "logicalLocations": [{
                    "name":             logical_name,
                    "fullyQualifiedName": loc,
                    "kind":             "url",
                }],
            }],
            "fingerprints": {
                "primaryLocationLineHash/v1": str(hash(f"{rid}:{loc}:{param}") & 0xFFFFFFFF),
            },
            "properties": {
                "severity":    sev,
                "param":       param,
                "payload":     str(it.get("payload") or ""),
                "confidence":  str(it.get("confidence") or ""),
                "cwe":         _cwe_for(rid) or "",
            },
        }
        sarif_results.append(entry)

    return {
        "version": "2.1.0",
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name":             tool_name,
                    "version":          "2.5.0",
                    "informationUri":   "https://github.com/Aslhkoc/WebSecure",
                    "rules":            rules,
                    "supportedTaxonomies": [{
                        "name":  "CWE",
                        "index": 0,
                        "guid":  "1B24E81E-B1B6-4F89-B3A9-E6CCCDCEA79E",
                    }],
                }
            },
            "results":  sarif_results,
            "taxonomies": [{
                "name":             "CWE",
                "version":          "4.13",
                "releaseDateUtc":   "2023-10-26",
                "guid":             "1B24E81E-B1B6-4F89-B3A9-E6CCCDCEA79E",
                "informationUri":   "https://cwe.mitre.org",
                "taxa":             [],
                "isComprehensive":  False,
            }],
        }]
    }


def to_junit(results: Dict, suite_name: str = "websec") -> str:
    import xml.sax.saxutils as sx
    # SAYIM BİRLİĞİ: summary.json/report.html/SARIF ile AYNI kanonik küme (recon ve
    # tekrarlar elenmiş) — eskiden ham _iter_findings ile JUnit tests sayısı şişiyordu.
    items = _canonical_report_findings(results)
    total = len(items)
    errors = sum(1 for i in items if str(i.get("severity", "")).lower() in ("critical", "high"))
    failures = sum(1 for i in items if str(i.get("severity", "")).lower() == "medium")
    skipped = 0
    parts = []
    parts.append(
        f"<testsuite name='{sx.escape(suite_name)}' tests='{total}' errors='{errors}' failures='{failures}' skipped='{skipped}'>")
    for i in items:
        name = sx.escape(str(i.get("type") or i.get("title") or "finding"))
        classname = sx.escape(str(i.get("_bucket") or i.get("module") or "findings"))
        msg = sx.escape(str(i.get("description") or i.get("title") or ""))
        sev = str(i.get("severity", "")).lower()
        parts.append(f"  <testcase classname='{classname}' name='{name}'>")
        if sev in ("critical", "high"):
            parts.append(f"    <error message='{name}'><![CDATA[{msg}]]></error>")
        elif sev == "medium":
            parts.append(f"    <failure message='{name}'><![CDATA[{msg}]]></failure>")
        parts.append("  </testcase>")
    parts.append("</testsuite>")
    return "\n".join(parts)


def export_sarif(results: dict, out_path: str) -> None:
    """SARIF exporter — kanonik report_generator.export_sarif'e delege eder.

    FORMAT TUTARLILIĞI (FAZ15): bu fonksiyon eskiden AYRI bir minimal SARIF üretiyordu
    (integrations/sarif'in fingerprint-dedup + CWE-linking zenginliği OLMADAN) =
    ikinci, sapan bir SARIF yolu. Çağıran yok (aktif yol report_generator.export_sarif)
    ama olası dış importlar için tek-kaynağa bağlandı → her SARIF aynı üreticiden çıkar."""
    from websecure.core.report_generator import export_sarif as _gen_export_sarif
    _gen_export_sarif(results, out_path)
