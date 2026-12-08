"""Doğrulama ve kapılar: verify_and_score, davranışsal WAF uzlaştırma, CI fail kuralları.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import json
import logging as _ci_logging
import os
import re
from typing import Any
from typing import Dict
from typing import List
from websecure.core.cvss import score_findings
from websecure.core.reporting._state import (
    _now_iso,
    log_warn,
)
from websecure.core.reporting._findings import (
    _coerce_final,
    _dedupe_findings,
    _norm_sev_tr,
    _severity_rank,
)
from websecure.core.reporting._formats import (
    _write,
)


_ci_logger = _ci_logging.getLogger("websecure.core.reporting")

def should_fail_ci(cfg: dict, results: dict) -> bool:
    """
    CI Quality Gate Logic.
    Determines if the scan should fail based on configuration and results.
    """
    ci_cfg = cfg.get("ci") or {}
    fail_on = ci_cfg.get("fail_on") or []
    if not fail_on:
        return False
    normalized_fail = [s.strip().lower() for s in fail_on if isinstance(s, str)]
    if not normalized_fail:
        return False
    counts: dict[str, int] = {}
    if "summary" in results and "counts" in results["summary"]:
        raw = results["summary"]["counts"]
        for k, v in (raw or {}).items():
            canonical = _norm_sev_tr(str(k)).lower()
            counts[canonical] = counts.get(canonical, 0) + int(v or 0)
    elif "findings" in results:
        _findings = results["findings"]
        _findings_iter = (
            _findings.items() if isinstance(_findings, dict)
            else enumerate(_findings) if isinstance(_findings, list)
            else []
        )
        for _cat, items in _findings_iter:
            if not isinstance(items, (list, tuple)):
                items = [items]
            for item in items:
                if not isinstance(item, dict):
                    continue
                canonical = _norm_sev_tr(item.get("severity")).lower()
                counts[canonical] = counts.get(canonical, 0) + 1

    for severity, count in counts.items():
        if count > 0:
            if "any" in normalized_fail:
                _ci_logger.error(f"CI Failure: {count} bulgu tespit edildi (kural: 'any')")
                return True
            if severity in normalized_fail:
                _ci_logger.error(
                    f"CI Failure: {count} bulgu — severity '{severity}' eşiği aşıldı"
                )
                return True
    return False

# add_result (full implementation) is defined below at line ~534 with normalization + redaction + alerts.
# _GLOBAL_RESULTS is kept in sync by that implementation.

def verify_and_score(findings: List[Dict], oast_events: List[Dict],
                     auth_required: bool = False, waf_detected: bool = False) -> List[Dict]:
    """
    Verifies findings against OAST callbacks and applies CVSS scoring.
    Steps:
      1. FP filtreleme (Adım 20 — FPLearner)
      2. Deduplicate findings by (type, url, parameter)
      3. Correlate with OAST events — mark verified=True on token match
      4. Apply CVSS v3.1 scoring via cvss_scorer if available
      5. Sort by CVSS score descending (Critical -> Info)

    CVSS scoring runs EXACTLY ONCE here (Madde 3 — eski çift-skorlama kaldırıldı).
    Callers pass the real ``auth_required``/``waf_detected`` context so the single
    pass scores with correct privileges/attack-complexity instead of re-scoring.
    """
    # 0. FP filtreleme (Adım 20)
    try:
        from websecure.core.fp_learner import get_fp_learner
        findings = get_fp_learner().filter_findings(findings)
    except Exception as _fp_exc:
        log_warn(f"[reporting] FPLearner unavailable or error: {_fp_exc!r}")

    # 1. Deduplicate
    unique = _dedupe_findings(findings)

    # 2. Build OAST event index: token string -> event dict
    oast_index: Dict[str, Dict] = {}
    for ev in (oast_events or []):
        ev_str = str(ev)
        # Extract any token-like strings (alphanumeric 8–40 chars)
        for tok in re.findall(r'[a-z0-9]{8,40}', ev_str):
            oast_index[tok] = ev

    # 3. Correlate each finding against OAST index
    oast_available = bool(oast_index)
    _OAST_DEPENDENT_TYPES = {"SSRF", "XXE", "SSRF/XXE", "Server-Side Request Forgery",
                              "XML External Entity", "Blind SSRF"}

    for f in unique:
        if f.get("verified"):
            continue
        # Check oast_token field or payload for matching tokens
        candidates = []
        if f.get("oast_token"):
            candidates.append(str(f["oast_token"]))
        if f.get("payload"):
            candidates += re.findall(r'[a-z0-9]{8,40}', str(f["payload"]))

        matched = False
        for tok in candidates:
            if tok in oast_index:
                f["verified"] = True
                f["confidence"] = "high"
                f["verification_method"] = "oast_callback"
                # Kanıt standardı bulguyu kanıtsız diye düşürdüyse OOB callback artık
                # kesin kanıttır → asıl şiddete dön, manuel doğrulama işaretini kaldır.
                _orig_sev = f.pop("original_severity", None)
                if _orig_sev is not None:
                    f["severity"] = _orig_sev
                    f.pop("severity_locked", None)
                    f.pop("needs_manual_verification", None)
                    f.pop("verification_note", None)
                f["oast_event"] = str(oast_index[tok])[:200]
                matched = True
                break

        # Annotate SSRF/XXE findings that could not be verified via OAST
        if not matched and (f.get("type") in _OAST_DEPENDENT_TYPES):
            if not oast_available:
                f.setdefault("confidence", "low")
                f.setdefault("verification_note",
                             "OAST server not configured — out-of-band callback verification unavailable. "
                             "Finding is potential only; manual confirmation required.")
            else:
                # OAST available but no token matched -> still unconfirmed
                f.setdefault("confidence", "medium")
                f.setdefault("verification_note",
                             "No OAST callback received for this finding. "
                             "May be a false positive or firewall-blocked outbound request.")

    # 4. CVSS scoring (score_findings defined in this module via merged cvss_scorer)
    try:
        unique = score_findings(unique, auth_required=auth_required, waf_detected=waf_detected)
    except Exception as exc:
        log_warn(f"[reporting] CVSS scoring skipped: {exc!r}")

    # 5. Sort: Critical (9+) -> High (7+) -> Medium (4+) -> Low -> Info
    _SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3,
                       "Info": 4, "Informational": 4}

    def _sort_key(f: Dict):
        # severity is now CVSS-authoritative (Madde 2); cvss_severity is gone.
        sev = f.get("severity") or "Info"
        score = f.get("cvss_score", 0.0)
        return (_SEVERITY_ORDER.get(sev, 4), -float(score))

    unique.sort(key=_sort_key)
    return unique

# perform_reporting (full implementation with logger support) defined below at ~line 1502.
# Simple compat wrapper removed to avoid override confusion.


def reconcile_behavioral_waf(results: Dict[str, Any]) -> None:
    """Davranışsal WAF mutabakatı — imza-tabanlı dedektörün KAÇIRDIĞI WAF'ı yakala.

    İmza/aktif-prob tabanlı WAF tespiti tarama BAŞINDA tek atışla çalışır; o anda
    ana sayfa 200 dönerse "WAF yok" der. Oysa WAF çoğu zaman tarama agresifleşince
    devreye girer ve istek seli 403'lenir. Bu fonksiyon, biriken HTTP sayaçlarından
    403-ban oranını hesaplar; yüksekse `results["waf"]` kovasına detected=True
    davranışsal bir kayıt EKLER (mevcut imza kaydını silmez). Böylece TÜM rapor
    formatları (HTML/MD/SARIF) "1558 istek 403'lendi ama WAF yok" çelişkisinden kurtulur.

    Eşik: en az 25 istek örneklemi + ban oranı >= %20. Yalnızca 403 (ve 429) WAF-blok
    sayılır; sıradan 404'ler hariç (ban_403 zaten yalnız 403'ü sayar).
    """
    if not isinstance(results, dict):
        return
    try:
        from websecure.core.http import HTTP_METRICS as _HM
        total = int(_HM.get("total", 0) or 0)
        ban403 = int(_HM.get("ban_403", 0) or 0)
        thr429 = int(_HM.get("throttle_429", 0) or 0)
    except Exception:
        # Sayaçlara erişilemiyorsa results içindeki metrics'ten dene
        _m = (results.get("metrics") or {})
        _c = (_m.get("counters") if isinstance(_m, dict) else {}) or {}
        total = int(_c.get("total") or _c.get("requests") or 0)
        ban403 = int(_c.get("ban_403") or _c.get("403") or 0)
        thr429 = int(_c.get("throttle_429") or _c.get("429") or 0)

    if total < 25:
        return
    blocks = ban403 + thr429
    ratio = blocks / total if total else 0.0
    if ratio < 0.20:
        return

    waf_bucket = results.get("waf")
    if not isinstance(waf_bucket, list):
        waf_bucket = [waf_bucket] if isinstance(waf_bucket, dict) else []

    # İmza dedektörü zaten WAF bulduysa davranışsal kaydı eklemeye gerek yok.
    if any(isinstance(x, dict) and x.get("detected") for x in waf_bucket):
        return

    # confidence: %20 ban -> 0.6, %50 -> 0.85, %80+ -> ~0.97 (doygun)
    confidence = round(min(0.97, 0.5 + ratio * 0.6), 2)
    target = (results.get("meta") or {}).get("target") or ""
    waf_bucket.append({
        "url": target,
        "target": target,
        "vendor": "Behavioral (rate-based)",
        "confidence": confidence,
        "detected": True,
        "behavioral": True,
        "bypass_strategies": [],
        "reasons": [f"{blocks}/{total} istek ({ratio:.0%}) 403/429 ile bloklandı"],
        "message": (
            f"WAF davranışsal tespit: istek selinin %{ratio*100:.0f}'i bloklandı "
            f"({ban403}×403, {thr429}×429). İmza tespiti başta WAF'ı kaçırdı; "
            f"yüksek ban oranı aktif bir WAF/bot-koruması olduğunu gösterir."
        ),
        "ts": _now_iso(),
    })
    results["waf"] = waf_bucket
    # tech_profile.waf'ı da doldur (bazı raporlar oradan okur)
    tp = results.get("tech_profile")
    if isinstance(tp, dict) and not tp.get("waf"):
        tp["waf"] = "Behavioral (rate-based)"
    log_warn(
        f"[reporting] Davranışsal WAF tespiti: ban oranı {ratio:.0%} "
        f"({blocks}/{total}) — imza dedektörü WAF'ı kaçırmıştı, rapor düzeltildi."
    )


def _apply_ci_gates(cfg: Dict, results: Dict, out_dir: str) -> None:

    ci = (cfg.get("ci") or {})
    fail_on = (ci.get("fail_on") or {})
    sev_min = (fail_on.get("severity_min") or "Medium").lower()
    new_only = bool(fail_on.get("new_findings", False))

    items = _coerce_final(results)

    if new_only:
        delta_path = os.path.join(out_dir, "delta.json")
        if os.path.exists(delta_path) and os.path.isfile(delta_path):
            with open(delta_path, "r", encoding="utf-8") as _f:
                txt = _f.read().strip()
            # Basit doğrulama: JSON gibi görünmüyorsa filtre uygulama
            if txt.startswith("{") or txt.startswith("["):
                d = json.loads(txt)
                keyed_new = d.get("new") or []

                def _is_new(it: Dict) -> bool:
                    key = f"{it.get('type')}|{it.get('url')}|{it.get('param')}|{it.get('location')}"
                    return key in keyed_new

                items = [it for it in items if _is_new(it)]

    rank_min = _severity_rank(sev_min)
    viol = [it for it in items if _severity_rank((it.get("severity") or "Info").lower()) >= rank_min]

    if viol:
        _write(os.path.join(out_dir, "ci.FAIL"), "\n".join([str(v) for v in viol]))
    else:
        _write(os.path.join(out_dir, "ci.OK"), "ok")
