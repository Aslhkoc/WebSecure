"""Bulgu alımı: add_result (normalize/redact/hoist/learn), reset, oturum/payload metrikleri, kanıt artefaktı.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations
import logging

import os
import pathlib
from collections import defaultdict
from datetime import datetime
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from websecure.reporters import normalize_severity, severity_rank
from websecure.core.live_monitor import console_alert as _console_alert_new
from websecure.core.live_monitor import get_live_monitor
from websecure.core.redaction import redact_sensitive
from websecure.core.reporting._state import (
    _ENFORCE_REDACT,
    _GLOBAL_LOCK,
    _GLOBAL_RESULTS,
    _buckets,
    _lock,
    _now_iso,
    _safe_host_for_filename,
    log_err,
    log_warn,
)
from websecure.core.reporting._findings import (
    _normalize_item,
)


def add_session(user: str, cookies: dict, headers: Optional[dict] = None, origin_url: Optional[str] = None) -> None:
    """
    Adds a captured session to the report.
    Performs a quick liveness check (Liveness Check).
    """
    from websecure.core.http import hardened_session as _hs
    verified = False

    # Liveness Check
    if origin_url and cookies:
        try:
            # Try to access origin with cookies to see if we are still logged in
            s = _hs({})
            # Basic validation: If we get 200/302/403 (but different from public) -> Verified
            # Simplified: Just mark as captured. Real liveness check takes time.
            # But let's try a quick HEAD
            r = s.head(origin_url, cookies=cookies, timeout=3, allow_redirects=True)
            if r.status_code < 400:
                verified = True
        except Exception as exc:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest.add_session", exc)
            log_warn(f"[reporting] Session liveness check failed for {origin_url}: {exc!r}")
            
    entry = {
        "user": user,
        "cookies": cookies,
        "headers": headers or {},
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "verified": verified
    }
    
    add_result("sessions", entry)


_PAYLOAD_METRICS: Dict[str, int] = defaultdict(int)
_PAYLOAD_EXAMPLES: Dict[str, Any] = {}


def note_payload_usage(category: str, count: int, example: str = "") -> None:
    k = (category or "").strip().lower()
    c = int(count or 0)
    if k and c > 0:
        _PAYLOAD_METRICS[k] += c
        if example and k not in _PAYLOAD_EXAMPLES:
            _PAYLOAD_EXAMPLES[k] = example


def export_payload_metrics() -> dict:
    return {
        "payloads": {k: int(v) for k, v in sorted(_PAYLOAD_METRICS.items())},
        "examples": dict(_PAYLOAD_EXAMPLES),
    }


# -------------------- Kova API --------------------
def reset() -> None:
    """Tüm tarama-sonucu durumunu sıfırla (çoklu-hedef/queue/API/benchmark arası).

    BUG FIX: Eskiden yalnız `_buckets` temizleniyordu; ancak `get_global_results()`
    `_GLOBAL_RESULTS`'tan okur ve add_result her ikisine de yazar. `_GLOBAL_RESULTS`
    temizlenmediği için bir taramanın bulguları SONRAKİ taramaya sızıyordu
    (çoklu-hedef/queue/API'de yanlış rapor; benchmark'ta sahte FP). Artık her iki
    sonuç deposu da temizlenir.
    """
    with _lock:
        _buckets.clear()
    with _GLOBAL_LOCK:
        _GLOBAL_RESULTS.clear()
    # Attack-attempt telemetry is process-global too — clear it so payload tries
    # from a previous target don't leak into the next scan's report.
    try:
        from websecure.core.http import clear_attack_attempts
        clear_attack_attempts()
    except Exception as _swallowed:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest.reset", _swallowed)


# add_result -> learned.txt geri-besleme döngüsü için "öğrenilebilir" enjeksiyon
# bucket'ları. Bucket adı get_payloads(category) ile birebir aynı olmalı ki bir
# sonraki taramada doğru kategoriye eşleşip öncelikli denensin.
_LEARNABLE_BUCKETS = frozenset({
    "sqli", "xss", "ssti", "lfi", "cmdi", "rce", "nosqli",
    "ssrf", "xxe", "open_redirect", "redirect",
    # graphql YOK: o bucket'ın payload'ı keşif sorgusudur (introspection vb.),
    # doğrulanmış enjeksiyon değil — eskiden tüm graphql.txt learned'a kopyalanıyordu.
})


def _is_contentless_vuln(it: Dict[str, Any]) -> bool:
    """Vuln-severity'li ama HİÇBİR actionable içeriği olmayan (url/payload/evidence/
    mesaj yok) ve generic type'lı bulgu mu? Gerçek taramada raporu/sayımı
    "VULN #N: VULNERABILITY [Medium] Target: N/A Payload: N/A" gibi junk'larla
    kirletiyordu. Bunlar Info'ya indirilir: veride kalır ama vuln SAYILMAZ, banner
    çalmaz, CI gate'i düşürmez."""
    sev = str(it.get("severity") or "").lower()
    if sev not in ("critical", "high", "medium", "low"):
        return False
    content_keys = (
        "url", "target", "endpoint", "matched_at", "matched-at",
        "payload", "evidence", "parameter", "param", "message",
        "detail", "details", "reason", "proof", "request", "response",
    )
    if any(it.get(k) for k in content_keys):
        return False
    t = str(it.get("type") or it.get("vuln_type") or "").strip().lower()
    if t and t not in ("vulnerability", "offensive", "finding", "vuln"):
        return False
    return True


# Evidence-dict keys that carry the real "what was injected and where" when the
# canonical top-level fields are blank. Hoisting them lets EVERY reporter
# (html/markdown/sarif/pdf/db) show the parameter + payload instead of a bare URL.
# Order = priority (first non-empty wins).
_EVID_PARAM_KEYS = ("param", "parameter", "field", "input", "injection_point", "header")
_EVID_PAYLOAD_KEYS = (
    "payload", "poc", "bypass_variant", "injection", "test_value",
    "injected_value", "mutation", "vector", "marker_value",
)


def _attach_runtime_telemetry(results: Dict[str, Any]) -> None:
    """Flush the HTTP layer's bounded attack-attempt telemetry into ``results`` so
    the report can render a per-input log of payloads tried + outcomes. Idempotent;
    best-effort. Only sets the key when there is something to show."""
    try:
        if not isinstance(results, dict):
            return
        from websecure.core.http import snapshot_attack_attempts
        attempts = snapshot_attack_attempts()
        if attempts:
            results["attack_attempts"] = attempts
    except Exception as exc:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest._attach_runtime_telemetry", exc)
        log_warn(f"[reporting] attack-attempt telemetry flush skipped: {exc!r}")


def _hoist_injection_evidence(it: Dict[str, Any]) -> None:
    """Lift injection detail (parameter/payload/request/response) from the
    ``evidence`` dict into the canonical top-level fields when those are empty.

    Many scanners (CRLF, IDOR, 403-bypass, business-logic, mass-assignment …)
    record the real injection point and payload ONLY inside ``evidence`` — e.g.
    ``evidence.param='redirect'``, ``evidence.bypass_variant='/.env?/'`` — leaving
    the top-level ``parameter``/``payload`` blank. The report's Parametre / Payload /
    Test-URL sections read the top-level fields, so such findings rendered as a
    bare target URL with a "vulnerable" verdict and no proof of WHAT was sent.

    This non-destructively fills only empty fields, and also synthesises a readable
    ``request``/``response`` block from the evidence headers/status when the scanner
    did not capture a live exchange. Gated to genuine vuln findings (must have a
    ``type``/``vuln_type``) so recon buckets (subdomains/endpoints) are untouched.
    Best-effort; never raises.
    """
    try:
        if not (it.get("type") or it.get("vuln_type")):
            return  # not a vuln finding — leave recon/meta items alone
        ev = it.get("evidence")
        ev = ev if isinstance(ev, dict) else {}

        # --- parameter ---
        if not (it.get("parameter") or it.get("param")):
            for k in _EVID_PARAM_KEYS:
                v = ev.get(k)
                if v:
                    it["parameter"] = str(v)
                    break

        # --- payload ---
        if not it.get("payload"):
            for k in _EVID_PAYLOAD_KEYS:
                v = ev.get(k)
                if v:
                    it["payload"] = str(v)
                    break
            # CRLF / header-injection composite (sequence + injected header + canary)
            if not it.get("payload"):
                _seq = ev.get("seq") or ev.get("sequence") or ""
                _hdr = ev.get("injected_header")
                _can = ev.get("canary")
                if _hdr:
                    it["payload"] = f"{_seq}{_hdr}: {_can or ''}".strip()
                elif _seq and _can:
                    it["payload"] = f"{_seq}{_can}"

        # --- response (synthesise from evidence headers/status when not captured) ---
        if not (it.get("response") or it.get("raw_response")):
            status = ev.get("status") or ev.get("status_code") or it.get("http_status")
            rhdrs = ev.get("response_headers")
            if status or isinstance(rhdrs, dict):
                lines = [f"HTTP {status}" if status else "HTTP (status belirsiz)"]
                if isinstance(rhdrs, dict):
                    for hk, hv in list(rhdrs.items())[:20]:
                        lines.append(f"{hk}: {str(hv)[:300]}")
                it["response"] = "\n".join(lines)

        # --- request (reconstruct a minimal request line when missing) ---
        if not (it.get("request") or it.get("raw_request")) and it.get("url"):
            method = str(it.get("method") or "GET").upper()
            try:
                from urllib.parse import urlparse as _up
                p = _up(str(it.get("url")))
                path = (p.path or "/") + (f"?{p.query}" if p.query else "")
                rl = [f"{method} {path} HTTP/1.1"]
                if p.netloc:
                    rl.append(f"Host: {p.netloc}")
                _pm, _pl = it.get("parameter"), it.get("payload")
                if _pm and _pl:
                    rl += ["", f"[*] Enjeksiyon noktası: '{_pm}'", f"[*] Gönderilen payload: {_pl}"]
                elif _pl:
                    rl += ["", f"[*] Gönderilen payload: {_pl}"]
                it["request"] = "\n".join(rl)
            except Exception as _swallowed:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest._hoist_injection_evidence", _swallowed)
    except Exception as _swallowed:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest._hoist_injection_evidence", _swallowed)


def add_result(bucket: str, item: Any) -> None:
    if not bucket:
        return
    with _lock:
        it = _normalize_item(item)
        it.setdefault("ts", _now_iso())

        # Normalize severity to canonical English for every stored finding.
        # Scanners may emit "High", "High", "high", "CRITICAL", etc.
        # Storing canonical English ensures sorting, CI gates and CVSS scoring
        # all use the same key space without any per-caller conversion.
        raw_sev = it.get("severity")
        if raw_sev is not None:
            it["severity"] = normalize_severity(raw_sev)  # returns "Critical"/"High"/…

        # CVSS-AUTHORITATIVE SEVERITY (Madde 2): the finding's severity is derived
        # from its CVSS v3.1 base vector — the single source of truth — NOT the
        # scanner's hint. Applied at this single ingestion chokepoint so every
        # bucket, report, CI gate and the DB see one consistent value. Recognized
        # vuln types only; unmapped types keep the scanner severity so Info/Low are
        # never inflated by the generic default. Best-effort; never breaks ingest.
        try:
            from websecure.core.cvss import cvss_severity_for_type as _cvss_sev
            _auth_sev = _cvss_sev(str(it.get("type") or it.get("vuln_type") or ""))
            # [Fix-4] CVSS-otoritesi, tarayıcının BİLEREK indirdiği "ön koşul /
            # doğrulanmamış" bulguları yeniden ŞİŞİRMEMELİ. Örn. request_smuggling
            # "TE.TE (precondition)" → severity=Info (501=sunucu reddetti, tek başına
            # zafiyet değil) yazıyor; ama type="Request Smuggling" CVSS map'inde
            # Critical (CWE-444) → Info kaybolup Critical oluyordu (rapor manşeti FP).
            # Açık precondition/unconfirmed/severity_locked işaretli bulgular muaf.
            _sev_exempt = (
                "precondition" in str(it.get("technique", "")).lower()
                or "precondition" in str(it.get("type", "")).lower()
                or "unconfirmed" in str(it.get("type", "")).lower()
                or bool(it.get("unconfirmed"))
                or bool(it.get("severity_locked"))
            )
            # Locus'suz bulguyu (url/endpoint/matched_at YOK) CVSS ile YÜKSELTME.
            # Gerçek bir zafiyet bir yere bağlıdır; locus'suz olanlar genelde
            # "bulunamadı/çalışmadı" durum mesajıdır (örn. file_upload no_endpoints,
            # owasp "İstek hatası (soft)") ve High/Critical'a şişmemeli.
            _has_locus = any(it.get(k) for k in (
                "url", "target", "endpoint", "matched_at", "matched-at"))
            _would_inflate = bool(
                _auth_sev and severity_rank(_auth_sev)
                > severity_rank(str(it.get("severity") or "Info"))
            )
            if _auth_sev and not _sev_exempt and not (_would_inflate and not _has_locus):
                it["severity"] = _auth_sev
        except Exception as _cv_exc:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest.add_result", _cv_exc)
            log_warn(f"[reporting] CVSS severity resolution skipped: {_cv_exc!r}")

        # İÇERİKSİZ junk bulguları (severity var ama url/payload/evidence yok) Info'ya
        # indir — "VULNERABILITY N/A" şişirmesini engeller, gerçek bulgular etkilenmez.
        if it.get("severity") and it["severity"] != "Info" and _is_contentless_vuln(it):
            it["severity"] = "Info"
            it.setdefault("_note", "contentless-downgraded")

        # Hoist injection detail (parameter/payload/request/response) out of the
        # evidence dict into the canonical fields so the report never shows a bare
        # URL with a "vulnerable" verdict and no proof of WHAT was sent / WHERE.
        _hoist_injection_evidence(it)

        enforce = _ENFORCE_REDACT
        # [WS3] Bypass redaction for explicit 'sessions' bucket if user requested visibility
        if bucket == "sessions":
            safe_it = it
        else:
            safe_it = redact_sensitive(it) if enforce else it
            
        if bucket not in _buckets:
            _buckets[bucket] = []
        _buckets[bucket].append(safe_it)

    # Keep _GLOBAL_RESULTS in sync — acquire _GLOBAL_LOCK separately to avoid
    # nested lock deadlock (_lock RLock nested inside _GLOBAL_LOCK Lock)
    with _GLOBAL_LOCK:
        _GLOBAL_RESULTS[bucket].append(safe_it)

        # [WS3] Universal Evidence Handling
        # If item has 'evidence', we log it specifically or save artifacts
        evidence = safe_it.get("evidence")
        if evidence:
            # 1. Capture Raw Response if present
            if "raw_response" in evidence:
                _save_evidence_artifact(safe_it, "response.txt", evidence["raw_response"])
            
            # 2. Capture Screenshot path if present
            if "screenshot_path" in evidence:
                # Ekran görüntüsü dosyası zaten diskte; yolunu bulgunun birleşik
                # delil-artifact listesine kaydet ki rapor onu izleyebilsin
                # (raw_response ile tutarlı). Eski hâl 'pass'ti → kayıt yapılmıyordu.
                _shot = evidence.get("screenshot_path")
                if isinstance(_shot, str) and _shot:
                    if "evidence_files" not in safe_it:
                        safe_it["evidence_files"] = []
                    if _shot not in safe_it["evidence_files"]:
                        safe_it["evidence_files"].append(_shot)

        # --- Console Visual Alert ---
        _console_alert(bucket, safe_it)

        # --- LiveMonitor finding highlight ---
        try:
            get_live_monitor().log_finding(bucket, safe_it)
        except (AttributeError, TypeError) as exc:
            log_warn(f"[reporting] LiveMonitor log_finding failed: {exc!r}")

    # --- Öğrenme döngüsü: onaylanmış enjeksiyon payload'ını learned.txt'ye yaz ---
    # (kilit dışında — dosya I/O'su kilidi tutmasın). config.fuzz.learning.enabled
    # kapalıysa record_learned_payload no-op'tur. Sonraki taramalarda get_payloads
    # bu payload'ı listenin başına ekleyip öncelikli dener.
    # Yalnız güveni düşük OLMAYAN bulgular öğrenilir: düşük güvenli (doğrulanmamış)
    # bir FP'nin payload'ı öğrenilirse sonraki her taramada başa alınıp aynı FP'yi
    # tekrar üretir. Payload ham geçirilir (dict → JSON; eskiden str(dict) repr).
    try:
        _pl = safe_it.get("payload")
        _sev = safe_it.get("severity")
        _conf = str(safe_it.get("confidence") or "").lower()
        if (_pl and bucket in _LEARNABLE_BUCKETS
                and _sev in ("Critical", "High", "Medium")
                and _conf not in ("low", "tentative")
                and safe_it.get("verified") is not False):
            from websecure.core.payloads import record_learned_payload as _rlp
            _rlp(bucket, _pl)
    except Exception as _swallowed:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest.add_result", _swallowed)

# _console_alert backward compat alias
def _console_alert(bucket, item):  # noqa: E302
    _console_alert_new(bucket, item)


# Module-level singleton re-exported for callers that do:
#   from websecure.core.reporting import get_live_monitor
# This is already covered by the import above.


def _save_evidence_artifact(item: Dict[str, Any], suffix: str, content: str) -> None:
    """Saves raw evidence to the evidence/ folder in output."""
    try:
        # Resolve via __file__ so it works regardless of CWD on all platforms.
        # reporting.py lives at websecure/core/reporting.py; .parent.parent = websecure/
        _pkg_dir = pathlib.Path(__file__).resolve().parent.parent.parent  # reporting/ paketi: +1 seviye
        evidence_dir = str(_pkg_dir / "output" / "evidence")
        os.makedirs(evidence_dir, exist_ok=True)
        
        safe_name = _safe_host_for_filename(item.get("url") or "unknown")
        ts = int(datetime.now().timestamp())
        filename = f"{safe_name}_{ts}_{suffix}"
        
        path = os.path.join(evidence_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
            
        # Update item with reference
        if "evidence_files" not in item:
            item["evidence_files"] = []
        item["evidence_files"].append(path)
            
    except Exception as e:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._ingest._save_evidence_artifact", e)
        log_err(f"Failed to save evidence artifact: {e}")


def get_results() -> Dict[str, List[Dict[str, Any]]]:
    with _lock:
        return {k: [dict(x) for x in v] for k, v in _buckets.items()}


def get_bucket_results() -> Dict[str, List[Dict[str, Any]]]:
    return get_results()
