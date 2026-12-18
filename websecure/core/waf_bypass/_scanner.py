"""WAFBypassScanner (plan fazı waf_bypass_validate) ve run() giriş noktası.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import logging
import threading
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from websecure.core.waf_bypass._headers import (
    _logger,
    get_random_user_agent,
    logger,
)
from websecure.core.waf_bypass._detector import (
    WAFDetector,
)
from websecure.core.waf_bypass._evasion import (
    AdaptiveWAFBypass,
    HTTP2MultiplexingEvasion,
    WAFBypassLibrary,
    WAFFingerprint,
)


# ---------------------------------------------------------------------------
# WAFBypassScanner — BaseScanner integration
# ---------------------------------------------------------------------------

class WAFBypassScanner:
    """
    Scanner that detects WAF presence and validates bypass feasibility.

    Workflow:
      1. Fingerprint the WAF via WAFFingerprint (header/cookie/body analysis).
      2. Confirm the WAF blocks a known-malicious XSS payload (expects 403).
      3. Attempt WAF bypass mutations via AdaptiveWAFBypass.
      4. Report findings:
           - Bypass succeeds          -> Critical
           - WAF detected, no bypass  -> Medium
           - No WAF detected          -> Informational

    SOLID/SRP: Only responsible for WAF detection and bypass validation.
    """

    name = "waf_bypass"

    # XSS probe payload — known to trigger most WAFs
    _PROBE_PAYLOAD = "<script>alert(1)</script>"
    _PROBE_PARAM = "q"

    def __init__(self, session=None, results: Optional[Dict] = None, debug: bool = False):
        try:
            from websecure.scanners.base import BaseScanner
            # Compose rather than inherit to avoid circular import risk
            self._base = BaseScanner(session=session, results=results, debug=debug)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.waf_bypass._scanner.__init__", _swallowed)
            self._base = None

        self.session = (self._base.session if self._base else None) or session
        if self.session is None:
            import requests as _req
            self.session = _req.Session()
            self.session.headers["User-Agent"] = get_random_user_agent()

        self.results: Dict = (self._base.results if self._base else None) or (results if results is not None else {})
        self._results_lock = threading.Lock()
        self.debug = debug
        self.logger = logging.getLogger("websecure.scanners.waf_bypass")
        if debug:
            self.logger.setLevel(logging.DEBUG)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _add(self, bucket: str, entry: Dict[str, Any]) -> None:
        """Add finding via BaseScanner if available, else direct."""
        import time as _time
        entry.setdefault("timestamp", _time.time())
        if self._base is not None:
            try:
                self._base.add(bucket, entry)
                return
            except Exception as _fix_e:
                logger.debug(f"[core.waf_bypass] {type(_fix_e).__name__}: {_fix_e!r}")
        with self._results_lock:
            self.results.setdefault(bucket, []).append(entry)

    # ------------------------------------------------------------------
    # Main scan logic
    # ------------------------------------------------------------------

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        """
        Run WAF detection and bypass validation against target URL.

        Returns results dict with 'waf_bypass' bucket populated.
        """
        findings: List[Dict] = []
        self.logger.info(f"[WAFBypassScanner] Scanning: {target}")

        # ---- Step 1: Probe baseline response to fingerprint WAF ----
        waf_vendor = "unknown"
        baseline_status = None
        try:
            baseline_resp = self.session.get(
                target, timeout=10, allow_redirects=True
            )
            baseline_status = baseline_resp.status_code
            fingerprinter = WAFFingerprint()
            waf_vendor = fingerprinter.detect(baseline_resp)
            self.logger.debug(f"[WAFBypassScanner] WAF fingerprint: {waf_vendor}")
        except Exception as exc:
            self.logger.debug(f"[WAFBypassScanner] Baseline probe failed: {exc!r}")

        # ---- Step 2: Also use WAFDetector for confidence-scored detection ----
        waf_profile = None
        try:
            detector = WAFDetector(timeout=10)
            waf_profile = detector.detect(target, session=self.session)
            if waf_profile.detected and waf_vendor == "unknown":
                waf_vendor = waf_profile.vendor
        except Exception as exc:
            self.logger.debug(f"[WAFBypassScanner] WAFDetector failed: {exc!r}")

        # ---- Step 2b: Reconcile with prior-phase / behavioral WAF verdict ----
        # Bu tarayıcının kendi tek-atışlık fingerprint'i 403/429 fırtınasında
        # 'unknown' döner; oysa phase_waf_detect zaten WAF tespit etmiş olabilir.
        # Önceki kesin verdiği EZME: bilinen vendor'ı taşı, varlık verdiğini koru.
        known = kwargs.get("known_waf") or {}
        known_vendor = str(known.get("vendor") or "").strip()
        if known_vendor.lower() in ("unknown", "none", ""):
            known_vendor = ""
        if waf_vendor == "unknown" and known_vendor:
            waf_vendor = known_vendor
        baseline_blocked = baseline_status in (403, 406, 429)
        waf_is_present = (
            waf_vendor != "unknown"
            or bool(waf_profile and waf_profile.detected)
            or bool(known.get("detected"))
            or baseline_blocked
        )

        # ---- Step 3: Confirm WAF blocks the XSS payload ----
        # [FP-fix] 503 is server overload / unavailability (e.g. an overloaded
        # Heroku free dyno returning application-error.html), NOT a WAF
        # content-filtering decision. Counting 503 as a block produced phantom
        # "WAF Bypass (Critical)" findings on slow/overloaded targets: the probe
        # hit a transient 503, the mutation later hit a 200, and the scanner
        # declared a "bypass" although no WAF ever existed. A genuine WAF block
        # is payload-specific — the baseline (no payload) must succeed while the
        # payload request is rejected with 403/406/429.
        waf_blocks_payload = False
        if waf_is_present:
            try:
                probe_resp = self.session.get(
                    target,
                    params={self._PROBE_PARAM: self._PROBE_PAYLOAD},
                    timeout=10,
                    allow_redirects=True,
                )
                _payload_rejected = probe_resp.status_code in (403, 406, 429)
                _baseline_ok = baseline_status is not None and baseline_status < 400
                waf_blocks_payload = _payload_rejected and _baseline_ok
                self.logger.debug(
                    f"[WAFBypassScanner] Probe status={probe_resp.status_code} "
                    f"baseline={baseline_status} blocks_payload={waf_blocks_payload}"
                )
            except Exception as exc:
                self.logger.debug(f"[WAFBypassScanner] Payload probe failed: {exc!r}")

        # ---- Step 4: Attempt bypass if WAF is confirmed ----
        if waf_vendor != "unknown" and waf_blocks_payload:
            bypass_engine = AdaptiveWAFBypass(
                session=self.session,
                waf_name=waf_vendor,
            )
            bypass_result = bypass_engine.try_bypass(
                url=target,
                param=self._PROBE_PARAM,
                payload=self._PROBE_PAYLOAD,
                timeout=10,
            )

            if bypass_result:
                # Bypass succeeded — Critical finding
                finding = {
                    "type": "WAF Bypass",
                    "url": target,
                    "severity": "Critical",
                    "detail": (
                        f"WAF ({waf_vendor}) was successfully bypassed using "
                        f"'{bypass_result['bypass_type']}' mutation. "
                        f"Payload reached server with HTTP {bypass_result['response_code']}."
                    ),
                    "evidence": {
                        "waf_vendor": waf_vendor,
                        "bypass_type": bypass_result["bypass_type"],
                        "mutated_payload": bypass_result["mutated_payload"],
                        "response_code": bypass_result["response_code"],
                        "original_payload": self._PROBE_PAYLOAD,
                    },
                }
                findings.append(finding)
                self._add("waf_bypass", finding)
                self.logger.warning(
                    f"[WAFBypassScanner] CRITICAL: WAF bypass confirmed "
                    f"({waf_vendor}, type={bypass_result['bypass_type']})"
                )

            else:
                # WAF tespit edildi, bypass yok → bu bir KORUMA, açık değil: Info.
                # (Eskiden Medium: circlecoffee raporunda "WAF Detected — medium".)
                finding = {
                    "type": "WAF Detected",
                    "url": target,
                    "severity": "Info",
                    "detail": (
                        f"WAF ({waf_vendor}) detected and successfully blocking payloads. "
                        f"No bypass found with current mutation library."
                    ),
                    "evidence": {
                        "waf_vendor": waf_vendor,
                        "confidence": getattr(waf_profile, "confidence", None),
                        "bypass_strategies_tried": len(
                            WAFBypassLibrary().get_bypasses(waf_vendor)
                        ),
                    },
                }
                findings.append(finding)
                self._add("waf_bypass", finding)
                self.logger.info(
                    f"[WAFBypassScanner] WAF detected ({waf_vendor}), no bypass found."
                )

        elif waf_is_present and baseline_blocked:
            # WAF, payload'sız DÜZ baseline isteğini bile blokluyor (403/429 duvarı).
            # Aktif zorlayan bir WAF/edge — "bypass" ölçülemez ama varlık kesindir.
            _v = waf_vendor if waf_vendor != "unknown" else (known_vendor or "unknown")
            finding = {
                "type": "WAF Detected",
                "url": target,
                "severity": "Info",
                "detail": (
                    f"WAF ({_v}) is blocking even the plain baseline request "
                    f"(HTTP {baseline_status}). Target sits behind an actively "
                    f"enforcing WAF/edge (full block wall)."
                ),
                "evidence": {
                    "waf_vendor": _v,
                    "baseline_status": baseline_status,
                    "confidence": getattr(waf_profile, "confidence", None) or known.get("confidence"),
                },
            }
            findings.append(finding)
            self._add("waf_bypass", finding)
            self.logger.info(
                f"[WAFBypassScanner] WAF blocking baseline ({_v}, HTTP {baseline_status})."
            )

        elif waf_vendor != "unknown" and not waf_blocks_payload:
            # WAF present but not blocking this payload (misconfigured or benign)
            finding = {
                "type": "WAF Detected (Not Blocking)",
                "url": target,
                "severity": "Low",
                "detail": (
                    f"WAF ({waf_vendor}) detected but did not block the XSS probe payload. "
                    f"WAF may be in monitoring-only mode or misconfigured."
                ),
                "evidence": {
                    "waf_vendor": waf_vendor,
                    "probe_payload": self._PROBE_PAYLOAD,
                },
            }
            findings.append(finding)
            self._add("waf_bypass", finding)

        elif waf_is_present:
            # Varlık önceki faz / davranışsal sinyalle KESİN ama bu fazın kendi
            # tek-atışlık fingerprint'i vendor'ı çözemedi (blok sayfası maskeliyor).
            # Kurulu verdiği "No WAF Detected" ile ÇELİŞTİRME.
            _v = waf_vendor if waf_vendor != "unknown" else (known_vendor or "unknown")
            finding = {
                "type": "WAF Detected",
                "url": target,
                "severity": "Info",
                "detail": (
                    f"WAF ({_v}) present per prior detection / behavioral blocking. "
                    f"Vendor fingerprint inconclusive in this phase (likely masked "
                    f"by the block page)."
                ),
                "evidence": {
                    "waf_vendor": _v,
                    "source": "prior_phase_or_behavioral",
                },
            }
            findings.append(finding)
            self._add("waf_bypass", finding)
            self.logger.info(
                f"[WAFBypassScanner] WAF present (prior/behavioral), vendor={_v}."
            )

        else:
            # No WAF detected — Informational
            finding = {
                "type": "No WAF Detected",
                "url": target,
                "severity": "Informational",
                "detail": (
                    "No WAF signature detected. Target may be directly exposed "
                    "without a Web Application Firewall."
                ),
                "evidence": {
                    "waf_vendor": "none",
                },
            }
            findings.append(finding)
            self._add("waf_bypass", finding)
            self.logger.info("[WAFBypassScanner] No WAF detected.")

        # ---- Phase 2: HTTP/2 Multiplexing Evasion (if WAF detected) ----
        if waf_vendor != "unknown" and waf_blocks_payload:
            try:
                h2_evasion = HTTP2MultiplexingEvasion(timeout=10.0, max_concurrent_streams=10)
                h2_payloads = [
                    {"params": {self._PROBE_PARAM: self._PROBE_PAYLOAD}, "method": "GET"},
                    {"params": {self._PROBE_PARAM: f"/*{self._PROBE_PAYLOAD}*/"}, "method": "GET"},
                    {"params": {self._PROBE_PARAM: self._PROBE_PAYLOAD.replace("<", "%3C")}, "method": "GET"},
                ]
                h2_results = h2_evasion.send_multiplexed(target, h2_payloads)
                for h2r in h2_results:
                    if isinstance(h2r, dict) and not h2r.get("error") and h2r.get("status", 403) not in (403, 406, 429):
                        h2_finding = {
                            "type": "WAF Bypass via HTTP/2 Multiplexing",
                            "url": target,
                            "severity": "Critical",
                            "detail": (
                                f"WAF ({waf_vendor}) bypassed via HTTP/2 multiplexed stream. "
                                f"Payload reached server with HTTP {h2r.get('status')}."
                            ),
                            "evidence": {"waf_vendor": waf_vendor, "h2_status": h2r.get("status"), "payload": h2r.get("payload")},
                        }
                        findings.append(h2_finding)
                        self._add("waf_bypass", h2_finding)
                        break
            except Exception as exc:
                self.logger.debug(f"[WAFBypassScanner] HTTP2MultiplexingEvasion failed: {exc!r}")

        self.results.setdefault("waf_bypass_summary", {"vulnerabilities": len(findings)})
        return self.results


# ---------------------------------------------------------------------------
# Module-level run() — required for plugin_registry functional wrapper
# ---------------------------------------------------------------------------

def run(
    url: str,
    session=None,
    results: Optional[Dict] = None,
    debug: bool = False,
    **kwargs,
) -> Dict[str, Any]:
    """
    Module-level entry point for WAFBypassScanner.
    Compatible with both direct calls and plugin_registry functional wrapper.
    """
    try:
        scanner = WAFBypassScanner(session=session, results=results, debug=debug)
        return scanner.run(url, **kwargs)
    except Exception as exc:
        _logger.error(f"[waf_bypass.run] Unhandled error: {exc!r}")
        return results or {}
