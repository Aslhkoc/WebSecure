"""
websecure.core.cve_verifier
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
CVE active verification (Faz 2) — turns Faz-1 *tentative* (version-inferred)
CVE findings into *confirmed* ones by actually probing the target, and derives
an exploit recommendation for each confirmation.

Two confirmation sources (both reuse what the pipeline already has):
  1. PASSIVE — cross-reference the tentative CVE ids against CVEs that the
     normal nuclei phase already fired (``cve_ids`` on its findings). Zero new
     requests.
  2. ACTIVE — a *targeted* nuclei run restricted to the still-unconfirmed CVE
     ids (``nuclei -id CVE-…``). Precise and cheap: it loads only those
     templates, not the whole cve tag set.

When nuclei fires a CVE template it has demonstrated the vulnerability, so a
confirmation here is real evidence (matched-at / curl PoC), not inference.

Design (SOLID): SRP — this module only *verifies* and *recommends*; it does not
itself exploit (that is the orchestrator's job) and does not fingerprint or
correlate (Faz 0/1). The nuclei wrapper is injected, so tests run offline.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple

_logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{3,7}", re.I)
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1,
             "info": 0, "informational": 0}


def _sev_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev or "").strip().lower(), 0)


def _cve_year(cve_id: str) -> int:
    m = re.match(r"CVE-(\d{4})-", str(cve_id or ""), re.I)
    return int(m.group(1)) if m else 0


# ---------------------------------------------------------------------------
# CVE → exploit-category hint (best-effort, conservative)
# ---------------------------------------------------------------------------
# Maps keywords in a CVE summary to a vuln_type the ExploitOrchestrator's
# strategies understand. Unmapped → "" (no auto-exploit; recommendation only).
_EXPLOIT_HINTS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"sql\s*injection|sqli", re.I), "sql injection"),
    (re.compile(r"\bcross[- ]site scripting\b|\bxss\b", re.I), "xss"),
    (re.compile(r"server[- ]side request forgery|\bssrf\b", re.I), "ssrf"),
    (re.compile(r"local file inclusion|\blfi\b|path traversal|directory traversal", re.I), "lfi"),
    (re.compile(r"remote code execution|\brce\b|command injection|os command", re.I), "command injection"),
    (re.compile(r"template injection|\bssti\b", re.I), "ssti"),
    (re.compile(r"deserial", re.I), "deserialization"),
    (re.compile(r"xml external entity|\bxxe\b", re.I), "xxe"),
    (re.compile(r"file upload|arbitrary file upload", re.I), "file upload"),
]


def derive_vuln_hints(items: Optional[List[Any]]) -> List[str]:
    """Faz 5 — attack classes that a set of correlated CVEs imply.

    Feeds offensive steering (which scanners to run first) and the report's
    "known-vulnerable component suggests these attack surfaces" note. Accepts our
    'cve' finding dicts, :meth:`CVE.to_dict` dicts, or CVE-like objects; reads the
    free text from summary/detail. Returns a sorted, de-duplicated class list.
    """
    hints: Set[str] = set()
    for it in items or []:
        if isinstance(it, dict):
            ev = it.get("evidence") or {}
            text = " ".join(str(x) for x in (
                it.get("summary"), ev.get("summary"), it.get("detail")) if x)
        else:
            text = " ".join(str(x) for x in (
                getattr(it, "summary", ""), getattr(it, "detail", "")) if x)
        vt = map_cve_to_vuln_type(text)
        if vt:
            hints.add(vt)
    return sorted(hints)


def map_cve_to_vuln_type(summary: str) -> str:
    """Best-effort exploit category for a CVE from its summary ("" if unknown)."""
    for rx, vt in _EXPLOIT_HINTS:
        if rx.search(summary or ""):
            return vt
    return ""


def _cve_of(finding: Dict[str, Any]) -> str:
    """Extract the CVE id from one of our 'cve' findings (upper-cased)."""
    ev = finding.get("evidence") or {}
    cid = ev.get("cve_id") or finding.get("cve_id") or ""
    return str(cid).upper()


def collect_confirmed_ids(nuclei_findings: Optional[List[Dict[str, Any]]]):
    """
    From a list of nuclei findings, return (confirmed_ids, poc_by_id) where
    poc_by_id maps a CVE id to a small evidence dict (template/matched-at/curl).
    """
    ids: Set[str] = set()
    poc: Dict[str, Dict[str, Any]] = {}
    for f in nuclei_findings or []:
        if not isinstance(f, dict):
            continue
        found: Set[str] = set()
        for c in (f.get("cve_ids") or []):
            if c:
                found.add(str(c).upper())
        tid = str(f.get("template_id") or "")
        if _CVE_RE.fullmatch(tid):
            found.add(tid.upper())
        for cid in found:
            ids.add(cid)
            poc.setdefault(cid, {
                "confirmed_by": "nuclei",
                "template_id": f.get("template_id") or "",
                "matched_at": f.get("url") or f.get("matched_at") or "",
                "curl": (f.get("curl-command") or f.get("curl_command") or "")[:400],
            })
    return ids, poc


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

class CVEVerifier:
    """
    Confirms tentative CVE findings. ``nuclei_wrapper`` is any object exposing
    ``is_available()`` and ``scan(target, ids=..., timeout=..., profile=...)``
    returning a list of nuclei findings; inject a fake in tests.
    """

    def __init__(self, nuclei_wrapper: Any = None, active: bool = True,
                 timeout: int = 180, max_active_ids: int = 30,
                 profile: str = "normal") -> None:
        self.nuclei = nuclei_wrapper
        self.active = active
        self.timeout = timeout
        self.max_active_ids = max(1, max_active_ids)
        self.profile = profile

    def verify(self, cve_findings: List[Dict[str, Any]], target: str,
               nuclei_findings: Optional[List[Dict[str, Any]]] = None
               ) -> Dict[str, Any]:
        """
        Mark confirmed findings in place and return a summary dict:
        {"confirmed": [findings], "confirmed_ids": [...], "count": n}.
        """
        confirmed, poc = collect_confirmed_ids(nuclei_findings)

        # Bekleyenleri KRİTİK-ÖNCELİKLİ sırala (severity > yenilik): aktif
        # doğrulama tavanı (max_active_ids) en önemli CVE'leri seçsin —
        # kapsam değil, yalnızca sıra değişir.
        pending_findings = [
            f for f in cve_findings
            if _cve_of(f) and _cve_of(f) not in confirmed
            and _CVE_RE.fullmatch(_cve_of(f))
        ]
        pending_findings.sort(
            key=lambda f: (_sev_rank(f.get("severity")), _cve_year(_cve_of(f))),
            reverse=True)
        pending_ids: List[str] = []
        _seen_pending: Set[str] = set()
        for f in pending_findings:
            cid = _cve_of(f)
            if cid not in _seen_pending:
                _seen_pending.add(cid)
                pending_ids.append(cid)

        if self.active and self.nuclei is not None and pending_ids:
            if self._nuclei_available():
                ids = pending_ids[:self.max_active_ids]
                _logger.info("[CVE-verify] aktif nuclei doğrulama: %d id", len(ids))
                try:
                    active_findings = self.nuclei.scan(
                        target, ids=",".join(ids),
                        timeout=self.timeout, profile=self.profile)
                except Exception as exc:
                    _logger.debug("[CVE-verify] aktif nuclei hata: %r", exc)
                    active_findings = []
                a_ids, a_poc = collect_confirmed_ids(active_findings)
                confirmed |= a_ids
                poc.update(a_poc)

        confirmed_findings: List[Dict[str, Any]] = []
        for f in cve_findings:
            cid = _cve_of(f)
            if cid and cid in confirmed:
                f["confidence"] = "confirmed"
                f["verified"] = True
                ev = f.setdefault("evidence", {})
                ev["confirmed"] = True
                if cid in poc:
                    ev["verification"] = poc[cid]
                else:
                    ev["verification"] = {"confirmed_by": "nuclei"}
                # Exploit recommendation derived from the CVE summary.
                vt = map_cve_to_vuln_type(f.get("detail", "") + " " + ev.get("note", ""))
                if vt:
                    f["exploit_hint"] = vt
                confirmed_findings.append(f)

        _logger.info("[CVE-verify] %d/%d CVE confirmed",
                     len(confirmed_findings), len(cve_findings))
        return {
            "confirmed": confirmed_findings,
            "confirmed_ids": sorted(confirmed),
            "count": len(confirmed_findings),
        }

    def _nuclei_available(self) -> bool:
        checker = getattr(self.nuclei, "is_available", None)
        if callable(checker):
            try:
                return bool(checker())
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.cve_verifier._nuclei_available", _swallowed)
                return False
        return True


__all__ = [
    "CVEVerifier", "collect_confirmed_ids", "map_cve_to_vuln_type",
]
