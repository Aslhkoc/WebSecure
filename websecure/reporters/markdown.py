from __future__ import annotations

import json
import logging
from typing import Dict, List
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from websecure.core import reporting as _rep
from websecure.reporters import normalize_severity, severity_rank

# Logger
logger = logging.getLogger(__name__)

_SEV_ICON: dict = {
    "Critical": "🔴",
    "High":     "🟠",
    "Medium":   "🟡",
    "Low":      "🟢",
    "Info":     "ℹ️",
    "Informational": "ℹ️",
}


def _sev_with_icon(s: str | None) -> str:
    """Return 'Critical 🔴' style label."""
    norm = normalize_severity(s)
    icon = _SEV_ICON.get(norm, "")
    return f"{norm} {icon}".strip()


def render_risk_matrix(findings: List[Dict]) -> str:
    """Render a markdown remediation priority matrix from a list of finding dicts."""
    if not findings:
        return ""

    _REMEDIATION_DB = {
        "sql injection": ("Parameterized queries / prepared statements", "Low"),
        "sqli": ("Parameterized queries / prepared statements", "Low"),
        "ssti": ("Disable user-controlled template evaluation; use static templates", "Medium"),
        "template injection": ("Disable user-controlled template evaluation; use static templates", "Medium"),
        "command injection": ("Avoid shell calls; use subprocess list args", "Low"),
        "cmdi": ("Avoid shell calls; use subprocess list args", "Low"),
        "xss": ("Output-encode user data; enforce strict CSP header", "Medium"),
        "ssrf": ("Allowlist outbound destinations; block internal metadata endpoints", "Medium"),
        "xxe": ("Disable external entity processing in XML parser", "Low"),
        "jwt": ("Use RS256/ES256; validate aud/iss/exp claims", "Medium"),
        "idor": ("Enforce server-side authorization on every resource", "Medium"),
        "csrf": ("SameSite=Strict cookies + CSRF tokens on state-changing requests", "Low"),
        "open redirect": ("Allowlist redirect destinations", "Low"),
        "security header": ("Set HSTS, X-Content-Type-Options, X-Frame-Options, CSP", "Low"),
        "prototype pollution": ("Freeze Object.prototype; null-prototype objects for merges", "Medium"),
        "file upload": ("Validate MIME server-side; store outside web root; rename files", "Medium"),
        "mass assignment": ("Explicit field allow-lists; reject unexpected params", "Low"),
        "nosql": ("Use typed query builders; never interpolate input into queries", "Low"),
        "request smuggling": ("Normalize HTTP/1.1 headers; prefer HTTP/2 end-to-end", "High"),
        "tls": ("Upgrade to TLS 1.2+; disable weak protocols; renew certificates", "Low"),
    }

    type_map: Dict[str, dict] = {}
    for f in findings:
        t = str(f.get("type") or "Unknown")
        entry = type_map.setdefault(t, {"count": 0, "max_sev": 0, "sev_label": "Info", "advice": "", "effort": "Medium"})
        entry["count"] += 1
        sev_rank = severity_rank(f.get("severity"))  # tek kaynak (normalize+rank)
        if sev_rank > entry["max_sev"]:
            entry["max_sev"] = sev_rank
            entry["sev_label"] = normalize_severity(f.get("severity"))
        if not entry["advice"]:
            tl = t.lower()
            for kw, (adv, eff) in _REMEDIATION_DB.items():
                if kw in tl:
                    entry["advice"] = adv
                    entry["effort"] = eff
                    break
            if not entry["advice"]:
                entry["advice"] = "Review and remediate per OWASP guidance"

    # Bilgilendirici/pozitif/tanı girdilerini ELE — bunlar zafiyet değil, "düzeltme"
    # matrisine girmemeli (HTML dashboard ile aynı mantık: Certificate Valid'i
    # "yenile", WAF Detected'ı "OWASP'a bak" demek saçma; rapor alıcısı yanılır).
    _NON_REMEDIABLE_TYPES = (
        "certificate valid", "valid certificate", "cert valid", "geçerli sertifika",
        "waf detected", "waf:", "waf generic", "waf davran", "waf bypass",
        "waf tespit", "not blocking", "bloklamıyor",
        "origin ip bulunamad", "arkasında", "arkasinda", "origin bulunamad",
        "tech profile", "tech_profile", "teknoloji tespit", "technology detected",
        "fingerprint",
    )

    def _excluded(_vtype: str, _sev_label: str) -> bool:
        tl = (_vtype or "").lower()
        if any(p in tl for p in _NON_REMEDIABLE_TYPES):
            return True
        return str(_sev_label or "").strip().lower() in ("info", "informational", "bilgi")

    rows = sorted(
        ((t, i) for t, i in type_map.items() if not _excluded(t, i.get("sev_label", "Info"))),
        key=lambda x: (-x[1]["max_sev"], -x[1]["count"]),
    )

    lines = ["", "## Remediation Priority Matrix", ""]
    if not rows:
        _obs = sum(1 for t, i in type_map.items() if _excluded(t, i.get("sev_label", "Info")))
        lines.append("> Düzeltilecek (Low ve üzeri) onaylı zafiyet bulunamadı."
                     + (f" {_obs} bilgilendirici gözlem (WAF/sertifika/teknoloji) "
                        "zafiyet değildir, tam bulgu tablosunda listelenir." if _obs else ""))
        return "\n".join(lines)
    lines += ["| # | Vulnerability Type | Max Severity | Count | Recommended Fix | Fix Effort |",
              "|:-:|---|:-:|:-:|---|:-:|"]
    for i, (vtype, info) in enumerate(rows[:20], 1):
        lines.append(
            f"| {i} | {_esc_md(vtype)} | {_esc_md(info['sev_label'])} | {info['count']} | {_esc_md(info['advice'])} | {_esc_md(info['effort'])} |"
        )
    return "\n".join(lines)

def _esc_md(s: str) -> str:
    """Escape pipe/backtick/asterisk characters that break Markdown tables."""
    return (str(s) or "").replace("|", "\\|").replace("`", "\\`").replace("*", "\\*")


# --- Main Render Function ---

def render(results: Dict) -> str:
    """
    Renders the comprehensive Markdown report.
    Replaces logic previously in core/reporting.py
    """
    # Prep — SAYIM BİRLİĞİ: summary.json / report.html / SARIF / JUnit ile AYNI kanonik
    # bulgu kümesi. Eskiden yerel _coerce_final+_dedupe_findings kullanıp
    # _is_countable_finding filtresini ATLIYORDU → markdown raporu recon-çöpünü
    # (nmap port / discovery / subdomain / passive) sayıp diğer formatlarla çelişiyordu.
    items = list(_rep._canonical_report_findings(results))
    items.sort(key=lambda i: (-severity_rank(i.get("severity")), -(i.get("score") or 0), str(i.get("type") or ""), str(i.get("url") or "")))

    meta = (results.get("meta") if isinstance(results, dict) else {})
    if isinstance(meta, list): meta = next((x for x in meta if isinstance(x, dict)), {})
    target = (meta.get("target") if isinstance(meta, dict) else "") or ""
    when = _rep._now_iso()

    # Counts
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for i in items:
        counts[normalize_severity(i.get("severity"))] = counts.get(normalize_severity(i.get("severity")), 0) + 1

    lines = []
    lines.append("# WebSec Report")
    lines.append("")
    if target:
        lines.append(f"**Target:** `{_esc_md(target)}`  •  **Date:** `{when}`")
    lines.append("")

    # Summary Table
    lines.append("## Summary")
    lines.append("| Severity | Count |")
    lines.append("|-|-:|")
    for k in ("Critical", "High", "Medium", "Low", "Info"):
        icon = _SEV_ICON.get(k, "")
        lines.append(f"| {icon} {k} | {counts[k]} |")

    # Remediation Priority Matrix
    risk_matrix = render_risk_matrix(items)
    if risk_matrix:
        lines.append(risk_matrix)

    # Findings List
    lines.append("")
    lines.append("## Findings")
    lines.append("| # | Severity | Type | Target URL | Parameter | Confidence |")
    lines.append("|:-:|:-:|---|---|---|:-:|")
    for idx, i in enumerate(items, 1):
        sev = _sev_with_icon(i.get("severity"))
        vtype = _esc_md(i.get("type") or "Finding")
        # Show original (clean) target URL — strip injected payload if present
        url = _esc_md(i.get("url") or "")
        param = _esc_md(i.get("param") or i.get("parameter") or "")
        conf = _esc_md(i.get("confidence") or "—")
        lines.append(f"| {idx} | {sev} | {vtype} | {url} | {param} | {conf} |")

    # Details
    lines.append("")
    lines.append("## Details")
    for idx, it in enumerate(items, 1):
        lines.append("")
        t = it.get("type") or "GEN"
        sev = _sev_with_icon(it.get("severity"))
        lines.append(f"### {idx}. {t}")
        lines.append("")

        # Severity + confidence on one line
        conf = it.get("confidence") or "—"
        verified = it.get("verified") or it.get("oast_verified") or False
        verified_mark = " ✅ Doğrulandı" if verified else " ⚠️ Doğrulanmadı"
        lines.append(f"- **Severity**: {sev}  |  **Confidence**: `{conf}`{verified_mark}")

        # Target URL — original clean URL
        target_url = it.get("url") or ""
        lines.append(f"- **Target URL**: `{target_url}`")

        # Test URL — only show if payload was injected and URL changed
        payload = it.get("payload") or ""
        param = it.get("param") or it.get("parameter") or ""
        if payload and param and target_url:
            try:
                _p = urlparse(target_url)
                _params = dict(parse_qsl(_p.query))
                _params[param] = payload
                test_url = urlunparse(_p._replace(query=urlencode(_params)))
                if test_url != target_url:
                    lines.append(f"- **Test URL** *(payload enjekte edildi)*: `{test_url[:300]}`")
            except Exception as _fix_e:
                logger.debug(f"[reporters.markdown] {type(_fix_e).__name__}: {_fix_e!r}")

        lines.append(f"- **Parameter**: `{param}`")
        if payload:
            short_payload = payload[:200] + ("…" if len(payload) > 200 else "")
            lines.append(f"- **Payload**: `{short_payload}`")

        # Detection method + CVSS
        dm = it.get("detection_method") or it.get("method") or ""
        if dm:
            lines.append(f"- **Detection Method**: `{dm}`")
        cvss = it.get("cvss_score")
        if cvss:
            lines.append(f"- **CVSS Score**: `{cvss}`")

        if it.get("payloads"):
            lines.append(f"- **Payload Count**: `{len(it.get('payloads'))} adet`")

        # Remediation hint
        remediation = it.get("remediation") or ""
        if remediation:
            lines.append(f"- **Remediation**: {remediation}")

        # Evidence
        ev = it.get("evidence")
        if isinstance(ev, dict) and ev:
            lines.append("")
            lines.append("<details><summary>📋 Kanıtlar (Forensics)</summary>")
            lines.append("")
            lines.append("```json")
            ev_str = json.dumps(ev, indent=2, ensure_ascii=False)
            lines.append(ev_str[:2000] + ("…" if len(ev_str) > 2000 else ""))
            lines.append("```")
            lines.append("</details>")
        elif isinstance(ev, str) and ev:
            lines.append(f"- **Evidence**: {ev[:500]}")

    # --- Ek bölümler: core.reporting'de tanımlı ama eskiden HİÇ bağlanmamış
    # render'lar (Exploit Playbook / Taranan Alanlar / Atlanan Görevler). Kodu
    # burada tekrar yazmak yerine kaynak fonksiyonları çağır (tek-kaynak). ---
    try:
        _meta = results.get("meta")
        _meta_list = _meta if isinstance(_meta, list) else ([_meta] if isinstance(_meta, dict) else [])
        for _sec in (_rep._render_exploit_playbook(items), _rep._render_scanned_areas(results),
                     _rep._render_skipped_summary(_meta_list)):
            if _sec and _sec.strip():
                lines.append("")
                lines.append(_sec)
    except Exception as _sec_e:
        logger.debug(f"[reporters.markdown] ek bölüm render hatası: {_sec_e!r}")

    # Ports
    lines.append("")
    lines.append(_rep._render_ports(results))

    # SSL
    lines.append("")
    lines.append(_rep._render_ssl_table(results))

    return "\n".join(lines)
