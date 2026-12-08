"""render_html_dashboard orkestratoru: bolumleri sirayla cagirir, sablonu doldurur.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

import json
from websecure.reporters.html_dashboard._context import (
    _collect_findings,
    _prepare_meta,
    _resolve_discovery,
)
from websecure.reporters.html_dashboard._recon import (
    _build_endpoints_html,
    _build_files_html,
    _build_httpx_html,
    _build_js_files_html,
    _build_subdomain_html,
)
from websecure.reporters.html_dashboard._remediation import (
    _build_charts_html,
    _build_manual_verification_html,
    _build_priority_matrix,
    _build_remediation_html,
)
from websecure.reporters.html_dashboard._infra import (
    _build_ports_html,
    _build_ssl_html,
    _build_waf_badge,
)
from websecure.reporters.html_dashboard._traffic import (
    _build_traffic_html,
)
from websecure.reporters.html_dashboard._activity import (
    _build_phase_errors_html,
    _render_attack_attempts,
)
from websecure.reporters.html_dashboard._page import (
    _render_page,
    _serialize_findings,
)


def render_html_dashboard(results: dict) -> str:
    """
    Generates a modern, dark-mode, single-file HTML dashboard from the scan results.
    """
    _is_countable, meta, scan_date, target = _prepare_meta(results)
    findings, stats, total_issues = _collect_findings(results, _is_countable, target)
    target_ip = _resolve_discovery(results, meta)
    js_files_html = _build_js_files_html(results)
    httpx_html = _build_httpx_html(results)
    katana_html = _build_endpoints_html(results)
    files_html = _build_files_html(results)
    _EFFORT_COLOR, _matrix_items, priority_rows, type_map = _build_priority_matrix(findings)
    charts_html = _build_charts_html(stats, total_issues, type_map)
    remediation_html = _build_remediation_html(
        _EFFORT_COLOR,
        _matrix_items,
        priority_rows,
        type_map,
    ) + _build_manual_verification_html(findings)
    _data_size_kb, findings_json = _serialize_findings(findings)
    nmap_data, ports_html = _build_ports_html(results, findings)
    waf_badge_color, waf_label = _build_waf_badge(results)
    traffic_html = _build_traffic_html(results, findings, waf_badge_color, waf_label)
    subdomain_html = _build_subdomain_html(results)
    # --- Attack-attempt log (denenen payloadlar + yanıtlar, collapsed) ---
    attempts_html = _render_attack_attempts(results)
    ssl_html = _build_ssl_html(results, nmap_data)
    phase_errors_html = _build_phase_errors_html(results)
    # --- Sessions Data Prep ---
    sessions = results.get("sessions") or []
    sessions_json = json.dumps(sessions, default=str).replace("<", "\\u003c").replace(">", "\\u003e")
    return _render_page(
        scan_date=scan_date,
        target=target,
        stats=stats,
        total_issues=total_issues,
        target_ip=target_ip,
        js_files_html=js_files_html,
        httpx_html=httpx_html,
        katana_html=katana_html,
        files_html=files_html,
        charts_html=charts_html,
        remediation_html=remediation_html,
        _data_size_kb=_data_size_kb,
        findings_json=findings_json,
        ports_html=ports_html,
        traffic_html=traffic_html,
        subdomain_html=subdomain_html,
        attempts_html=attempts_html,
        ssl_html=ssl_html,
        phase_errors_html=phase_errors_html,
        sessions=sessions,
        sessions_json=sessions_json,
    )
