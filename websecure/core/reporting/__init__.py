"""WebSecure raporlama paketi (bulgu kovaları + rapor üretimi).

O3 (2026-12) ile tek 3.9K satırlık reporting.py alt modüllere bölündü; bu dosya
yalnız dış API'yi yeniden dışa aktarır (from websecure.core.reporting import X aynen
çalışır). Alt modüller (bağımlılık sırası):

  _state       Süreç-geneli durum: kovalar (_buckets/_lock), global sonuçlar, sayaçlar, logger ve yardımcılar.
  _findings    Bulgu modeli yardımcıları: severity normalizasyonu/sıralama, dedup/birleştirme, sayılabilirlik, CVSS/CWE zenginleştirme, kova filtreleri.
  _ingest      Bulgu alımı: add_result (normalize/redact/hoist/learn), reset, oturum/payload metrikleri, kanıt artefaktı.
  _gates       Doğrulama ve kapılar: verify_and_score, davranışsal WAF uzlaştırma, CI fail kuralları.
  _formats     Çıktı biçimleri: JSON/SARIF/JUnit, kanıt (proof) ve evidence bundle, özet, grafikler.
  _markdown    Markdown rapor parçaları: port/TLS tabloları, taranan alanlar, exploit playbook, E-faz raporu.
  _compliance  ADIM 13 raporlama: OWASP Top 10 eşleme, compliance, trend analizi, remediation rehberi, PDF.
  _pipeline    Rapor hattı: finalize_reports, perform_reporting, flush ve entegrasyon gönderimi.
"""
from __future__ import annotations

from websecure.core.reporting._state import (
    _GLOBAL_LOCK,
    _GLOBAL_RESULTS,
    get_global_results,
    ASSETS_DIR,
    BANNER_FILE,
    _lock,
    _buckets,
    _logger,
    _ENFORCE_REDACT,
    _now_iso,
    configure_logging,
    log_info,
    log_warn,
    log_err,
    _counters,
    counters_inc,
    counters_add_bytes,
    counters_snapshot,
    get_counters,
)
from websecure.core.reporting._findings import (
    RULES_REGISTRY,
    rule_for,
    MAX_POC_LEN,
    _norm_sev_tr,
    _sev_rank,
    _coerce_final,
    _dedupe_findings,
    _merge_finding_into,
    _is_countable_finding,
    _canonical_report_findings,
    _norm_sev_en,
    enrich_cvss_cwe,
    summarize_by_severity,
    _NON_FINDING_BUCKETS,
    _iter_findings,
)
from websecure.core.reporting._ingest import (
    add_session,
    note_payload_usage,
    export_payload_metrics,
    reset,
    _attach_runtime_telemetry,
    _hoist_injection_evidence,
    add_result,
    _console_alert,
    get_results,
    get_bucket_results,
)
from websecure.core.reporting._gates import (
    should_fail_ci,
    verify_and_score,
    reconcile_behavioral_waf,
)
from websecure.core.reporting._formats import (
    build_proofs,
    build_summary,
    to_sarif,
    to_junit,
    export_sarif,
)
from websecure.core.reporting._markdown import (
    _render_ports,
    _render_ssl_table,
    render_markdown_report,
    finalize_addendum,
    _render_scanned_areas,
    _render_exploit_playbook,
    render_e_phase_markdown_report,
    _render_skipped_summary,
)
from websecure.core.reporting._compliance import (
    OWASPTop10Mapper,
    ComplianceReportBuilder,
    VulnerabilityTrendAnalyzer,
    RemediationGuideGenerator,
    PDFReportBuilder,
    html_esc,
)
from websecure.core.reporting._pipeline import (
    finalize_reports,
    perform_reporting,
    flush,
)
# Geri uyum: dışarıdan reporting üzerinden alınan, başka modülde tanımlı adlar
from websecure.core.redaction import redact_sensitive
from websecure.core.live_monitor import get_live_monitor
from websecure.core.cvss import score_findings
from websecure.reporters.html_dashboard import render_html_dashboard

__all__ = [
    '_GLOBAL_LOCK',
    '_GLOBAL_RESULTS',
    'get_global_results',
    'ASSETS_DIR',
    'BANNER_FILE',
    '_lock',
    '_buckets',
    '_logger',
    '_ENFORCE_REDACT',
    '_now_iso',
    'configure_logging',
    'log_info',
    'log_warn',
    'log_err',
    '_counters',
    'counters_inc',
    'counters_add_bytes',
    'counters_snapshot',
    'get_counters',
    'RULES_REGISTRY',
    'rule_for',
    'MAX_POC_LEN',
    '_norm_sev_tr',
    '_sev_rank',
    '_coerce_final',
    '_dedupe_findings',
    '_merge_finding_into',
    '_is_countable_finding',
    '_canonical_report_findings',
    '_norm_sev_en',
    'enrich_cvss_cwe',
    'summarize_by_severity',
    '_NON_FINDING_BUCKETS',
    '_iter_findings',
    'add_session',
    'note_payload_usage',
    'export_payload_metrics',
    'reset',
    '_attach_runtime_telemetry',
    '_hoist_injection_evidence',
    'add_result',
    '_console_alert',
    'get_results',
    'get_bucket_results',
    'should_fail_ci',
    'verify_and_score',
    'reconcile_behavioral_waf',
    'build_proofs',
    'build_summary',
    'to_sarif',
    'to_junit',
    'export_sarif',
    '_render_ports',
    '_render_ssl_table',
    'render_markdown_report',
    'finalize_addendum',
    '_render_scanned_areas',
    '_render_exploit_playbook',
    'render_e_phase_markdown_report',
    '_render_skipped_summary',
    'OWASPTop10Mapper',
    'ComplianceReportBuilder',
    'VulnerabilityTrendAnalyzer',
    'RemediationGuideGenerator',
    'PDFReportBuilder',
    'html_esc',
    'finalize_reports',
    'perform_reporting',
    'flush',
    'redact_sensitive',
    'get_live_monitor',
    'score_findings',
    'render_html_dashboard',
]
