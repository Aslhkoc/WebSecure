"""Rapor hattı: finalize_reports, perform_reporting, flush ve entegrasyon gönderimi.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import json
import os
import pathlib
from pathlib import Path
from typing import Dict
from typing import List
from urllib.parse import urlparse
from websecure.reporters.html_dashboard import render_html_dashboard
from websecure.core.reporting._state import (
    ASSETS_DIR,
    BANNER_FILE,
    _logger,
    _safe_host_for_filename,
    log_err,
    log_info,
    log_warn,
)
from websecure.core.reporting._findings import (
    _coerce_final,
    _diff_findings,
    _severity_rank,
    enrich_cvss_cwe,
)
from websecure.core.reporting._ingest import (
    _attach_runtime_telemetry,
    export_payload_metrics,
    get_results,
)
from websecure.core.reporting._gates import (
    _apply_ci_gates,
    reconcile_behavioral_waf,
    should_fail_ci,
)
from websecure.core.reporting._formats import (
    _generate_charts,
    _json_dump,
    _write,
    _write_evidence_bundle,
    _write_text,
    build_proofs,
    build_summary,
    to_junit,
    to_sarif,
)
from websecure.core.reporting._markdown import (
    _e_autofill,
    finalize_addendum,
    render_e_phase_markdown_report,
    render_markdown_report,
)
from websecure.core.reporting._compliance import (
    ComplianceReportBuilder,
    OWASPTop10Mapper,
    PDFReportBuilder,
    RemediationGuideGenerator,
    VulnerabilityTrendAnalyzer,
    _render_compliance_document,
    _resolve_compliance_frameworks,
)


def finalize_reports(ctx: dict, cfg: dict) -> dict:
    """
    2.4/2.5 uyumlu finalize:
      - reporting.output_dir + formats dikkate alınır
      - JSON/MD/HTML/SARIF üretir (mevcut render fonksiyonlarını kullanır)
      - CI eşiği uygular ve 'ci.exit_on_violation' True ise SystemExit(1) fırlatır
    """
    rep_cfg = (cfg.get("reporting") or {}) if isinstance(cfg, dict) else {}
    
    # [Fix] Resolve raw output dir to Project Root to avoid split output/ folders
    raw_out = rep_cfg.get("output_dir") or cfg.get("output_dir") or "output"
    
    # Robustly find Project Root (parent of 'websecure' package)
    try:
        current_file = pathlib.Path(__file__).resolve()
        # If we are in websecure/core/reporting.py, root is 2 levels up from 'websecure'
        # Structure: ProjectRoot/websecure/core/reporting.py
        # Parents: [0]core, [1]websecure, [2]ProjectRoot
        if "websecure" in current_file.parts:
            # Find the index of 'websecure' and go one up
            idx = len(current_file.parts) - 1 - current_file.parts[::-1].index("websecure")
            root_dir = str(pathlib.Path(*current_file.parts[:idx]))
        else:
            # Fallback for weird installs
            root_dir = os.getcwd()

        if os.path.isabs(raw_out):
            out_dir = raw_out
        else:
            out_dir = os.path.join(root_dir, raw_out)
    except (OSError, ValueError, AttributeError) as exc:
        log_warn(f"[reporting] Output dir resolution failed, falling back to relative CWD: {exc!r}")
        out_dir = raw_out # Fallback to relative CWD


    results = {}
    if isinstance(ctx, dict):
        r = ctx.get("results")
        if isinstance(r, dict):
            results = dict(r)
        elif isinstance(r, list):
            results = {"final": r}
        meta = ctx.get("meta") or {}
        if meta:
            results["meta"] = meta
        if "metrics" in ctx and isinstance(ctx["metrics"], dict):
            results["metrics"] = dict(ctx["metrics"])

    # _buckets'tan eksik bucket'ları results'a ekle (add_result() ile yazılanlar)
    try:
        buckets = get_results()
        for bkey, bval in buckets.items():
            if bval and bkey not in results:
                results[bkey] = bval
            elif bval and isinstance(results.get(bkey), list):
                # Var olan listeyi _buckets ile birleştir (tekrar olmadan)
                # Content-based fingerprint — id() compares object identity, not content
                def _fp(x):
                    try:
                        return json.dumps(x, sort_keys=True, default=str)
                    except Exception:
                        return str(x)
                existing = {_fp(x) for x in results[bkey]}
                results[bkey] = results[bkey] + [x for x in bval if _fp(x) not in existing]
    except Exception as _be:
        log_warn(f"[reporting] _buckets merge atlandı: {_be!r}")

    # [Fix] Ensure 'nmap' key is populated for HTML dashboard BEFORE reporting
    # Check if we have port data in known keys
    if "nmap" not in results:
         results["nmap"] = results.get("port_scan") or results.get("ports") or []
         # Normalize to list of dicts if needed
         if isinstance(results["nmap"], dict) and "open_ports" in results["nmap"]:
              results["nmap"] = results["nmap"]["open_ports"]

    # [WS3] BANNER: Show exact report path to user
    try:
        os.makedirs(out_dir, exist_ok=True)
        abs_p = os.path.abspath(out_dir)
        html_p = os.path.join(abs_p, "report.html")
        print("\n" + "#"*70)
        print(" RAPOR OLUŞTURULUYOR / REPORT GENERATION")
        print("#"*70)
        print(f" [+] Dizin: {abs_p}")
        print(f" [+] Dosya: {html_p}")
        print("#"*70 + "\n")
    except Exception as e:
        print(f"[!] Rapor dizini oluşturma hatası: {e}")


    # [Fix] Ensure 'tls' key is populated from 'ssl' or certificate data
    if "tls" not in results:
         results["tls"] = results.get("ssl") or {}

    # [Fix-1] Davranışsal WAF mutabakatı — imza dedektörü tarama başında WAF'ı
    # kaçırmış olabilir; biriken 403-ban oranı yüksekse waf kovasını düzelt.
    # TÜM rapor formatlarından önce çalışmalı (HTML/MD/SARIF aynı results'tan okur).
    try:
        reconcile_behavioral_waf(results)
    except Exception as _waf_rec_exc:
        log_warn(f"[reporting] behavioral WAF reconcile skipped: {_waf_rec_exc!r}")

    # Attack-attempt telemetry → results (per-input "denenen payloadlar" log)
    _attach_runtime_telemetry(results)

    # Ensure output dir exists
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    # 1. Generate Charts
    try:
        charts = _generate_charts(results, out_dir)
        results["charts"] = charts
    except Exception as e:
        log_warn(f"Chart generation failed: {e}")

    # 2. Generate HTML Report
    out = {"written": {}, "final_results": results}
    try:
        # render_html_dashboard defined in this module via merged html_dashboard
        # [Fix] Force HTML generation even if config is vague
        html_content = render_html_dashboard(results)
        
        # Ensure 'html' format is respected if explicitly disabled, but default to True
        should_gen = True
        rep_formats = rep_cfg.get("formats")
        if isinstance(rep_formats, list) and "html" not in rep_formats:
             should_gen = False
             
        report_path = os.path.join(out_dir, "report.html")  # define before conditional
        if should_gen:
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            print(f"\n\033[92m[+] HTML Report Generated: {report_path}\033[0m")
            print("\033[90m    (Contains detailed findings, evidence, Nmap results, SSL info)\033[0m")
            # Add to written artifacts
            out["written"]["html"] = report_path
    except Exception as e:
        log_err(f"HTML Report generation failed: {e}")

    # [Phase 7] PDF Report Generation
    try:
        rep_formats = rep_cfg.get("formats", ["html"])
        if "pdf" in rep_formats or rep_cfg.get("pdf", {}).get("enabled", False):
            pdf_path = os.path.join(out_dir, "report.pdf")
            _pdf_ok = False
            try:
                from websecure.reporters.pdf import PDFReporter
                reporter = PDFReporter()
                _pdf_ok = reporter.generate(results, cfg, pdf_path)
            except Exception as _pdf_exc:  # ImportError dahil tüm hatalar -> fallback
                log_warn(f"[reporting] PDFReporter unavailable ({_pdf_exc!r}), falling back to PDFReportBuilder")
            if not _pdf_ok:
                # Fallback: PDFReportBuilder (inline WeasyPrint/reportlab/HTML)
                try:
                    findings_for_pdf = _coerce_final(results)
                    owasp_m = results.get("owasp_mapping") if isinstance(results, dict) else None
                    compliance_r = results.get("compliance_report") if isinstance(results, dict) else None
                    _pdf_builder = PDFReportBuilder()
                    actual_path = _pdf_builder.build(findings_for_pdf, pdf_path, owasp_m, compliance_r)
                    _pdf_ok = bool(actual_path)
                    pdf_path = actual_path or pdf_path
                except Exception as _fb_exc:
                    log_warn(f"[reporting] PDFReportBuilder fallback failed: {_fb_exc!r}")
            if _pdf_ok:
                out["written"]["pdf"] = pdf_path
                print(f"\n\033[92m[+] PDF Report Generated: {pdf_path}\033[0m")
    except Exception as e:
        log_warn(f"PDF report generation failed: {e}")

    # [Addendum] Ek rapor: auth-kapsam deltası + public-surface + egress sağlık özeti.
    # Ana rapora ek olarak output/report_addendum.{md,json} üretir (hiçbir ana
    # formatı etkilemez; hata halinde sessizce atlanır).
    try:
        _add = finalize_addendum(results, cfg)
        if isinstance(_add, dict):
            out.setdefault("written", {}).update(_add.get("written", {}))
    except Exception as _add_exc:
        log_warn(f"[reporting] addendum üretimi atlandı: {_add_exc!r}")

    # [CI/Quality Gate]
    ci_cfg = (cfg.get("ci") or {}) if isinstance(cfg, dict) else {}
    exit_on = bool(ci_cfg.get("exit_on_violation", False))
    fail_on_sev = ci_cfg.get("fail_on", [])
    
    fail = False
    if fail_on_sev and results:
         try:
            fail = should_fail_ci(cfg, results)
         except Exception as exc:
            log_warn(f"[reporting] CI gate evaluation failed: {exc!r}")
            fail = False

    if exit_on and fail:
        raise SystemExit(1)

    return out.get("written", out) if isinstance(out, dict) else {"output_dir": out_dir}
def perform_reporting(session, cfg: Dict, results: Dict, **_kw) -> Dict:
    """Top-level reporting: write JSON, MD/HTML/SARIF/JUnit, charts, proofs, summary."""
    # Output directory & formats
    rep_cfg = (cfg.get("reporting") or {}) if isinstance(cfg, dict) else {}
    out_dir = (rep_cfg.get("output_dir") or "output")
    fmts: List[str] = rep_cfg.get("formats") or ["md", "html"]
    written: Dict[str, str] = {}
    os.makedirs(out_dir, exist_ok=True)

    # Attack-attempt telemetry → results (per-input "denenen payloadlar" log),
    # before any format is rendered/serialised so JSON/MD/HTML all see it.
    _attach_runtime_telemetry(results)

    # JSON — results.json olarak yazılıyor (aşağıda), report.json alias
    # Çift yazımı önlemek için burada yalnızca path saklıyoruz
    written['json'] = os.path.join(out_dir, 'results.json')
    # Also persist HTTP metrics snapshot for CI/analysis
    try:
        from websecure.core.http import get_http_metrics
        metrics_payload = get_http_metrics()
        _json_dump(os.path.join(out_dir, 'metrics.json'), metrics_payload)
        written['metrics'] = os.path.join(out_dir, 'metrics.json')
    except (ImportError, AttributeError, OSError) as exc:
        _logger.debug(f"[Reporting] HTTP metrics yazılamadı: {exc!r}")

    # Attach payload metrics if not present
    if isinstance(results, dict) and "payload_metrics" not in results:
        results = dict(results)  # avoid in-place mutation from outside
        results["payload_metrics"] = export_payload_metrics()
    # CVSS/CWE Enrichment
    results = enrich_cvss_cwe(results, cfg)

    # [Fix-1] Davranışsal WAF mutabakatı — imza dedektörü tarama başında WAF'ı
    # kaçırdıysa (örn. ana sayfa o an 200 dönüp sonra istek seli 403'lendi) biriken
    # ban oranından WAF'ı yakala. MD/HTML/SARIF render'ından ÖNCE çalışmalı ki tüm
    # formatlar aynı (düzeltilmiş) waf kovasını görsün.
    try:
        reconcile_behavioral_waf(results)
    except Exception as _waf_rec_exc:
        log_warn(f"[reporting] behavioral WAF reconcile skipped: {_waf_rec_exc!r}")

    # ---- OWASP Top 10 Mapping + Compliance + Remediation ----
    try:
        items_for_owasp = _coerce_final(results)
        # Remediation enrichment (CWE + remediation text per finding)
        remediation_gen = RemediationGuideGenerator()
        enriched_items = remediation_gen.enrich_batch(items_for_owasp)
        if isinstance(results, dict) and enriched_items:
            results = dict(results)
            results["final"] = enriched_items

        # OWASP Top 10 mapping
        owasp_mapper = OWASPTop10Mapper()
        owasp_mapping = owasp_mapper.map(enriched_items)
        results["owasp_mapping"] = owasp_mapping

        # Compliance report (PCI-DSS, HIPAA, ISO 27001)
        # Profil 'scan.compliance_standards' belirttiyse (compliance profili:
        # ["PCI-DSS","HIPAA","ISO27001"]) yalnız o framework'ler raporlanır; aksi
        # halde tümü. Kısa adlar kanonik _COMPLIANCE_CONTROLS anahtarlarına çözülür.
        _scan_cfg = (cfg.get("scan") or {}) if isinstance(cfg, dict) else {}
        _frameworks = _resolve_compliance_frameworks(_scan_cfg.get("compliance_standards"))
        compliance_builder = ComplianceReportBuilder()
        compliance_report = compliance_builder.build(owasp_mapping, frameworks=_frameworks)
        results["compliance_report"] = compliance_report

        # Compliance profili açıkça istediyse insan-okunur AYRI rapor dosyası üret.
        # 'generate_compliance_report' bayrağı ComplianceProfile.apply'da set edilir;
        # böylece menüdeki "uyumluluk raporu üretilecek" vaadi gerçekten karşılanır.
        if _scan_cfg.get("generate_compliance_report"):
            try:
                _comp_md = _render_compliance_document(owasp_mapping, compliance_report, cfg)
                _comp_path = _write_text(
                    os.path.join(out_dir, "compliance_report.md"), _comp_md,
                )
                written["compliance"] = _comp_path
                print(f"\n\033[92m[+] Uyumluluk Raporu: {_comp_path}\033[0m")
            except Exception as _cw_exc:
                log_warn(f"[reporting] Uyumluluk rapor dosyası yazılamadı: {_cw_exc!r}")
    except Exception as _oc_exc:
        log_warn(f"[reporting] OWASP/Compliance/Remediation enrichment failed: {_oc_exc!r}")

    # Charts
    charts = _generate_charts(results or {}, out_dir)
    if charts and isinstance(results, dict):
        results = dict(results)
        results["charts"] = charts

    # E-phase enrichments
    if isinstance(results, dict) and isinstance(results.get("final"), list):
        results = dict(results)
        results["final"] = _e_autofill(results["final"])

    # --- Severity filtresi (profil 'filter.min_severity') ---
    # cicd/bug_bounty=high, compliance=medium "yalnız eşik üstü raporlanır" vaadini
    # GERÇEKTEN uygular. _coerce_final results['final']'i önce okuduğundan tüm
    # renderer'lar (HTML/PDF/MD/SARIF/summary) aynı filtrelenmiş listeyi alır.
    # GÜVENLİK: yalnız TANINAN severity'si eşiğin altında olan bulgular elenir;
    # severity'si bilinmeyen/etiketsiz bulgular KORUNUR (yanlış-etiket yüzünden
    # gerçek bir bulguyu asla gizleme). 'info' eşiği = filtre yok.
    try:
        _min_sev = ((cfg.get("filter") or {}).get("min_severity")
                    if isinstance(cfg, dict) else None)
        _known_sev = {"info", "informational", "low", "medium", "high", "critical"}
        if (_min_sev and str(_min_sev).lower() in _known_sev
                and isinstance(results, dict)
                and isinstance(results.get("final"), list)):
            _thr = _severity_rank(str(_min_sev))
            if _thr > 0:
                _kept, _dropped = [], 0
                for _it in results["final"]:
                    _sev = str((_it or {}).get("severity") or "").lower()
                    if _sev in _known_sev and _severity_rank(_sev) < _thr:
                        _dropped += 1
                        continue
                    _kept.append(_it)
                if _dropped:
                    results = dict(results)
                    results["final"] = _kept
                    results["_final_authoritative"] = True  # bucket fallback'i kapat
                    results["_severity_filtered"] = {
                        "min_severity": str(_min_sev),
                        "dropped": _dropped, "kept": len(_kept),
                    }
                    log_info(
                        "[reporting] Severity filtresi (min=%s): %d bulgu rapordan "
                        "düşürüldü, %d kaldı.", str(_min_sev), _dropped, len(_kept),
                    )
    except Exception as _sf_exc:
        log_warn(f"[reporting] Severity filtresi atlandı: {_sf_exc!r}")

    # Evidence bundle (optional side-car)
    _write_evidence_bundle(results, out_dir)

    # Base JSON (always)
    json_path = os.path.join(out_dir, "results.json")
    _json_dump(json_path, results)
    written["json"] = json_path

    # Markdown
    md = None
    if "md" in fmts:
        try:
            md = render_e_phase_markdown_report(results)
        except Exception as _md_exc:
            import traceback as _tb
            _logger.error(f"[Reporting] Markdown render hatası: {_md_exc!r}\n{_tb.format_exc()}")
            print(f"\n[!] RAPOR HATASI (Markdown): {_md_exc!r}")
            print(_tb.format_exc())
            md = f"# Rapor Hatası\n\n```\n{_tb.format_exc()}\n```"
        # Prepend banner image (copy asset to output/assets)
        out_assets = Path(out_dir) / "assets"
        out_assets.mkdir(parents=True, exist_ok=True)
        if BANNER_FILE:
            src_img = ASSETS_DIR / BANNER_FILE
            dst_img = out_assets / BANNER_FILE
            if src_img.exists():
                if (not dst_img.exists()) or (src_img.read_bytes() != dst_img.read_bytes()):
                    dst_img.write_bytes(src_img.read_bytes())
                md = f"![ZEMSEC](assets/{BANNER_FILE})" + md

        meta_node = (results.get("meta") if isinstance(results, dict) else {})
        if isinstance(meta_node, list):
            meta_node = next((x for x in meta_node if isinstance(x, dict)), {})
        meta_target = (meta_node.get("target") if isinstance(meta_node, dict) else "") or ""
        host = urlparse(str(meta_target)).hostname
        if not host:
            tls = results.get("tls_summary") or []
            if isinstance(tls, list) and tls and isinstance(tls[0], dict):
                host = tls[0].get("host")
        safe = _safe_host_for_filename("https://" + (host or "report"))
        report_path = os.path.join(out_dir, f"{safe}_report.md")
        _write(report_path, md)
        written["md"] = report_path

    # HTML (modern dashboard)
    if "html" in fmts:
        import importlib.util as _iul
        try:
            # render_html_dashboard is defined in this module (merged from html_dashboard)
            html = render_html_dashboard(results)
        except Exception as exc:
            log_warn(f"[reporting] HTML dashboard render failed, falling back to markdown: {exc!r}")
            # Fallback to legacy markdown conversion if module missing
            if md is None:
                mdtxt = render_markdown_report(results)
            else:
                mdtxt = md
            
            if _iul.find_spec("markdown") is not None:
                import markdown as _md
                html_body = _md.markdown(mdtxt, extensions=["tables", "fenced_code"])
            else:
                html_body = "<pre>" + (mdtxt.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")) + "</pre>"
            
            html = """<!doctype html><html><head><meta charset='utf-8'><title>WebSec Legacy Report</title><body>""" + html_body + "</body></html>"

        html_path = os.path.join(out_dir, "report.html")
        _write(html_path, html)
        written["html"] = html_path

    # SARIF
    if "sarif" in fmts:
        sarif_obj = to_sarif(results, tool_name="WebSecure")
        sarif_path = os.path.join(out_dir, "report.sarif.json")
        _json_dump(sarif_path, sarif_obj)
        written["sarif"] = sarif_path

    # JUnit
    if "junit" in fmts:
        suite_name = (rep_cfg.get("junit") or {}).get("suite_name") or "WebSecure"
        junit_xml = to_junit(results, suite_name=suite_name)
        junit_path = os.path.join(out_dir, "report.junit.xml")
        _write(junit_path, junit_xml)
        written["junit"] = junit_path

    # Delta (optional) + Vulnerability Trend Analysis
    delta_cfg = rep_cfg.get("delta") or {}
    if delta_cfg.get("enabled"):
        baseline = delta_cfg.get("baseline")
        base: Dict = {}
        if isinstance(baseline, str) and baseline and Path(baseline).exists():
            try_text = Path(baseline).read_text(encoding="utf-8")
            base = json.loads(try_text) if try_text else {}
        delta = _diff_findings(base, results)
        delta_path = os.path.join(out_dir, "delta.json")
        _json_dump(delta_path, delta)
        written["delta"] = delta_path

        # Vulnerability Trend Analysis (compare baseline vs current)
        try:
            trend_analyzer = VulnerabilityTrendAnalyzer()
            baseline_findings = _coerce_final(base)
            current_findings = _coerce_final(results)
            if baseline_findings and current_findings:
                trend = trend_analyzer.compare(baseline_findings, current_findings)
                results = dict(results)
                results["vulnerability_trend"] = trend
                _json_dump(os.path.join(out_dir, "trend.json"), trend)
                written["trend"] = os.path.join(out_dir, "trend.json")
        except Exception as _trend_exc:
            log_warn(f"[reporting] VulnerabilityTrendAnalyzer failed: {_trend_exc!r}")

    # Integrations & CI
    _send_integrations(cfg, results, out_dir)
    _apply_ci_gates(cfg, results, out_dir)

    # Proofs & summary
    proofs_idx = build_proofs(results, out_dir)
    summary = build_summary(results, proofs_idx)
    _json_dump(os.path.join(out_dir, "summary.json"), summary)
    written["summary"] = os.path.join(out_dir, "summary.json")

    out = dict(results)
    out["written"] = written
    out["summary"] = summary
    return out


# -------------------- Flush (auto-report) --------------------
def _try_load_config() -> Dict:
    # Öncelik: core.utils.load_config (varsa)
    from importlib.util import find_spec as _ilu_find_spec
    from importlib import import_module as _ilu_import_module

    if _ilu_find_spec("websecure.core.utils") is not None:
        mod = _ilu_import_module("websecure.core.utils")
        fn = getattr(mod, "load_config", None)
        if callable(fn):
            c = fn()
            if c:
                return c

    # İkinci tercih: config.json mevcutsa
    p = Path("config.json")
    if p.exists() and p.is_file():
        txt = p.read_text(encoding="utf-8", errors="ignore").strip()
        if txt.startswith("{") or txt.startswith("["):
            return json.loads(txt)

    # Son çare: minimal varsayılan
    return {"reporting": {"formats": ["md"], "output_dir": "output"}}


def flush(session=None, cfg: Dict | None = None, results: Dict | None = None) -> Dict:
    _cfg = cfg or _try_load_config()
    _results = results or get_results()
    out = perform_reporting(session, _cfg, _results)
    return out or {}


# perform_reporting_and_integration kaldırıldı — perform_reporting() direkt kullanılır


# -------------------- Integrations & CI --------------------
def _send_integrations(cfg: Dict, results: Dict, out_dir: str) -> None:
    integ = (cfg.get("integrations") or {})
    wh = integ.get("webhook") or {}
    if not (wh.get("enabled") and wh.get("url")):
        return

    from importlib.util import find_spec
    from importlib import import_module
    from urllib.parse import urlparse
    import json as _json

    # 'requests' opsiyonel — yoksa sessizce atla (akışı bozma)
    if find_spec("requests") is None:
        return

    url = str(wh.get("url")).strip()
    u = urlparse(url)
    # Geçerli HTTP(S) URL değilse atla
    if u.scheme not in ("http", "https") or not u.netloc:
        return

    _wh_headers = wh.get("headers")
    headers: Dict = dict(_wh_headers) if isinstance(_wh_headers, dict) else {}
    # Content-Type yoksa ekle
    if not any(k.lower() == "content-type" for k in headers.keys()):
        headers["Content-Type"] = "application/json"

    body = {
        "results": results,
        "summary": {"counts": {k: len(v) for k, v in results.items() if isinstance(v, list)}},
    }

    requests = import_module("requests")
    data = _json.dumps(body, ensure_ascii=False).encode("utf-8")
    # Ağ hataları bastırılmaz; üst katmana yükselir.
    requests.post(url, headers=headers, data=data, timeout=10)
