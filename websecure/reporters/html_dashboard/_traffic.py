"""HTTP trafik metrikleri bolumu.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

from websecure.reporters.html_dashboard._common import (
    _escape,
    _logger,
)


def _build_traffic_html(results, findings, waf_badge_color, waf_label):
    """HTTP trafik metrikleri (durum dagilimi, durum konumlari)."""
    # --- Metrics / Traffic Data ---
    # results içinde "metrics" yoksa (çoğu zaman yok — ayrı metrics.json'a yazılır)
    # canlı HTTP sayaçlarına doğrudan başvur. Böylece pano her durumda dolar.
    _metrics_raw = results.get("metrics") or {}
    if isinstance(_metrics_raw, list):
        metrics = next((x for x in _metrics_raw if isinstance(x, dict)), {})
    elif isinstance(_metrics_raw, dict):
        metrics = _metrics_raw
    else:
        metrics = {}
    if not metrics.get("counters"):
        try:
            from websecure.core.http import get_http_metrics as _ghm
            _live = _ghm()
            if isinstance(_live, dict) and _live.get("counters"):
                metrics = _live
        except Exception as _mexc:
            _logger.debug(f"[html_dashboard] live metrics fallback failed: {_mexc!r}")
    _counters_raw = metrics.get("counters") or {}
    counters = _counters_raw if isinstance(_counters_raw, dict) else {}

    def _ci(*names):
        for n in names:
            v = counters.get(n)
            if v:
                return int(v)
        return 0
    total_req = _ci("total", "requests")
    ok_2xx    = _ci("2xx", "ok_2xx")
    block_403 = _ci("403", "ban_403")
    rate_429  = _ci("429", "throttle_429")
    err_4xx   = _ci("err_4xx")
    err_5xx   = _ci("err_5xx")
    redir_3xx = max(0, total_req - ok_2xx - err_4xx - err_5xx) if total_req else 0

    # Per-location status ("nereden 2xx/3xx/403/429 aldık")
    status_locations = metrics.get("status_locations") or {}
    # Yedek: anti_block_event kovasından blok konumları
    if not status_locations:
        for _abe in (results.get("anti_block_event") or []):
            if not isinstance(_abe, dict):
                continue
            _u = (_abe.get("url") or "").split("?", 1)[0]
            if not _u:
                continue
            _cls = {403: "403", 429: "429"}.get(int(_abe.get("status") or 0), "other")
            slot = status_locations.setdefault(_u, {})
            slot[_cls] = int(slot.get(_cls, 0)) + 1

    # Onaylı exploit = GERÇEKTEN doğrulanmış (verified/confirmed) orta+ önemdeki bulgular.
    # [tutarlılık-fix] Eskiden bu sayı yalnız severity sayımıydı (Critical+High+Medium) —
    # hiçbir doğrulama filtresi yoktu. Bu yüzden hiçbir bulgu doğrulanmamışken bile (ör.
    # summary.json verified_findings=0) pano "6 Onaylı Exploit" gösterip FP'leri (WAF
    # bypass vb.) "onaylı exploit" gibi sunuyordu. Artık yalnız d.verified/d.confirmed
    # truthy olan orta+ bulgular sayılır (report JS'teki verified mantığıyla birebir).
    exploit_count = sum(
        1 for _f in findings
        if _f.get("severity") in ("Critical", "High", "Medium")
        and (_f.get("verified") or _f.get("confirmed"))
    )

    # Response-code dağılım barı
    _dist = [
        ("2xx", ok_2xx, "var(--sev-low)"),
        ("3xx", redir_3xx, "var(--accent)"),
        ("403", block_403, "var(--sev-high)"),
        ("429", rate_429, "var(--sev-medium)"),
        ("4xx", max(0, err_4xx - block_403 - rate_429), "#b06a2c"),
        ("5xx", err_5xx, "var(--sev-critical)"),
    ]
    _dist_total = sum(v for _, v, _ in _dist) or 1
    _dist_bar = "".join(
        f'<div title="{lbl}: {val}" style="width:{100*val/_dist_total:.1f}%;background:{col};height:100%;"></div>'
        for lbl, val, col in _dist if val > 0
    )
    _dist_legend = " ".join(
        f'<span style="font-size:0.78rem;color:var(--text-muted);margin-right:10px;">'
        f'<span style="display:inline-block;width:9px;height:9px;background:{col};border-radius:2px;margin-right:3px;"></span>'
        f'{lbl}: <strong style="color:var(--text-main)">{val}</strong></span>'
        for lbl, val, col in _dist if val > 0
    )
    _dist_html = (
        f'<div style="margin-top:1rem;">'
        f'<div style="display:flex;height:14px;border-radius:4px;overflow:hidden;background:var(--bg-body);">{_dist_bar}</div>'
        f'<div style="margin-top:6px;">{_dist_legend}</div></div>'
    ) if total_req else (
        '<p style="color:var(--text-muted);font-size:0.86rem;margin-top:1rem;">'
        'Bu taramada HTTP sayaçları kaydedilmedi (istekler sayaç yolundan geçmemiş olabilir). '
        'Bir sonraki taramada bu pano otomatik dolacak.</p>'
    )

    # Konuma göre trafik tablosu
    _loc_html = ""
    if status_locations:
        def _loc_score(kv):
            s = kv[1]
            return (int(s.get("403", 0)) + int(s.get("429", 0)), sum(int(v) for k, v in s.items() if k != "last"))
        _loc_rows = ""
        for _path, _s in sorted(status_locations.items(), key=_loc_score, reverse=True)[:40]:
            def _cell(key, color, _s=_s):
                v = int(_s.get(key, 0))
                return f"<span style='color:{color};font-weight:600'>{v}</span>" if v else "<span style='color:var(--text-muted)'>0</span>"
            _blocked = int(_s.get("403", 0)) + int(_s.get("429", 0))
            _verdict = ("<span class='tag High'>WAF/Block</span>" if _blocked else "<span class='tag Low'>Geçti</span>")
            _loc_rows += (
                f"<tr>"
                f"<td class='url' style='font-size:0.8rem'>{_escape(_path)}</td>"
                f"<td style='text-align:center'>{_cell('2xx','var(--sev-low)')}</td>"
                f"<td style='text-align:center'>{_cell('3xx','var(--accent)')}</td>"
                f"<td style='text-align:center'>{_cell('403','var(--sev-high)')}</td>"
                f"<td style='text-align:center'>{_cell('429','var(--sev-medium)')}</td>"
                f"<td style='text-align:center'>{_cell('5xx','var(--sev-critical)')}</td>"
                f"<td style='text-align:center'>{_verdict}</td>"
                f"</tr>"
            )
        _loc_html = f"""
        <h4 style="margin:1.25rem 0 0.5rem;">Konuma Göre Trafik — nereden geçtik / nerede engellendik</h4>
        <div class="table-container">
            <table>
                <thead><tr>
                    <th>Yol (path)</th><th width="60">2xx</th><th width="60">3xx</th>
                    <th width="60">403</th><th width="60">429</th><th width="60">5xx</th><th width="110">Sonuç</th>
                </tr></thead>
                <tbody>{_loc_rows}</tbody>
            </table>
        </div>
        """

    traffic_html = f"""
    <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
        <h3 style="margin-top:0;">[signal] Saldırı Trafiği & Verimlilik</h3>
        <div class="stats-grid" style="grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); margin-bottom:0;">
            <div class="stat-card" style="padding:1rem;">
                <span class="stat-value" style="font-size:1.5rem; color:var(--text-main)">{total_req}</span>
                <span class="stat-label">Toplam İstek</span>
            </div>
            <div class="stat-card" style="padding:1rem;">
                <span class="stat-value" style="font-size:1.5rem; color:var(--sev-low)">{ok_2xx}</span>
                <span class="stat-label">2xx (Geçti)</span>
            </div>
             <div class="stat-card" style="padding:1rem;">
                <span class="stat-value" style="font-size:1.5rem; color:var(--sev-high)">{block_403}</span>
                <span class="stat-label">403 (WAF Block)</span>
            </div>
             <div class="stat-card" style="padding:1rem;">
                <span class="stat-value" style="font-size:1.5rem; color:var(--sev-medium)">{rate_429}</span>
                <span class="stat-label">429 (Rate Limit)</span>
            </div>
            <div class="stat-card" style="padding:1rem; border-color:var(--accent);">
                <span class="stat-value" style="font-size:1.5rem; color:var(--accent)">{exploit_count}</span>
                <span class="stat-label">Onaylı Exploit</span>
            </div>
            <div class="stat-card" style="padding:1rem; border-color:{waf_badge_color};">
                <span class="stat-value" style="font-size:1rem; color:{waf_badge_color}; word-break:break-word">{waf_label}</span>
                <span class="stat-label">WAF Durumu</span>
            </div>
        </div>
        {_dist_html}
        {_loc_html}
    </div>
    """
    return traffic_html
