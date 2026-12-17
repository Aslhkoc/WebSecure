"""Bulgu JSON serilestirme ve tek-dosya HTML sablonu.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

import json
from websecure.reporters.html_dashboard._common import (
    _cap_detail,
    _escape,
    _logger,
)


def _serialize_findings(findings):
    """Bulgulari gomulu JSON'a serilestirir (buyuk detaylar kirpilir, 2MB tavan)."""
    # Serialize findings for JS
    # -------------------------------------------------------------------
    # Cap large string values inside each finding's "detail" dict BEFORE
    # JSON serialisation.  Raw HTTP response bodies can easily be 50-200 KB
    # each; with hundreds of findings that pushes the inline <script> block
    # past 2 MB, which causes the browser JS engine to silently fail while
    # parsing the literal → data stays [] → table renders empty → clicks
    # do nothing.
    # -------------------------------------------------------------------
    _ser_findings = [
        {**_f, "detail": _cap_detail(_f.get("detail") or {})}
        for _f in findings
    ]
    try:
        findings_json = (
            json.dumps(_ser_findings, default=str)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
        )
    except Exception as _jdump_exc:
        _logger.warning("[html_dashboard] findings JSON serialization failed: %r — using empty list", _jdump_exc)
        findings_json = "[]"
    # Hard safety cap: if still > 2 MB, strip detail entirely
    if len(findings_json) > 2_000_000:
        _logger.warning(
            "[html_dashboard] Findings JSON exceeds 2 MB (%d KB) — stripping detail fields for inline report",
            len(findings_json) // 1024,
        )
        try:
            _ser_findings_min = [
                {**_f, "detail": {"message": "Detail omitted — payload too large for inline report."}}
                for _f in findings
            ]
            findings_json = (
                json.dumps(_ser_findings_min, default=str)
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
            )
        except Exception as _jdump2_exc:
            _logger.warning("[html_dashboard] findings JSON fallback serialization failed: %r", _jdump2_exc)
            findings_json = "[]"
    _data_size_kb = len(findings_json) // 1024
    return _data_size_kb, findings_json


def _render_page(scan_date, target, stats, total_issues, target_ip, js_files_html, httpx_html, katana_html, files_html, charts_html, remediation_html, _data_size_kb, findings_json, ports_html, traffic_html, subdomain_html, attempts_html, ssl_html, phase_errors_html, sessions, sessions_json) -> str:
    """Tek-dosya HTML sablonu (tum bolumler birlestirilir)."""
    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WebSecure Report - { _escape(target) }</title>
    <style>
        :root {{
            --bg-body: #0d1117;
            --bg-card: #161b22;
            --bg-header: #010409;
            --border: #30363d;
            --text-main: #c9d1d9;
            --text-muted: #8b949e;
            --accent: #58a6ff;
            --sev-critical: #da3633;
            --sev-high: #d29922;
            --sev-medium: #db6d28; /* Orange-ish */
            --sev-low: #3fb950;
            --sev-info: #8b949e;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
            background-color: var(--bg-body);
            color: var(--text-main);
            margin: 0;
            padding: 0;
            line-height: 1.5;
        }}
        header {{
            background: var(--bg-header);
            border-bottom: 1px solid var(--border);
            padding: 1rem 2rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        h1 {{ margin: 0; font-size: 1.5rem; color: var(--text-main); display: flex; align-items: center; gap: 10px; }}
        .header-meta {{ font-size: 0.9rem; color: var(--text-muted); text-align: right; }}

        .container {{ max-width: 1400px; margin: 0 auto; padding: 2rem; }}

        /* Stats Cards */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        .stat-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 1.5rem;
            text-align: center;
        }}
        .stat-value {{ font-size: 2rem; font-weight: bold; display: block; }}
        .stat-label {{ font-size: 0.9rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; }}

        .c-critical {{ color: var(--sev-critical); }}
        .c-high {{ color: var(--sev-high); }}
        .c-medium {{ color: var(--sev-medium); }}
        .c-low {{ color: var(--sev-low); }}
        .c-info {{ color: var(--sev-info); }}

        /* Charts */
        .gallery {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }}
        .chart-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 1rem;
            text-align: center;
        }}
        .chart-card img {{ max-width: 100%; height: auto; border-radius: 4px; }}

        /* Table Controls */
        .controls {{
            display: flex;
            gap: 1rem;
            margin-bottom: 1rem;
        }}
        input.search {{
            background: var(--bg-header);
            border: 1px solid var(--border);
            color: var(--text-main);
            padding: 0.5rem 1rem;
            border-radius: 6px;
            flex: 1;
            font-size: 1rem;
        }}

        .btn {{
            background: var(--accent);
            color: #000;
            border: none;
            padding: 0.5rem 1rem;
            border-radius: 6px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
        }}
        .btn:hover {{ opacity: 0.9; }}

        /* Data Table */
        .table-container {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 6px;
            overflow: hidden;
        }}
        table {{ width: 100%; border-collapse: collapse; text-align: left; }}
        th {{
            background: var(--bg-header);
            padding: 0.75rem 1rem;
            font-weight: 600;
            border-bottom: 1px solid var(--border);
            color: var(--text-muted);
        }}
        td {{ padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); }}
        tr:last-child td {{ border-bottom: none; }}
        tr:hover td {{ background: rgba(255,255,255,0.02); }}

        .tag {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 0.75rem;
            font-weight: 600;
            border: 1px solid transparent;
        }}
        .tag.Critical {{ border-color: var(--sev-critical); color: var(--sev-critical); background: rgba(218,54,51,0.1); }}
        .tag.High {{ border-color: var(--sev-high); color: var(--sev-high); background: rgba(210,153,34,0.1); }}
        .tag.Medium {{ border-color: var(--sev-medium); color: var(--sev-medium); background: rgba(219,109,40,0.1); }}
        .tag.Low {{ border-color: var(--sev-low); color: var(--sev-low); background: rgba(63,185,80,0.1); }}
        .tag.Info {{ border-color: var(--sev-info); color: var(--sev-info); background: rgba(139,148,158,0.1); }}

        .method {{ font-family: monospace; color: var(--text-muted); }}
        .url {{ font-family: monospace; word-break: break-all; color: var(--accent); }}

        /* Modal / Detail View */
        .modal {{
            display: none;
            position: fixed;
            z-index: 1000;
            left: 0; top: 0; width: 100%; height: 100%;
            background-color: rgba(0,0,0,0.8);
            backdrop-filter: blur(2px);
        }}
        .modal-content {{
            background-color: var(--bg-card);
            margin: 5% auto;
            border: 1px solid var(--border);
            border-radius: 8px;
            width: 80%;
            max-width: 900px;
            max-height: 85vh;
            overflow-y: auto;
            position: relative;
            box-shadow: 0 0 20px rgba(0,0,0,0.5);
        }}
        .modal-header {{
            padding: 1.5rem;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: var(--bg-header);
        }}
        .modal-body {{ padding: 2rem; }}
        .close {{ font-size: 1.5rem; cursor: pointer; color: var(--text-muted); }}
        .close:hover {{ color: var(--text-main); }}

        pre {{
            background: #0d1117;
            padding: 1rem;
            border-radius: 6px;
            border: 1px solid var(--border);
            overflow-x: auto;
            font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace;
        }}
        .kv-grid {{
            display: grid;
            grid-template-columns: 150px 1fr;
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        .label {{ color: var(--text-muted); font-weight: 600; }}

    </style>
</head>
<body>

<header>
    <div>
        <h1>[shield] WebSecure Raporu</h1>
    </div>
    <div style="display:flex; gap:10px; align-items:center;">
        <button class="btn" onclick="showSessions()">[key] Yakalanan Oturumlar ({len(sessions)})</button>
        <div class="header-meta">
            <div>Hedef: <strong>{ _escape(target) }</strong> <span style="font-family:monospace; color:var(--accent)">[{_escape(target_ip)}]</span></div>
            <div>Tarih: { scan_date }</div>
        </div>
    </div>
</header>

<div class="container">

    <!-- Yönetici Özeti — bir karta tıkla → bulgu tablosunu o severity'ye filtreler -->
    <div class="stats-grid">
        <div class="stat-card" id="card-Critical" style="cursor:pointer; transition:border-color 0.15s;" onclick="filterBySeverity('Critical')" title="Sadece Critical bulguları göster">
            <span class="stat-value c-critical">{ stats["Critical"] }</span>
            <span class="stat-label">Critical</span>
        </div>
        <div class="stat-card" id="card-High" style="cursor:pointer; transition:border-color 0.15s;" onclick="filterBySeverity('High')" title="Sadece High bulguları göster">
            <span class="stat-value c-high">{ stats["High"] }</span>
            <span class="stat-label">High</span>
        </div>
        <div class="stat-card" id="card-Medium" style="cursor:pointer; transition:border-color 0.15s;" onclick="filterBySeverity('Medium')" title="Sadece Medium bulguları göster">
            <span class="stat-value c-medium">{ stats["Medium"] }</span>
            <span class="stat-label">Medium</span>
        </div>
        <div class="stat-card" id="card-Low" style="cursor:pointer; transition:border-color 0.15s;" onclick="filterBySeverity('Low')" title="Sadece Low bulguları göster">
            <span class="stat-value c-low">{ stats["Low"] }</span>
            <span class="stat-label">Low</span>
        </div>
        <div class="stat-card" id="card-Info" style="cursor:pointer; transition:border-color 0.15s;" onclick="filterBySeverity('Info')" title="Sadece Info (bilgilendirici) bulguları göster">
            <span class="stat-value c-info">{ stats["Info"] }</span>
            <span class="stat-label">Info</span>
        </div>
        <div class="stat-card" id="card-All" style="cursor:pointer; transition:border-color 0.15s;" onclick="filterBySeverity('')" title="Tüm bulguları göster">
             <span class="stat-value">{ total_issues }</span>
             <span class="stat-label">Tüm Bulgular</span>
        </div>
    </div>

    <!-- Charts -->
    { charts_html }

    <!-- Network & SSL Info -->
    { ssl_html }
    { subdomain_html }
    { ports_html }
    { traffic_html }

    <!-- JS & File Analysis -->
    { js_files_html }
    { files_html }

    <!-- httpx + katana -->
    { httpx_html }
    { katana_html }

    <!-- Remediation Priority Matrix -->
    { remediation_html }

    <!-- Phase Errors -->
    { phase_errors_html }

    <!-- Attack-attempt log (denenen payloadlar + yanıtlar, collapsed) -->
    { attempts_html }

    <!-- Findings Table -->
    <h2>[search] Bulgular (<span id="findingCount">{total_issues}</span> / {total_issues})</h2>
    <p style="color:var(--text-muted); font-size:0.86rem; margin:-0.5rem 0 1rem;">
        Arama kutusu URL, tür, parametre, payload, severity ve açıklamada arar. Severity menüsü ile birlikte çalışır.
    </p>
    <div class="controls">
        <input type="text" id="searchInput" class="search" placeholder="URL, tür, parametre, payload veya severity ile filtrele..." oninput="applyFilters()">
        <select id="sevFilter" onchange="applyFilters()" style="background:var(--bg-header); border:1px solid var(--border); color:var(--text-main); padding:0.5rem 1rem; border-radius:6px;">
            <option value="">Tüm Severity'ler</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Info">Info</option>
        </select>
        <button class="btn" onclick="filterBySeverity('')" title="Tüm filtreleri temizle">&#x2715; Temizle</button>
    </div>

    <div class="table-container">
        <table id="findingsTable">
            <thead>
                <tr>
                    <th width="90">Severity</th>
                    <th width="180">Tür</th>
                    <th>URL / Risk Konumu</th>
                    <th width="80">Method</th>
                    <th width="120">Parametre</th>
                    <th width="80">Durum</th>
                </tr>
            </thead>
            <tbody id="tableBody">
                <!-- JS will populate this -->
            </tbody>
        </table>
    </div>

</div>

<!-- Detail Modal -->
<div id="detailModal" class="modal">
    <div class="modal-content">
        <div class="modal-header">
            <h2 id="modalTitle">Bulgu Detayı</h2>
            <span class="close" onclick="closeModal('detailModal')">&times;</span>
        </div>
        <div class="modal-body" id="modalBody">
            <!-- Content -->
        </div>
    </div>
</div>

<!-- Sessions Modal -->
<div id="sessionsModal" class="modal">
    <div class="modal-content">
        <div class="modal-header">
            <h2>[key] Yakalanan Oturumlar</h2>
            <span class="close" onclick="closeModal('sessionsModal')">&times;</span>
        </div>
        <div class="modal-body" id="sessionsBody">
            <!-- Populated by JS -->
        </div>
    </div>
</div>

<!-- Veri, çalıştırılabilir script'ten AYRI tutulur. Böylece dev bir JSON içeriği
     asla fonksiyon tanımlarını bozamaz → search/filter/modal her zaman çalışır. -->
<script type="application/json" id="ws-findings-data">{ findings_json }</script>
<script type="application/json" id="ws-sessions-data">{ sessions_json }</script>

<script>
    // -----------------------------------------------------------------------
    // Data — application/json bloklarından güvenle parse edilir.
    // -----------------------------------------------------------------------
    var data = [];
    var sessions = [];
    try {{
        var _dEl = document.getElementById('ws-findings-data');
        data = JSON.parse((_dEl && _dEl.textContent) || '[]');
    }} catch(e) {{
        console.error('[WebSecure] Failed to parse findings data ({_data_size_kb} KB):', e);
        // Show a visible error so the user knows why the table is empty
        (function() {{
            var tb = document.getElementById('tableBody');
            if (tb) {{
                tb.innerHTML = '<tr><td colspan="6" style="color:var(--sev-critical);padding:1.5rem;text-align:center;">'
                    + '&#9888; Bulgu verisi okunamadı ({_data_size_kb} KB). '
                    + 'Tarayıcı konsolunu (F12 &rarr; Console) kontrol edin.</td></tr>';
            }}
        }})();
    }}
    try {{
        var _sEl = document.getElementById('ws-sessions-data');
        sessions = JSON.parse((_sEl && _sEl.textContent) || '[]');
    }} catch(e) {{
        console.error('[WebSecure] Failed to parse sessions data:', e);
    }}

    // -----------------------------------------------------------------------
    // Table rendering
    // -----------------------------------------------------------------------
    function renderTable(items) {{
        var tbody = document.getElementById('tableBody');
        if (!tbody) return;
        tbody.innerHTML = '';
        if (!items || items.length === 0) {{
            tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:2rem;">Bu filtreyle eşleşen bulgu yok.</td></tr>';
            return;
        }}
        // Render in chunks to avoid blocking the UI on large datasets
        var fragment = document.createDocumentFragment();
        items.forEach(function(item) {{
            try {{
                var tr = document.createElement('tr');
                tr.style.cursor = 'pointer';
                tr.onclick = function() {{ showDetail(item.id); }};
                var sevClass = item.severity || 'Info';
                var paramBadge = item.param && item.param !== '-'
                    ? '<br><span style="font-size:0.78rem; color:var(--text-muted);">param: <code style="color:var(--sev-high)">' + escapeHtml(item.param) + '</code></span>'
                    : '';
                var urlHtml = item.url && item.url !== '-'
                    ? '<a href="' + escapeHtml(item.url) + '" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()" style="color:var(--accent);text-decoration:none;" title="' + escapeHtml(item.url) + '">' + escapeHtml(item.url) + '</a>'
                    : escapeHtml(item.url || '-');
                // CWE badge — detail nesnesinden çek
                var _det = item.detail || {{}};
                var _cweArr = (_det.cwe_ids && _det.cwe_ids.length) ? _det.cwe_ids
                            : (_det.evidence && _det.evidence.cwe && _det.evidence.cwe.length) ? _det.evidence.cwe
                            : [];
                var cweBadge = _cweArr.length
                    ? ' <span style="font-size:0.72rem; color:var(--accent); background:rgba(88,166,255,0.1); border:1px solid rgba(88,166,255,0.25); border-radius:3px; padding:1px 5px; vertical-align:middle;">' + escapeHtml(String(_cweArr[0])) + '</span>'
                    : '';
                var cvssVal = _det.cvss_score || (_det.evidence && _det.evidence.cvss);
                var cvssBadge = cvssVal
                    ? ' <span style="font-size:0.72rem; font-weight:700; color:' + (parseFloat(cvssVal)>=9?'var(--sev-critical)':parseFloat(cvssVal)>=7?'var(--sev-high)':parseFloat(cvssVal)>=4?'var(--sev-medium)':'var(--sev-low)') + '; vertical-align:middle;">' + parseFloat(cvssVal).toFixed(1) + '</span>'
                    : '';
                tr.innerHTML =
                    '<td><span class="tag ' + escapeHtml(sevClass) + '">' + escapeHtml(sevClass) + '</span></td>' +
                    '<td style="font-weight:500">' + escapeHtml(item.type) + cweBadge + cvssBadge + '</td>' +
                    '<td class="url">' + urlHtml + paramBadge + '</td>' +
                    '<td class="method">' + escapeHtml(item.method) + '</td>' +
                    '<td><code style="font-size:0.85rem">' + escapeHtml(item.param) + '</code></td>' +
                    '<td><span class="tag Info">Açık</span></td>';
                fragment.appendChild(tr);
            }} catch(e) {{
                console.warn('[WebSecure] renderTable row error:', e, item);
            }}
        }});
        tbody.appendChild(fragment);
    }}

    // -----------------------------------------------------------------------
    // Filter + search
    // -----------------------------------------------------------------------
    function applyFilters() {{
        try {{
            var searchEl = document.getElementById('searchInput');
            var sevEl    = document.getElementById('sevFilter');
            var term = searchEl ? searchEl.value.toLowerCase() : '';
            var sev  = sevEl   ? sevEl.value : '';
            var filtered = data.filter(function(item) {{
                var d = item.detail || {{}};
                var matchText = !term ||
                    (item.url      && item.url.toLowerCase().includes(term))      ||
                    (item.type     && item.type.toLowerCase().includes(term))     ||
                    (item.param    && item.param.toLowerCase().includes(term))    ||
                    (item.severity && item.severity.toLowerCase().includes(term)) ||
                    (item.method   && item.method.toLowerCase().includes(term))   ||
                    (d.payload     && String(d.payload).toLowerCase().includes(term))   ||
                    (d.reason      && String(d.reason).toLowerCase().includes(term))    ||
                    (d.message     && String(d.message).toLowerCase().includes(term))   ||
                    (d.type        && String(d.type).toLowerCase().includes(term));
                var matchSev = !sev || item.severity === sev;
                return matchText && matchSev;
            }});
            renderTable(filtered);

            // Canlı sayaç güncelle
            var fc = document.getElementById('findingCount');
            if (fc) fc.textContent = filtered.length;

            // Highlight active severity stat card
            var sevColors = {{
                'Critical': 'var(--sev-critical)',
                'High':     'var(--sev-high)',
                'Medium':   'var(--sev-medium)',
                'Low':      'var(--sev-low)',
                'Info':     'var(--sev-info)',
                '':         'var(--border)'
            }};
            ['Critical','High','Medium','Low','Info','All'].forEach(function(s) {{
                var card = document.getElementById('card-' + (s === 'All' ? 'All' : s));
                if (!card) return;
                var activeSev = s === 'All' ? '' : s;
                if (activeSev === sev) {{
                    card.style.borderColor = sevColors[sev] || 'var(--accent)';
                    card.style.boxShadow   = '0 0 0 2px ' + (sevColors[sev] || 'var(--accent)');
                }} else {{
                    card.style.borderColor = 'var(--border)';
                    card.style.boxShadow   = 'none';
                }}
            }});
        }} catch(e) {{
            console.error('[WebSecure] applyFilters error:', e);
        }}
    }}

    // Öncelikli Düzeltme Matrisi — satır aç/kapa
    function toggleRemRow(rank) {{
        try {{
            var det = document.getElementById('rem-detail-' + rank);
            var car = document.getElementById('rem-caret-' + rank);
            if (!det) return;
            var open = det.style.display !== 'none' && det.style.display !== '';
            det.style.display = open ? 'none' : 'table-row';
            if (car) car.style.transform = open ? 'rotate(0deg)' : 'rotate(90deg)';
        }} catch(e) {{ console.error('[WebSecure] toggleRemRow error:', e); }}
    }}

    function filterBySeverity(sev) {{
        var sevEl   = document.getElementById('sevFilter');
        var searchEl = document.getElementById('searchInput');
        if (sevEl)   sevEl.value   = sev;
        if (searchEl) searchEl.value = '';
        applyFilters();
        var tbl = document.getElementById('findingsTable');
        if (tbl) tbl.scrollIntoView({{behavior: 'smooth', block: 'start'}});
    }}

    function filterByType(vtype) {{
        // vtype arrives as a plain string (JSON-decoded by JS engine from onclick attr)
        var searchEl = document.getElementById('searchInput');
        var sevEl    = document.getElementById('sevFilter');
        // Strip "(bucket)" suffix if present: "SQL Injection (sqli)" → "SQL Injection"
        var cleanType = (vtype || '').split(' (')[0].trim();
        if (searchEl) searchEl.value = cleanType;
        if (sevEl)    sevEl.value    = '';   // clear severity filter when filtering by type
        applyFilters();
        var tbl = document.getElementById('findingsTable');
        if (tbl) tbl.scrollIntoView({{behavior: 'smooth', block: 'start'}});
    }}

    function showDetail(id) {{
        const item = data.find(i => i.id === id);
        if(!item) return;

        const d = item.detail || {{}};
        const modal = document.getElementById('detailModal');
        document.getElementById('modalTitle').innerText = item.type;

        // --- 1. Temel bilgiler ---
        const verified = d.verified || d.confirmed;
        const confidence = d.confidence || d.score;
        const tool = d.tool || d.scanner || d.source;
        const verBadge = verified
            ? `<span style="background:rgba(63,185,80,0.15); border:1px solid var(--sev-low); color:var(--sev-low); border-radius:4px; padding:2px 8px; font-size:0.8rem; font-weight:600;">✓ Doğrulandı</span>`
            : `<span style="background:rgba(139,148,158,0.1); border:1px solid var(--text-muted); color:var(--text-muted); border-radius:4px; padding:2px 8px; font-size:0.8rem;">Doğrulanmadı</span>`;

        // Build test URL (original URL + injected payload in param) for display only
        var testUrlHtml = '';
        var cleanUrl = item.url || '';
        var payloadVal0 = d.payload || d.poc || '';
        var paramVal0 = item.param && item.param !== '-' ? item.param : (d.parameter || '');
        if (cleanUrl && paramVal0 && payloadVal0 && typeof payloadVal0 === 'string') {{
            try {{
                var _tu = new URL(cleanUrl);
                _tu.searchParams.set(paramVal0, payloadVal0);
                var _testStr = _tu.toString();
                testUrlHtml = `<div class="label" style="color:var(--sev-medium); font-size:0.78rem;">Test URL</div>`
                    + `<div style="font-size:0.82rem; word-break:break-all; color:var(--text-muted);">`
                    + `<code style="background:rgba(139,148,158,0.1); padding:2px 4px; border-radius:3px;">`
                    + escapeHtml(_testStr.substring(0,400)) + (_testStr.length > 400 ? '…' : '')
                    + `</code> <span style="font-size:0.75rem; color:var(--text-muted)">(payload enjekte edildi — tarayıcıda çalışmayabilir)</span></div>`;
            }} catch(e) {{}}
        }}

        let html = `
            <div class="kv-grid">
                <div class="label">Hedef URL</div> <div><a href="${{escapeHtml(cleanUrl)}}" target="_blank" style="color:var(--accent)">${{escapeHtml(cleanUrl)}}</a></div>
                ${{testUrlHtml}}
                <div class="label">Method</div> <div><code>${{escapeHtml(item.method)}}</code></div>
                <div class="label">Severity</div> <div><span class="tag ${{item.severity}}">${{item.severity}}</span> ${{verBadge}}</div>
                ${{d.location ? `<div class="label">Konum</div> <div>${{escapeHtml(d.location)}}</div>` : ''}}
                ${{paramVal0 ? `<div class="label">Parametre</div> <div><code style="color:var(--sev-high)">${{escapeHtml(paramVal0)}}</code></div>` : ''}}
                ${{confidence ? `<div class="label">Güven</div> <div>${{escapeHtml(String(confidence))}}</div>` : ''}}
                ${{tool ? `<div class="label">Scanner</div> <div><code>${{escapeHtml(tool)}}</code></div>` : ''}}
            </div>
        `;

        // --- 1b. CWE / CVSS / CVE Sınıflandırma Bloğu ---
        const cweList = (d.cwe_ids && d.cwe_ids.length) ? d.cwe_ids
                      : (d.evidence && d.evidence.cwe && d.evidence.cwe.length) ? d.evidence.cwe
                      : [];
        const cveList = (d.cve_ids && d.cve_ids.length) ? d.cve_ids
                      : (d.evidence && d.evidence.cve && d.evidence.cve.length) ? d.evidence.cve
                      : [];
        const cvssScore  = d.cvss_score  || (d.evidence && d.evidence.cvss);
        const cvssVector = d.cvss_vector || '';
        if (cweList.length || cveList.length || cvssScore) {{
            html += `<div style="background:rgba(48,54,61,0.6); border:1px solid var(--border); border-radius:6px; padding:10px 14px; margin:10px 0; display:flex; flex-wrap:wrap; gap:12px; align-items:center;">`;
            if (cweList.length) {{
                cweList.forEach(cwe => {{
                    const cweId = String(cwe).replace(/^CWE-/i,'');
                    html += `<a href="https://cwe.mitre.org/data/definitions/${{cweId}}.html" target="_blank"
                               style="display:inline-flex; align-items:center; gap:4px; background:rgba(88,166,255,0.12);
                                      border:1px solid rgba(88,166,255,0.35); border-radius:4px; padding:3px 8px;
                                      color:var(--accent); font-size:0.82rem; font-weight:600; text-decoration:none;"
                               title="View ${{escapeHtml(String(cwe))}} on MITRE">
                               🔗 ${{escapeHtml(String(cwe))}}
                             </a>`;
                }});
            }}
            if (cveList.length) {{
                cveList.forEach(cve => {{
                    html += `<a href="https://nvd.nist.gov/vuln/detail/${{escapeHtml(String(cve))}}" target="_blank"
                               style="display:inline-flex; align-items:center; gap:4px; background:rgba(248,81,73,0.12);
                                      border:1px solid rgba(248,81,73,0.35); border-radius:4px; padding:3px 8px;
                                      color:var(--sev-high); font-size:0.82rem; font-weight:600; text-decoration:none;"
                               title="View ${{escapeHtml(String(cve))}} on NVD">
                               🔗 ${{escapeHtml(String(cve))}}
                             </a>`;
                }});
            }}
            if (cvssScore) {{
                const score = parseFloat(cvssScore);
                const scoreColor = score >= 9 ? 'var(--sev-critical)' : score >= 7 ? 'var(--sev-high)' : score >= 4 ? 'var(--sev-medium)' : 'var(--sev-low)';
                html += `<span style="font-size:0.82rem; font-weight:700; color:${{scoreColor}}; background:rgba(0,0,0,0.3); border-radius:4px; padding:3px 8px; border:1px solid ${{scoreColor}}40;">
                           CVSS ${{score.toFixed(1)}}
                         </span>`;
                if (cvssVector) {{
                    html += `<span style="font-size:0.75rem; color:var(--text-muted); font-family:monospace;">${{escapeHtml(cvssVector)}}</span>`;
                }}
            }}
            html += `</div>`;
        }}

        // --- 2. Teknik / Saldırı Detayı ---
        const technique = d.technique || d.attack_type || d.attack || d.vector || d.category;
        const scriptName = d.script || d.script_name || d.template;
        const wafBypass  = d.waf_bypass || d.bypass_technique || d.encoding;
        if (technique || scriptName || wafBypass) {{
            html += `<div style="background:rgba(88,166,255,0.07); border:1px solid rgba(88,166,255,0.3); border-radius:6px; padding:12px; margin:12px 0;">`;
            html += `<div style="font-weight:600; color:var(--accent); margin-bottom:8px;">⚡ Saldırı Tekniği</div>`;
            html += `<div class="kv-grid" style="margin:0;">`;
            if(technique)   html += `<div class="label">Teknik</div><div><code style="color:var(--sev-high)">${{escapeHtml(technique)}}</code></div>`;
            if(scriptName)  html += `<div class="label">Script / Template</div><div><code>${{escapeHtml(scriptName)}}</code></div>`;
            if(wafBypass)   html += `<div class="label">WAF Bypass</div><div><code>${{escapeHtml(wafBypass)}}</code></div>`;
            html += `</div></div>`;
        }}

        // --- 3. Payload / PoC ---
        const payloadVal = d.payload || d.poc;
        if (payloadVal) {{
            const payStr = typeof payloadVal === 'object' ? JSON.stringify(payloadVal, null, 2) : String(payloadVal);
            html += `<div style="margin:12px 0;">`;
            html += `<div style="font-weight:600; color:var(--sev-high); margin-bottom:6px;">💉 Payload / PoC</div>`;
            html += `<pre style="background:#0d1117; border:1px solid var(--sev-high); border-radius:4px; padding:10px; font-size:0.88rem; overflow-x:auto; white-space:pre-wrap;">${{escapeHtml(payStr)}}</pre>`;
            html += `</div>`;
        }}

        // --- 3b. Aktif yeniden doğrulama (core.active_verifier) ---
        const av = (d.active_verification && typeof d.active_verification === 'object') ? d.active_verification : null;
        if (av) {{
            const avColor = av.verdict === 'confirmed' ? 'var(--sev-low)' : (av.verdict === 'refuted' ? 'var(--sev-critical)' : 'var(--text-muted)');
            const avLabel = av.verdict === 'confirmed' ? '✓ Bağımsız olarak yeniden üretildi' : (av.verdict === 'refuted' ? '✗ Yeniden üretilemedi' : '? Belirsiz (bu yöntemle gözlenemez)');
            html += `<div style="margin:12px 0; border:1px solid ${{avColor}}; border-radius:4px; padding:10px;">`;
            html += `<div style="font-weight:600; color:${{avColor}}; margin-bottom:6px;">🔁 Aktif Doğrulama — ${{escapeHtml(avLabel)}}</div>`;
            html += `<div style="font-size:0.85rem; color:var(--text-muted); margin-bottom:6px;">Yöntem: <code>${{escapeHtml(String(av.method || '-'))}}</code> · ${{escapeHtml(String(av.requests ?? 0))}} istek</div>`;
            if (av.evidence) html += `<div style="font-size:0.88rem; margin-bottom:6px;">${{escapeHtml(String(av.evidence))}}</div>`;
            if (av.poc) html += `<div style="font-size:0.8rem; color:var(--text-muted);">Yeniden üretme komutu:</div><pre style="background:#0d1117; border-radius:4px; padding:8px; font-size:0.82rem; overflow-x:auto; white-space:pre-wrap; margin:4px 0 0 0;">${{escapeHtml(String(av.poc))}}</pre>`;
            html += `</div>`;
        }}

        // --- 3c. LLM doğrulaması (core.llm_verifier, katman 2) ---
        const lv = (d.llm_verification && typeof d.llm_verification === 'object') ? d.llm_verification : null;
        if (lv) {{
            const lvColor = lv.verdict === 'confirmed' ? 'var(--sev-low)' : (lv.verdict === 'likely_false_positive' ? 'var(--sev-medium)' : 'var(--text-muted)');
            const lvLabel = lv.verdict === 'confirmed' ? '✓ Doğrulandı (alıntı yanıtta kontrol edildi)' : (lv.verdict === 'likely_false_positive' ? '⚠ Muhtemelen sahte — manuel doğrulama' : (lv.rejected ? '? Belirsiz (model doğruladı ama kanıt alıntısı tutmadı)' : '? Belirsiz'));
            html += `<div style="margin:12px 0; border:1px dashed ${{lvColor}}; border-radius:4px; padding:10px;">`;
            html += `<div style="font-weight:600; color:${{lvColor}}; margin-bottom:6px;">🤖 LLM Doğrulama — ${{escapeHtml(lvLabel)}}</div>`;
            html += `<div style="font-size:0.85rem; color:var(--text-muted); margin-bottom:6px;">Model: <code>${{escapeHtml(String(lv.model || lv.provider || '-'))}}</code> · ${{escapeHtml(String(lv.rounds ?? 0))}} tur · ${{escapeHtml(String(lv.requests ?? 0))}} istek</div>`;
            if (lv.reasoning) html += `<div style="font-size:0.88rem; margin-bottom:6px;">${{escapeHtml(String(lv.reasoning))}}</div>`;
            if (lv.evidence_quote) html += `<div style="font-size:0.8rem; color:var(--text-muted);">Kanıt (${{escapeHtml(String(lv.exchange_id || ''))}}${{lv.quote_check ? ' — ' + escapeHtml(String(lv.quote_check)) : ''}}):</div><pre style="background:#0d1117; border-radius:4px; padding:8px; font-size:0.82rem; overflow-x:auto; white-space:pre-wrap; margin:4px 0 6px 0;">${{escapeHtml(String(lv.evidence_quote))}}</pre>`;
            if (lv.reproduction) html += `<div style="font-size:0.85rem;">Yeniden üretim: ${{escapeHtml(String(lv.reproduction))}}</div>`;
            if (lv.poc) html += `<pre style="background:#0d1117; border-radius:4px; padding:8px; font-size:0.82rem; overflow-x:auto; white-space:pre-wrap; margin:4px 0 0 0;">${{escapeHtml(String(lv.poc))}}</pre>`;
            html += `<div style="font-size:0.75rem; color:var(--text-muted); margin-top:6px;">Yapay zekâ yargısıdır; kesin kanıt değil.</div>`;
            html += `</div>`;
        }}

        // --- 4. Reason / Message ---
        const reasonVal = d.reason || d.message || d.description;
        if (reasonVal) {{
            html += `<div style="margin:12px 0;"><div style="font-weight:600; margin-bottom:4px;">📋 Açıklama</div><p style="color:var(--text-muted); margin:0;">${{escapeHtml(reasonVal)}}</p></div>`;
        }}

        // --- 5. HTTP İstek / Yanıt ---
        const reqVal  = d.request  || d.raw_request  || (typeof d.evidence === 'object' && d.evidence && d.evidence.request);
        const respVal = d.response || d.raw_response || (typeof d.evidence === 'object' && d.evidence && d.evidence.raw_response);
        if (reqVal || respVal) {{
            html += `<div style="margin:12px 0;">`;
            html += `<div style="font-weight:600; margin-bottom:8px;">🌐 HTTP Trafiği</div>`;
            if (reqVal) {{
                let rq = typeof reqVal === 'object' ? JSON.stringify(reqVal, null, 2) : String(reqVal);
                if (rq.length > 3000) rq = rq.substring(0, 3000) + "\\n... [kısaltıldı]";
                html += `<details style="margin-bottom:6px;"><summary style="cursor:pointer; color:var(--accent); font-size:0.88rem;">▶ İstek (Request)</summary><pre style="font-size:0.8rem; max-height:250px; overflow:auto; margin-top:4px;">${{escapeHtml(rq)}}</pre></details>`;
            }}
            if (respVal) {{
                let rs = typeof respVal === 'object' ? JSON.stringify(respVal, null, 2) : String(respVal);
                if (rs.length > 3000) rs = rs.substring(0, 3000) + "\\n... [kısaltıldı]";
                html += `<details><summary style="cursor:pointer; color:var(--accent); font-size:0.88rem;">▶ Yanıt (Response)</summary><pre style="font-size:0.8rem; max-height:250px; overflow:auto; margin-top:4px;">${{escapeHtml(rs)}}</pre></details>`;
            }}
            html += `</div>`;
        }}

        // --- 5b. Çıkarılan Veri (enjeksiyon kanıtı: DB / tablo / kolon adları) ---
        // SQLi/komut enjeksiyonu başarılı olduğunda scanner ``extracted_data`` ile
        // veritabanı/tablo/kolon adlarını, kullanıcıyı, sürümü taşır. Eskiden bu
        // alan yalnız "Tüm Ham Alanlar" dökümünde görünüyordu → kullanıcı "name
        // tablosu çıktı, id çıktı" gibi kanıtı bulamıyordu. Artık öne çıkan blok.
        const exd = (typeof d.extracted_data === 'object' && d.extracted_data && !Array.isArray(d.extracted_data)) ? d.extracted_data : null;
        if (exd && Object.keys(exd).length) {{
            const exLabels = {{databases:'Veritabanları', tables:'Tablolar', columns:'Kolonlar',
                current_user:'DB Kullanıcısı', current_db:'Geçerli DB', current_database:'Geçerli DB',
                version:'DB Sürümü', hostname:'Hostname', banner:'Banner',
                dumped_rows:'Dökülen Satırlar', dumped_data:'Dökülen Veri', rows:'Satırlar'}};
            html += `<div style="margin-top:16px; border:1px solid var(--sev-high); border-radius:6px; overflow:hidden;">`;
            html += `<div style="background:var(--sev-high); color:#000; padding:8px 12px; font-weight:bold; font-size:0.9rem;">🩸 Çıkarılan Veri (Enjeksiyon Kanıtı)</div>`;
            html += `<div style="padding:12px; background:var(--bg-card);"><div class="kv-grid" style="margin:0;">`;
            Object.keys(exd).forEach(k => {{
                let v = exd[k];
                if (v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length)) return;
                if (Array.isArray(v)) v = v.join(', ');
                else if (typeof v === 'object') v = JSON.stringify(v, null, 2);
                const label = exLabels[k] || k;
                html += `<div class="label">${{escapeHtml(label)}}</div><div><code style="color:var(--sev-high); word-break:break-all;">${{escapeHtml(String(v))}}</code></div>`;
            }});
            html += `</div></div></div>`;
        }}

        // --- 6. Evidence Forensics (object tipinde) ---
        const ev = (typeof d.evidence === 'object' && d.evidence && !Array.isArray(d.evidence)) ? d.evidence : {{}};
        const hasEvidence = Object.keys(ev).length > 0;
        if (hasEvidence) {{
            html += `<div style="margin-top:16px; border:1px solid var(--accent); border-radius:6px; overflow:hidden;">`;
            html += `<div style="background:var(--accent); color:#000; padding:8px 12px; font-weight:bold; font-size:0.9rem;">🔎 Kanıt Kasası</div>`;
            html += `<div style="padding:12px; background:var(--bg-card);">`;
            if (ev.database_banner || ev.dumped_data) {{
                html += `<h4 style="color:var(--sev-high); margin-top:0;">🩸 DB Extraction</h4>`;
                if(ev.database_banner) html += `<div><strong>Banner:</strong> <code>${{escapeHtml(ev.database_banner)}}</code></div>`;
                if(ev.dumped_data && Array.isArray(ev.dumped_data))
                    html += `<pre style="color:var(--sev-high);">${{escapeHtml(ev.dumped_data.join("\\n"))}}</pre>`;
            }}
            if (ev.alert_text || ev.mechanism) {{
                html += `<h4 style="color:var(--sev-critical); margin-top:12px;">📸 XSS Proof</h4>`;
                if(ev.mechanism)  html += `<div><strong>Mechanism:</strong> ${{escapeHtml(ev.mechanism)}}</div>`;
                if(ev.alert_text) html += `<div><strong>Alert:</strong> <code style="background:#000; padding:2px 6px; color:#0f0;">${{escapeHtml(ev.alert_text)}}</code></div>`;
            }}
            if(ev.screenshot_path)
                html += `<div style="margin-top:8px;"><img src="${{escapeHtml(ev.screenshot_path)}}" style="max-width:100%; border:1px solid #555;"></div>`;
            // Remaining evidence keys
            const usedEv = ["database_banner","extracted_data_type","dumped_data","alert_text","mechanism","raw_response","screenshot_path","request","response"];
            const otherEv = Object.keys(ev).filter(k => !usedEv.includes(k));
            if (otherEv.length > 0) {{
                html += `<div style="margin-top:8px; font-size:0.85rem;"><div class="kv-grid">`;
                otherEv.forEach(k => {{
                    let v = ev[k];
                    if (typeof v === 'object') v = JSON.stringify(v, null, 2);
                    html += `<div class="label">${{escapeHtml(k)}}</div><div><pre style="margin:0; padding:4px; font-size:0.82rem;">${{escapeHtml(String(v))}}</pre></div>`;
                }});
                html += `</div></div>`;
            }}
            html += `</div></div>`;
        }}

        // --- 6b. Aktif doğrulama ekran görüntüsü (kanıt ``evidence`` string ise de) ---
        if (d.screenshot_path && !ev.screenshot_path) {{
            html += `<div style="margin-top:16px;"><div style="font-weight:bold; font-size:0.9rem; margin-bottom:6px;">📸 Doğrulanmış PoC Ekran Görüntüsü</div>`;
            html += `<img src="${{escapeHtml(String(d.screenshot_path))}}" alt="PoC ekran görüntüsü" style="max-width:100%; border:1px solid #555;"></div>`;
        }}

        // --- 7. Geri kalan alanlar (dump) ---
        const handledKeys = new Set(["url","method","severity","location","param","confidence","score",
            "verified","confirmed","tool","scanner","source","technique","attack_type","attack","vector",
            "category","script","script_name","template","waf_bypass","bypass_technique","encoding",
            "payload","poc","reason","message","description","request","raw_request","response","raw_response","evidence","extracted_data","ts","active_verification","llm_verification","screenshot_path"]);
        const extraKeys = Object.keys(d).filter(k => !handledKeys.has(k) && !k.startsWith("_"));
        if (extraKeys.length > 0) {{
            html += `<details style="margin-top:12px;"><summary style="cursor:pointer; color:var(--text-muted); font-size:0.85rem;">▶ Tüm Ham Alanlar (${{extraKeys.length}})</summary>`;
            html += `<div class="kv-grid" style="margin-top:8px; font-size:0.83rem;">`;
            extraKeys.forEach(k => {{
                let val = d[k];
                if (typeof val === 'object') val = JSON.stringify(val, null, 2);
                html += `<div class="label">${{escapeHtml(k)}}</div><div><pre style="margin:0; padding:4px;">${{escapeHtml(String(val ?? ''))}}</pre></div>`;
            }});
            html += `</div></details>`;
        }}

        document.getElementById('modalBody').innerHTML = html;
        modal.style.display = 'block';
    }}

    function showSessions() {{
        const modal = document.getElementById('sessionsModal');
        const body = document.getElementById('sessionsBody');
        // Önce modalı aç — render sırasında bir hata olsa bile pencere açılır.
        if (modal) modal.style.display = 'block';
        if (!body) return;

        try {{
            if (!sessions || sessions.length === 0) {{
                body.innerHTML = `
                  <div style="text-align:center; padding:2rem; color:var(--text-muted);">
                    <div style="font-size:2rem;">🔒</div>
                    <p>Yakalanmış oturum yok.</p>
                    <p style="font-size:0.85rem;">XSS DOM doğrulaması, credential recovery veya kimlik doğrulamalı tarama ile oturum/cookie verisi yakalanabilir.</p>
                  </div>`;
                return;
            }}

            // Oturum türü: XSS/credential ile kurban oturumu mu, yoksa tarama oturumu mu?
            const anyVictim = sessions.some(s => (s.source && /xss|credential/i.test(String(s.source))) || s.verified || s.xss_url);
            let html = anyVictim
                ? `<p style="color:var(--sev-critical); font-weight:bold; margin:0 0 1rem;">⚠️ ${{sessions.length}} oturum yakalandı — bunlar hedef kullanıcılara ait olabilir.</p>`
                : `<p style="color:var(--text-muted); margin:0 0 1rem;">ℹ️ Tarama sırasında elde edilen ${{sessions.length}} oturum/cookie kaydı. Aşağıdaki cookie'ler hedefe karşı oturum tekrarı (replay) için kullanılabilir.</p>`;

            sessions.forEach((s, idx) => {{
                s = s || {{}};
                const cookieObj  = (s.cookies && typeof s.cookies === 'object') ? s.cookies : {{}};
                const lsObj      = (s.local_storage && typeof s.local_storage === 'object') ? s.local_storage : {{}};
                const hdrObj     = (s.headers && typeof s.headers === 'object') ? s.headers : {{}};
                const drvList    = Array.isArray(s.driver_cookies) ? s.driver_cookies : [];
                const verified   = !!(s.verified || s.ato_verified);
                const authed     = !!s.authenticated;
                const source     = s.source || (authed ? 'auth_session' : 'scan_session');
                const userLbl    = s.user && s.user !== 'unknown' ? s.user : '';
                var _srcMap = {{
                    'xss_reflected':'🎯 XSS Reflected','xss_dom':'🎯 XSS DOM',
                    'xss_blind':'👁️ XSS Blind (OAST)','credential':'🔑 Credential Recovery',
                    'auth_session':'🔓 Kimlik Doğrulamalı Oturum','scan_session':'🧭 Tarama Oturumu'
                }};
                const sourceLabel = _srcMap[source] || source;

                // Replay/hijack script — DevTools konsoluna yapıştır
                const hijackScript = [
                    `// ═══ WebSecure Session Replay ═══`,
                    `// Kaynak: ${{source}} | Zaman: ${{s.timestamp || s.ts || ''}}`,
                    `(function() {{`,
                    `  var c = ${{JSON.stringify(cookieObj)}};`,
                    `  for (var k in c) document.cookie = k+'='+c[k]+'; path=/; SameSite=Lax';`,
                    `  var ls = ${{JSON.stringify(lsObj)}};`,
                    `  for (var k in ls) localStorage.setItem(k, ls[k]);`,
                    `  console.log('%c[WebSecure] Session injected!', 'color:lime;font-size:14px;font-weight:bold');`,
                    `  setTimeout(() => location.reload(), 800);`,
                    `}})();`,
                ].join('\\n');
                const curlCookies = Object.entries(cookieObj).map(([k,v]) => `${{k}}=${{String(v)}}`).join('; ');
                const curlCmd = `curl -s -b '${{curlCookies}}' '${{s.verification_url || s.origin_url || ''}}' -I`;
                const hijackAttr = escapeHtml(hijackScript).replace(/"/g, '&quot;');
                const curlAttr   = escapeHtml(curlCmd).replace(/"/g, '&quot;');

                html += `
                <div style="background:var(--bg-body); border:1px solid ${{verified ? 'var(--sev-critical)' : 'var(--border)'}}; border-radius:8px; padding:1rem; margin-bottom:1rem;">
                  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; flex-wrap:wrap; gap:8px;">
                    <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                      <span style="font-size:1.1rem; font-weight:700; color:var(--accent);">#${{idx+1}}</span>
                      <span style="font-size:0.85rem; color:var(--accent);">${{sourceLabel}}</span>
                      <span class="tag ${{authed ? 'Low' : 'Info'}}" style="font-size:0.75rem;">${{authed ? '🔓 authenticated' : 'anonim'}}</span>
                      ${{verified ? `<span class="tag Critical" style="font-size:0.75rem;">✅ Doğrulandı${{s.verification_status ? ' (HTTP ' + escapeHtml(String(s.verification_status)) + ')' : ''}}</span>` : ''}}
                    </div>
                    <div style="display:flex; gap:6px; flex-wrap:wrap;">
                      <button class="btn" style="font-size:0.78rem; padding:3px 8px; background:rgba(248,81,73,0.15); border-color:var(--sev-high);"
                        onclick="navigator.clipboard.writeText(this.dataset.cmd).then(()=>{{this.textContent='✅ Kopyalandı!';setTimeout(()=>this.textContent='💉 JS Replay',1500)}})"
                        data-cmd="${{hijackAttr}}">💉 JS Replay</button>
                      <button class="btn" style="font-size:0.78rem; padding:3px 8px;"
                        onclick="navigator.clipboard.writeText(this.dataset.cmd).then(()=>{{this.textContent='✅ Kopyalandı!';setTimeout(()=>this.textContent='🖥️ cURL',1500)}})"
                        data-cmd="${{curlAttr}}">🖥️ cURL</button>
                    </div>
                  </div>

                  <div style="display:grid; grid-template-columns:130px 1fr; gap:4px 12px; font-size:0.83rem; margin-bottom:10px;">
                    <span style="color:var(--text-muted);">Zaman</span><span>${{escapeHtml(s.timestamp || s.ts || '-')}}</span>
                    ${{userLbl ? `<span style="color:var(--text-muted);">Kullanıcı</span><span><code style="color:var(--sev-high);">${{escapeHtml(userLbl)}}</code></span>` : ''}}
                    ${{s.xss_url ? `<span style="color:var(--text-muted);">XSS URL</span><span style="font-family:monospace; font-size:0.78rem; word-break:break-all;">${{escapeHtml(s.xss_url)}}</span>` : ''}}
                    ${{s.origin_url ? `<span style="color:var(--text-muted);">Origin</span><span style="font-size:0.78rem; word-break:break-all;">${{escapeHtml(s.origin_url)}}</span>` : ''}}
                  </div>

                  <details open>
                    <summary style="cursor:pointer; color:var(--accent); font-weight:600; font-size:0.85rem; margin-bottom:6px;">
                      🍪 Cookies (${{Object.keys(cookieObj).length}})
                    </summary>
                    ${{Object.keys(cookieObj).length ? `<div style="display:flex; flex-wrap:wrap; gap:6px; margin-bottom:6px;">
                      ${{Object.entries(cookieObj).map(([k,v]) => {{
                        var vs = String(v == null ? '' : v);
                        return `<div style="background:rgba(0,0,0,0.3); border:1px solid var(--border); border-radius:4px; padding:4px 8px; font-size:0.78rem;">
                          <span style="color:var(--sev-medium); font-weight:600;">${{escapeHtml(k)}}</span>
                          <span style="color:var(--text-muted);">=</span>
                          <span style="color:var(--text-main); font-family:monospace; word-break:break-all;">${{escapeHtml(vs.length>72?vs.substring(0,72)+'…':vs)}}</span>
                        </div>`;
                      }}).join('')}}
                    </div>` : `<p style="color:var(--text-muted); font-size:0.8rem;">Cookie yok.</p>`}}
                  </details>

                  ${{Object.keys(hdrObj).length ? `
                  <details style="margin-top:6px;">
                    <summary style="cursor:pointer; color:var(--accent); font-weight:600; font-size:0.85rem;">📑 Header'lar (${{Object.keys(hdrObj).length}})</summary>
                    <pre style="font-size:0.76rem; max-height:140px; overflow:auto;">${{escapeHtml(JSON.stringify(hdrObj, null, 2))}}</pre>
                  </details>` : ''}}

                  ${{drvList.length ? `
                  <details style="margin-top:6px;">
                    <summary style="cursor:pointer; color:var(--accent); font-weight:600; font-size:0.85rem;">🌐 Driver Cookies (${{drvList.length}})</summary>
                    <pre style="font-size:0.76rem; max-height:140px; overflow:auto;">${{escapeHtml(JSON.stringify(drvList, null, 2))}}</pre>
                  </details>` : ''}}

                  ${{Object.keys(lsObj).length ? `
                  <details style="margin-top:6px;">
                    <summary style="cursor:pointer; color:var(--accent); font-weight:600; font-size:0.85rem;">💾 localStorage (${{Object.keys(lsObj).length}} key)</summary>
                    <pre style="font-size:0.78rem; max-height:120px; overflow:auto;">${{escapeHtml(JSON.stringify(lsObj, null, 2))}}</pre>
                  </details>` : ''}}
                </div>`;
            }});
            body.innerHTML = html;
        }} catch(e) {{
            console.error('[WebSecure] showSessions error:', e);
            body.innerHTML = '<p style="color:var(--sev-high); padding:1rem;">Oturumlar gösterilirken hata oluştu. Konsolu (F12) kontrol edin.</p>';
        }}
    }}

    function closeModal(id) {{
        document.getElementById(id || 'detailModal').style.display = 'none';
    }}

    // Close on click outside
    window.onclick = function(event) {{
        if (event.target.classList.contains('modal')) {{
            event.target.style.display = 'none';
        }}
    }}

    function escapeHtml(text) {{
        if (!text) return "";
        return String(text)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }}

    // Search: both inline oninput attr + addEventListener for belt-and-suspenders
    (function() {{
        var si = document.getElementById('searchInput');
        if (si && !si._wsListenerAdded) {{
            si.addEventListener('input', applyFilters);
            si._wsListenerAdded = true;
        }}
    }})();

    // Init — render full table on load
    try {{
        renderTable(data);
    }} catch(e) {{
        console.error('[WebSecure] Initial renderTable failed:', e);
        var tbody = document.getElementById('tableBody');
        if (tbody) tbody.innerHTML = '<tr><td colspan="6" style="color:var(--sev-high); padding:1rem;">Error rendering findings table. Check console.</td></tr>';
    }}

</script>
</body>
</html>
"""
