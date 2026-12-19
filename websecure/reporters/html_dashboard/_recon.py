"""Kesif bolumleri: JS analizi, httpx, endpoint/dizin, dosyalar, alt alan adlari.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

from websecure.reporters.html_dashboard._common import (
    _escape,
)


def _build_js_files_html(results):
    """JS analiz tablosu."""
    # --- JS Analysis Data Prep ---
    # JS analizcisi (run_js_analysis) bulgularını "js" kovasına yazar; bu tablo
    # eskiden hiç yazılmayan "js_analysis" anahtarını okuduğu için JS dosya/uç/sır
    # tablosu HER taramada boş çıkıyordu. Önce gerçek kova ("js"), sonra eski adlar.
    js_files_html = ""
    js_items = (results.get("js") or results.get("js_analysis")
                or results.get("js_analysis_findings") or [])
    if isinstance(js_items, list) and js_items:
        js_files = [f for f in js_items if isinstance(f, dict) and f.get("type") == "JS File Discovered"]
        js_endpoints = [f for f in js_items if isinstance(f, dict) and f.get("type") == "JS Endpoint Discovered"]
        js_secrets = [f for f in js_items if isinstance(f, dict) and "Secret" in (f.get("type") or "")]

        # "js" kovasında yalnız durum işareti ({"status":"skipped"}) olabilir —
        # gerçek JS bulgusu yoksa boş tablo basma (eski davranış: tablo hiç çıkmaz).
        if not (js_files or js_endpoints or js_secrets):
            return ""

        rows_files = "".join(
            f"<tr><td class='url'><a href='{_escape(f.get('url',''))}' target='_blank' style='color:var(--accent)'>{_escape(f.get('url',''))}</a></td>"
            f"<td>{_escape(f.get('detail',''))}</td></tr>"
            for f in js_files
        )
        rows_endpoints = "".join(
            f"<tr><td style='font-family:monospace; color:var(--sev-low)'>{_escape(f.get('parameter',''))}</td>"
            f"<td class='url' style='font-size:0.85rem'>{_escape(f.get('url',''))}</td></tr>"
            for f in js_endpoints[:50]  # cap at 50 for readability
        )
        rows_secrets = "".join(
            f"<tr>"
            f"<td><span class='tag High'>High</span></td>"
            f"<td><strong>{_escape(f.get('type',''))}</strong></td>"
            f"<td class='url'>{_escape(f.get('url',''))}</td>"
            f"<td style='font-family:monospace; font-size:0.85rem; color:var(--sev-high)'>{_escape(f.get('detail',''))}</td>"
            f"</tr>"
            for f in js_secrets
        )

        secret_warning = f"<div style='background:rgba(218,54,51,0.1); border:1px solid var(--sev-critical); border-radius:4px; padding:0.75rem; margin-bottom:1rem; color:var(--sev-critical); font-weight:600;'>[!] JavaScript dosyalarında {len(js_secrets)} adet gömülü secret tespit edildi!</div>" if js_secrets else ""

        js_files_html = f"""
        <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0;">[scroll] JavaScript Dosya Analizi</h3>
            {secret_warning}
            <div style="display:grid; grid-template-columns:repeat(3,1fr); gap:1rem; margin-bottom:1.5rem;">
                <div class="stat-card" style="padding:1rem; text-align:center;">
                    <span class="stat-value" style="font-size:1.5rem; color:var(--accent)">{len(js_files)}</span>
                    <span class="stat-label">Bulunan JS Dosyası</span>
                </div>
                <div class="stat-card" style="padding:1rem; text-align:center;">
                    <span class="stat-value" style="font-size:1.5rem; color:var(--sev-low)">{len(js_endpoints)}</span>
                    <span class="stat-label">Çıkarılan Endpoint</span>
                </div>
                <div class="stat-card" style="padding:1rem; text-align:center;">
                    <span class="stat-value" style="font-size:1.5rem; color:var(--sev-high)">{len(js_secrets)}</span>
                    <span class="stat-label">Tespit Edilen Secret</span>
                </div>
            </div>
            {"<h4>JS Dosyaları</h4><div class='table-container'><table><thead><tr><th>URL</th><th>Bilgi</th></tr></thead><tbody>" + rows_files + "</tbody></table></div>" if rows_files else ""}
            {"<h4 style='margin-top:1rem;'>Gizli Endpoint'ler / API Yolları</h4><div class='table-container'><table><thead><tr><th>Yol</th><th>Bulunduğu Yer</th></tr></thead><tbody>" + rows_endpoints + "</tbody></table></div>" if rows_endpoints else ""}
            {"<h4 style='margin-top:1rem; color:var(--sev-high);'>[!] Gömülü Secret'lar</h4><div class='table-container'><table><thead><tr><th>Severity</th><th>Tür</th><th>Dosya</th><th>Detay</th></tr></thead><tbody>" + rows_secrets + "</tbody></table></div>" if rows_secrets else ""}
        </div>
        """
    return js_files_html


def _build_httpx_html(results):
    """httpx/http_probe canli host tablosu."""
    # --- httpx Probe Results ---
    httpx_html = ""
    httpx_items = results.get("httpx") or results.get("http_probe") or []
    if isinstance(httpx_items, list) and httpx_items:
        _hx_rows = []
        for _hx in httpx_items:
            if not isinstance(_hx, dict):
                continue
            _hx_url = _hx.get("url") or _hx.get("input") or "-"
            _hx_sc  = _hx.get("status_code") or _hx.get("status") or "-"
            _hx_title = _hx.get("title") or _hx.get("webserver") or "-"
            _hx_tech = ", ".join(_hx.get("tech") or _hx.get("technologies") or []) or "-"
            _hx_clen = _hx.get("content_length") or _hx.get("content-length") or "-"
            _sc_color = "var(--sev-low)" if str(_hx_sc).startswith("2") else (
                "var(--sev-medium)" if str(_hx_sc).startswith("3") else (
                "var(--sev-high)" if str(_hx_sc).startswith("4") else (
                "var(--sev-critical)" if str(_hx_sc).startswith("5") else "var(--text-muted)")))
            _hx_rows.append(
                f"<tr>"
                f"<td class='url'><a href='{_escape(_hx_url)}' target='_blank' style='color:var(--accent)'>{_escape(_hx_url)}</a></td>"
                f"<td><span style='font-weight:600; color:{_sc_color}'>{_escape(str(_hx_sc))}</span></td>"
                f"<td style='font-size:0.88rem'>{_escape(_hx_title)}</td>"
                f"<td style='font-size:0.83rem; color:var(--sev-low)'>{_escape(_hx_tech)}</td>"
                f"<td style='font-family:monospace; font-size:0.83rem'>{_escape(str(_hx_clen))}</td>"
                f"</tr>"
            )
        if _hx_rows:
            httpx_html = f"""
            <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
                <h3 style="margin-top:0;">[signal] HTTP Probe Sonuçları — httpx ({len(_hx_rows)} host)</h3>
                <div class="table-container">
                    <table>
                        <thead><tr><th>URL</th><th>Status</th><th>Başlık / Server</th><th>Teknolojiler</th><th>Content-Length</th></tr></thead>
                        <tbody>{''.join(_hx_rows)}</tbody>
                    </table>
                </div>
            </div>
            """
    return httpx_html


def _build_endpoints_html(results):
    """Kesfedilen endpoint (endpoints/katana) ve dizin-isabet tablolari."""
    # --- Keşfedilen Endpoint'ler & Dizinler (crawl + katana + ffuf/feroxbuster) ---
    # KRİTİK FIX: eski `results.get("katana") or results.get("crawl") or
    # results.get("endpoints")` zinciri 'crawl' kovasına düşüyordu — ama 'crawl'
    # endpoint DEĞİL, METADATA tutar ({"browser": {"new": 137}}). url'i olmadığı
    # için filtre hepsini eliyor ve katana_html boş kalıyordu → gerçekte keşfedilen
    # 136 endpoint rapora HİÇ yansımıyordu. Ayrıca ffuf/feroxbuster dizin/yol
    # brute-force sonuçları (gobuster/dirbuster eşdeğeri) 'discovery' kovasına
    # type'sız düşüp bulgu tablosundan eleniyor, hiçbir yerde gösterilmiyordu.
    # Artık tüm gerçek endpoint kaynaklarını URL bazında birleştirip iki ayrı
    # tablo üretiyoruz: (1) keşfedilen endpoint'ler, (2) dizin/yol brute-force.
    katana_html = ""
    _disc_eps = {}

    def _add_ep(_u, _method="GET", _source=""):
        if not _u or not isinstance(_u, str) or "://" not in _u:
            return
        _cur = _disc_eps.get(_u)
        if _cur is None:
            _disc_eps[_u] = {"url": _u, "method": (_method or "GET"), "source": (_source or "")}
        elif _source and _source not in (_cur.get("source") or ""):
            _cur["source"] = (((_cur.get("source") or "") + "," + _source).strip(","))

    for _src_bucket in ("endpoints", "katana"):
        _lst = results.get(_src_bucket)
        if isinstance(_lst, list):
            for _e in _lst:
                if isinstance(_e, str):
                    _add_ep(_e, "GET", "crawl")
                elif isinstance(_e, dict) and _e.get("url"):
                    _add_ep(_e.get("url"), _e.get("method", "GET"),
                            (_e.get("source") or _e.get("tag") or "crawl"))

    # ffuf / feroxbuster dizin & yol brute-force hit'leri (gobuster/dirbuster eşdeğeri)
    _dir_hits = []
    _disc_bucket = results.get("discovery")
    if isinstance(_disc_bucket, list):
        for _e in _disc_bucket:
            if not isinstance(_e, dict):
                continue
            _tool = str(_e.get("tool") or "").lower()
            _u = _e.get("url")
            if _u and _tool in ("ffuf", "feroxbuster") and not (_e.get("type") or _e.get("title")):
                _dir_hits.append({
                    "url": _u,
                    "status": _e.get("status") or _e.get("status_code") or "",
                    "length": _e.get("length") or _e.get("content_length") or _e.get("words") or "",
                    "tool": _e.get("tool") or "",
                })
                _add_ep(_u, _e.get("method", "GET"), _tool)

    if _disc_eps:
        _eps_sorted = sorted(_disc_eps.values(), key=lambda x: x["url"])
        _kat_rows = "".join(
            f"<tr>"
            f"<td class='url' style='font-size:0.85rem'>"
            f"  <a href='{_escape(ep.get('url',''))}' target='_blank' style='color:var(--accent)'>{_escape(ep.get('url',''))}</a>"
            f"</td>"
            f"<td style='font-family:monospace; font-size:0.83rem; color:var(--text-muted)'>{_escape(ep.get('method','GET'))}</td>"
            f"<td style='font-size:0.83rem; color:var(--text-muted)'>{_escape(ep.get('source','') or ep.get('tag',''))}</td>"
            f"</tr>"
            for ep in _eps_sorted[:300]  # cap at 300 for readability
        )
        katana_html += f"""
            <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
                <h3 style="margin-top:0;">[globe] Keşfedilen Endpoint'ler ({len(_disc_eps)} bulundu{', ilk 300 gösteriliyor' if len(_disc_eps) > 300 else ''})</h3>
                <div class="table-container">
                    <table>
                        <thead><tr><th>URL</th><th>Method</th><th>Kaynak</th></tr></thead>
                        <tbody>{_kat_rows}</tbody>
                    </table>
                </div>
            </div>
            """

    if _dir_hits:
        # [Fix-6] DÜRÜSTLÜK: (a) başlık yalnız GERÇEKTEN katkı veren aracı yazsın
        # (eskiden sabit "ffuf / feroxbuster" — feroxbuster 0 sonuç verse bile kredi
        # alıyordu). (b) HEPSİ 403/429 dönen "keşif"ler catch-all WAF gürültüsüdür,
        # onaylı dizin/dosya keşfi DEĞİL — ayrılır. circlecoffee'de 265 ffuf "hit"in
        # tamamı 403 (tek-tip ~33820B WAF bloğu) idi → 265 sahte keşif gösteriliyordu.
        def _hit_blocked(h) -> bool:
            try:
                return int(h.get("status") or 0) in (401, 403, 429)
            except (TypeError, ValueError):
                return False
        _confirmed = [h for h in _dir_hits if not _hit_blocked(h)]
        _blocked = [h for h in _dir_hits if _hit_blocked(h)]
        _tools_used = sorted({str(h.get("tool") or "").strip()
                              for h in _dir_hits if h.get("tool")})
        _tool_label = " / ".join(t for t in _tools_used if t) or "içerik keşfi"

        _blocked_note = ""
        if _blocked:
            _blk_codes = sorted({str(h.get("status") or "?") for h in _blocked})
            _blocked_note = (
                f"<div style='background:rgba(210,153,34,0.1); border:1px solid var(--sev-high); "
                f"border-radius:4px; padding:0.75rem; margin-bottom:1rem; color:var(--text-muted); font-size:0.85rem;'>"
                f"[i] {len(_blocked)} yol denendi ve {'/'.join(_blk_codes)} ile bloklandı — "
                f"bunlar ONAYLI keşif DEĞİL (catch-all WAF her yola aynı yanıtı veriyor olabilir). "
                f"Sayıma yalnız bloklanmamış yanıtlar dahil edildi.</div>"
            )

        _dir_hits_sorted = sorted(_confirmed, key=lambda x: str(x["url"]))
        _dir_rows = "".join(
            f"<tr>"
            f"<td class='url' style='font-size:0.85rem'>"
            f"  <a href='{_escape(str(h.get('url','')))}' target='_blank' style='color:var(--accent)'>{_escape(str(h.get('url','')))}</a>"
            f"</td>"
            f"<td style='font-family:monospace; font-size:0.83rem; color:var(--sev-low)'>{_escape(str(h.get('status','')))}</td>"
            f"<td style='font-family:monospace; font-size:0.83rem; color:var(--text-muted)'>{_escape(str(h.get('length','')))}</td>"
            f"<td style='font-size:0.83rem; color:var(--text-muted)'>{_escape(str(h.get('tool','')))}</td>"
            f"</tr>"
            for h in _dir_hits_sorted[:300]
        )
        if _confirmed:
            _dir_body = f"""
                <h3 style="margin-top:0;">[dir] Keşfedilen Dizinler & Yollar — {_escape(_tool_label)} ({len(_confirmed)} onaylı{', ilk 300 gösteriliyor' if len(_confirmed) > 300 else ''})</h3>
                {_blocked_note}
                <div class="table-container">
                    <table>
                        <thead><tr><th>URL</th><th>HTTP Kodu</th><th>Boyut</th><th>Araç</th></tr></thead>
                        <tbody>{_dir_rows}</tbody>
                    </table>
                </div>"""
        else:
            # Hiç onaylı keşif yok — yalnız WAF/403 gürültüsü. Tabloyu basma, dürüst not.
            _dir_body = f"""
                <h3 style="margin-top:0;">[dir] İçerik Keşfi — {_escape(_tool_label)} (0 onaylı)</h3>
                {_blocked_note}"""
        katana_html += f"""
            <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
                {_dir_body}
            </div>
            """
    return katana_html


def _build_files_html(results):
    """Kesfedilen dosyalar tablosu."""
    # --- Discovered Files Data Prep ---
    files_html = ""
    file_items = results.get("files_discovered") or []
    if isinstance(file_items, list) and file_items:
        sensitive_files = [f for f in file_items if isinstance(f, dict) and f.get("severity") not in ("Info", None, "")]
        all_file_rows = "".join(
            f"<tr>"
            f"<td><span class='tag {_escape(f.get('severity','Info'))}'>{_escape(f.get('severity','Info'))}</span></td>"
            f"<td class='url'><a href='{_escape(f.get('url',''))}' target='_blank' style='color:var(--accent)'>{_escape(f.get('url',''))}</a></td>"
            f"<td style='font-size:0.85rem'>{_escape(f.get('type') or f.get('detail',''))}</td>"
            f"</tr>"
            for f in file_items if isinstance(f, dict) and f.get("url")
        )
        if all_file_rows:
            sen_warn = f"<div style='background:rgba(218,54,51,0.1); border:1px solid var(--sev-critical); border-radius:4px; padding:0.75rem; margin-bottom:1rem; color:var(--sev-critical); font-weight:600;'>[!] {len(sensitive_files)} adet hassas dosya dışarı açık!</div>" if sensitive_files else ""
            files_html = f"""
            <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
                <h3 style="margin-top:0;">[dir] Keşfedilen Dosyalar ({len(file_items)} toplam, {len(sensitive_files)} hassas)</h3>
                {sen_warn}
                <div class="table-container">
                    <table>
                        <thead><tr><th>Severity</th><th>URL</th><th>Tür / Detay</th></tr></thead>
                        <tbody>{all_file_rows}</tbody>
                    </table>
                </div>
            </div>
            """
    return files_html


def _build_subdomain_html(results):
    """Alt alan adi listesi."""
    # --- Subdomain / Domain Info ---
    subdomain_html = ""
    subdomains = set()
    # 1. Collect subdomains from evidence dicts in passive/discovery/final buckets
    for bucket in ("passive", "discovery", "final"):
        for item in (results.get(bucket) or []):
            if not isinstance(item, dict): continue
            _ev_raw = item.get("evidence")
            ev = _ev_raw if isinstance(_ev_raw, dict) else {}
            subs = ev.get("subdomains") or []
            subdomains.update(subs)
    # 2. Collect from dedicated "subdomains" bucket (from _runner_subdomain)
    for item in (results.get("subdomains") or []):
        if isinstance(item, str):
            subdomains.add(item)
        elif isinstance(item, dict):
            sub = item.get("subdomain") or item.get("host") or item.get("url") or item.get("value") or item.get("name")
            if sub:
                subdomains.add(str(sub))
            _ev2 = item.get("evidence")
            _ev2 = _ev2 if isinstance(_ev2, dict) else {}
            for s in (_ev2.get("subdomains") or []):
                subdomains.add(str(s))
    if subdomains:
        sub_rows = "".join(
            f"<tr><td style='font-family:monospace; color:var(--accent)'>{_escape(s)}</td></tr>"
            for s in sorted(subdomains)
        )
        subdomain_html = f"""
        <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0;">[globe] Keşfedilen Subdomain'ler ({len(subdomains)})</h3>
            <div class="table-container">
                <table>
                    <thead><tr><th>Subdomain</th></tr></thead>
                    <tbody>{sub_rows}</tbody>
                </table>
            </div>
        </div>
        """
    return subdomain_html
