"""Oncelik matrisi, grafikler ve duzeltme tablosu.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

import json
from websecure.core.evidence_policy import needs_manual_verification
from websecure.reporters import severity_rank
from websecure.reporters.html_dashboard._common import (
    _escape,
)


def _build_priority_matrix(findings):
    """Zafiyet-tipi bazinda oncelik matrisi (aksiyon alinamaz tipler elenir)."""
    # --- Remediation Priority Matrix ---
    # Düzeltme önerileri — Türkçe açıklama, teknik terimler (CSP, JWT, SameSite…) korunur.
    _REMEDIATION_DB = {
        "sql injection": ("Parametreli sorgu / prepared statement kullan; girdi birleştirmeyi bırak", "Düşük"),
        "sqli": ("Parametreli sorgu / prepared statement kullan; girdi birleştirmeyi bırak", "Düşük"),
        "ssti": ("Kullanıcı kontrollü template render'ı kapat; statik template kullan", "Orta"),
        "template injection": ("Kullanıcı kontrollü template render'ı kapat; statik template kullan", "Orta"),
        "command injection": ("Shell çağrısından kaçın; shell=True yerine subprocess liste argümanı kullan", "Düşük"),
        "cmdi": ("Shell çağrısından kaçın; shell=True yerine subprocess liste argümanı kullan", "Düşük"),
        "xss": ("Tüm kullanıcı verisini output-encode et; sıkı CSP header'ı uygula", "Orta"),
        "cross-site scripting": ("Tüm kullanıcı verisini output-encode et; sıkı CSP header'ı uygula", "Orta"),
        "ssrf": ("Giden bağlantıları allowlist'le; iç metadata endpoint'lerine erişimi engelle", "Orta"),
        "xxe": ("XML parser'da external entity işlemeyi kapat (DTD devre dışı)", "Düşük"),
        "jwt": ("RS256/ES256 kullan; aud/iss/exp doğrula; imza anahtarlarını rotate et", "Orta"),
        "idor": ("Her kaynak erişiminde sunucu tarafı authorization zorla", "Orta"),
        "csrf": ("SameSite=Strict cookie + durum değiştiren her istekte CSRF token", "Düşük"),
        "open redirect": ("Yönlendirme hedeflerini allowlist'le; serbest URL'leri reddet", "Düşük"),
        "security header": ("HSTS, X-Content-Type-Options, X-Frame-Options, CSP header'larını ayarla", "Düşük"),
        "prototype pollution": ("Object.prototype'ı dondur; merge hedeflerinde null-prototype obje kullan", "Orta"),
        "file upload": ("MIME tipini sunucuda doğrula; web root dışında sakla; dosyaları yeniden adlandır", "Orta"),
        "mass assignment": ("Atanabilir alanlar için açık allow-list kullan; fazladan parametreyi reddet", "Düşük"),
        "nosql": ("Tipli sorgu builder kullan; kullanıcı girdisini sorguya asla interpolate etme", "Düşük"),
        "graphql": ("Production'da introspection'ı kapat; query depth/cost limiti uygula", "Düşük"),
        "request smuggling": ("HTTP/1.1 header'larını normalize et; mümkünse uçtan uca HTTP/2 kullan", "Yüksek"),
        "race condition": ("Kritik bölümlerde atomik işlem / advisory lock kullan", "Yüksek"),
        "tls": ("TLS 1.2+'ye yükselt; SSLv3/TLS 1.0'ı kapat; süresi dolan sertifikaları yenile", "Düşük"),
        "certificate": ("Sertifikayı yenile; güvenilir CA kullan; HSTS preloading etkinleştir", "Düşük"),
        "weak cipher": ("Zayıf/NULL cipher suite'leri kapat; sadece güçlü AEAD cipher'lara izin ver", "Düşük"),
        "clickjacking": ("X-Frame-Options: DENY veya CSP frame-ancestors 'none' uygula", "Düşük"),
        "cors": ("Origin'i allowlist'le; Access-Control-Allow-Origin'de wildcard + credentials kullanma", "Düşük"),
        "teknoloji": ("Sunucu/framework sürüm header'larını gizle; güncel yamalarda kal", "Düşük"),
        "web crawler": ("Keşfedilen endpoint'leri gözden geçir; gereksiz/eski olanları yetkilendir veya kaldır", "Düşük"),
        "api endpoint": ("Keşfedilen API endpoint'lerinde authentication/authorization doğrula", "Düşük"),
    }
    _EFFORT_COLOR = {"Düşük": "var(--sev-low)", "Orta": "var(--sev-medium)", "Yüksek": "var(--sev-high)"}

    # Build type -> {max_sev, count, advice, effort}
    type_map = {}
    for f in findings:
        raw_type = f["type"].split(" (")[0] if " (" in f["type"] else f["type"]
        entry = type_map.setdefault(raw_type, {"count": 0, "max_sev": 0, "sev_label": "Info",
                                               "examples": [], "confirmed": 0})
        entry["count"] += 1
        # Kanıt standardı (O6a): kanıtsız bulgu matrise girmez → "Manuel doğrulama" bölümü.
        if not needs_manual_verification(f.get("detail") if isinstance(f.get("detail"), dict) else {}):
            entry["confirmed"] += 1
            sev_rank = severity_rank(f["severity"])
            if sev_rank > entry["max_sev"]:
                entry["max_sev"] = sev_rank
                entry["sev_label"] = f["severity"]
            if len(entry["examples"]) < 8:
                entry["examples"].append({
                    "url": f.get("url") or "-",
                    "param": f.get("param") or "-",
                    "severity": f.get("severity") or "Info",
                    "method": f.get("method") or "GET",
                })
        # Lookup advice
        if "advice" not in entry:
            key_lower = raw_type.lower()
            for kw, (adv, eff) in _REMEDIATION_DB.items():
                if kw in key_lower:
                    entry["advice"] = adv
                    entry["effort"] = eff
                    break
        entry.setdefault("advice", "OWASP rehberine göre incele ve düzelt")
        entry.setdefault("effort", "Orta")

    # --- Matristen BİLGİLENDİRİCİ / POZİTİF / TANI girdilerini ELE ---
    # "Öncelikli Düzeltme Matrisi" YALNIZ düzeltilecek zafiyetleri göstermeli.
    # Kullanıcı haklı: "Certificate Valid" (sertifika GEÇERLİ = İYİ) için "yenile",
    # "WAF Detected" (WAF VAR = koruma) için "OWASP'a bak", "Vercel arkasında origin
    # IP bulunamadı" (tarama TANISI, URL bile yok) için "düzeltme önerisi" SAÇMA —
    # bunlar zafiyet değildir; rapor alıcısı "bu URL'nin nesini düzelteyim?" der.
    # (a) Zafiyet OLMAYAN tip kalıpları (pozitif/tanı/gözlem) her severity'de elenir.
    # (b) Info severity bir DÜZELTME ÖNCELİĞİ değildir → matristen çıkar (bulgu tam
    #     bulgu tablosunda durmaya devam eder, yalnız "öncelikli düzelt" listesinde değil).
    _NON_REMEDIABLE_TYPES = (
        "certificate valid", "valid certificate", "cert valid", "geçerli sertifika",
        "waf detected", "waf:", "waf generic", "waf davran", "waf bypass",
        "waf tespit", "not blocking", "bloklamıyor",
        "origin ip bulunamad", "arkasında —", "arkasinda -", "arkasında -",
        "origin bulunamad", "tech profile", "tech_profile", "teknoloji tespit",
        "technology detected", "fingerprint",
    )

    def _matrix_excluded(_vtype: str, _sev_label: str) -> bool:
        tl = (_vtype or "").lower()
        if any(p in tl for p in _NON_REMEDIABLE_TYPES):
            return True
        if str(_sev_label or "").strip().lower() in ("info", "informational", "bilgi", "bilgilendirme"):
            return True
        return False

    _matrix_items = [(t, i) for t, i in type_map.items()
                     if i.get("confirmed") and not _matrix_excluded(t, i.get("sev_label", "Info"))]
    priority_rows = sorted(_matrix_items, key=lambda x: (-x[1]["max_sev"], -x[1]["count"]))
    return _EFFORT_COLOR, _matrix_items, priority_rows, type_map


def _build_charts_html(stats, total_issues, type_map):
    """Severity donut + en sik tip cubuk grafigi (SVG)."""
    # -----------------------------------------------------------------------
    # Inline SVG charts — canlı veriden üretilir (statik Matplotlib PNG yerine).
    #   Sol: Risk Seviyesi Dağılımı (donut)
    #   Sağ: En Sık Görülen Bulgu Türleri (yatay bar) — "başarısız grafiği"nin
    #        yerine geçer; pentestçiye gerçek değer veren bir özet.
    # -----------------------------------------------------------------------
    import math as _math
    _SEV_COLORS = {
        "Critical": "#da3633", "High": "#d29922", "Medium": "#db6d28",
        "Low": "#3fb950", "Info": "#8b949e",
    }
    _sev_chart = [(s, stats.get(s, 0), _SEV_COLORS[s])
                  for s in ("Critical", "High", "Medium", "Low", "Info")]
    _sev_total = sum(c for _, c, _ in _sev_chart) or 1
    _R = 70.0
    _CIRC = 2 * _math.pi * _R
    _seg_svg = ""
    _legend_rows = ""
    _acc = 0.0
    for _name, _cnt, _col in _sev_chart:
        _frac = _cnt / _sev_total
        if _cnt > 0:
            _seg = _frac * _CIRC
            _seg_svg += (
                f'<circle cx="100" cy="100" r="{_R:.1f}" fill="none" stroke="{_col}" '
                f'stroke-width="26" stroke-dasharray="{_seg:.2f} {_CIRC - _seg:.2f}" '
                f'stroke-dashoffset="{-_acc:.2f}" transform="rotate(-90 100 100)">'
                f'<title>{_name}: {_cnt}</title></circle>'
            )
            _acc += _seg
        _legend_rows += (
            f'<div style="display:flex;align-items:center;gap:8px;font-size:0.85rem;margin:3px 0;">'
            f'<span style="width:11px;height:11px;border-radius:2px;background:{_col};display:inline-block;flex:0 0 auto;"></span>'
            f'<span style="color:var(--text-main);min-width:64px;">{_name}</span>'
            f'<span style="color:var(--text-muted);">{_cnt} ({100*_frac:.1f}%)</span>'
            f'</div>'
        )
    _donut = (
        f'<svg viewBox="0 0 200 200" width="200" height="200" style="display:block;margin:0 auto;">'
        f'<circle cx="100" cy="100" r="{_R:.1f}" fill="none" stroke="var(--bg-body)" stroke-width="26"></circle>'
        f'{_seg_svg}'
        f'<text x="100" y="94" text-anchor="middle" font-size="34" font-weight="700" fill="var(--text-main)">{total_issues}</text>'
        f'<text x="100" y="116" text-anchor="middle" font-size="12" fill="var(--text-muted)">BULGU</text>'
        f'</svg>'
    )

    # Top vulnerability types (by count) — yatay bar
    _by_count = sorted(type_map.items(), key=lambda x: -x[1]["count"])[:8]
    _max_cnt = max((info["count"] for _, info in _by_count), default=1) or 1
    _bars = ""
    if _by_count:
        for _vt, _info in _by_count:
            _w = max(4.0, 100.0 * _info["count"] / _max_cnt)
            _bc = _SEV_COLORS.get(_info["sev_label"], "#8b949e")
            _vt_short = _vt if len(_vt) <= 34 else _vt[:31] + "…"
            _bars += (
                f'<div style="margin:7px 0;cursor:pointer;" onclick="filterByType({_escape(json.dumps(_vt))})" '
                f'title="Bu türe göre filtrele: {_escape(_vt)}">'
                f'<div style="display:flex;justify-content:space-between;font-size:0.8rem;margin-bottom:2px;">'
                f'<span style="color:var(--text-main);">{_escape(_vt_short)}</span>'
                f'<span style="color:var(--text-muted);font-weight:600;">{_info["count"]}</span></div>'
                f'<div style="background:var(--bg-body);border-radius:4px;height:12px;overflow:hidden;">'
                f'<div style="width:{_w:.1f}%;height:100%;background:{_bc};border-radius:4px;"></div>'
                f'</div></div>'
            )
    else:
        _bars = '<p style="color:var(--text-muted);font-size:0.88rem;">Görüntülenecek bulgu türü yok.</p>'

    charts_html = f"""
    <div class="gallery">
        <div class="card chart-card" style="text-align:left;">
            <h3 style="margin-top:0;">Risk Seviyesi Dağılımı</h3>
            <div style="display:flex;flex-wrap:wrap;align-items:center;gap:1.5rem;justify-content:center;">
                <div>{_donut}</div>
                <div style="min-width:180px;">{_legend_rows}</div>
            </div>
        </div>
        <div class="card chart-card" style="text-align:left;">
            <h3 style="margin-top:0;">En Sık Görülen Bulgu Türleri</h3>
            <p style="color:var(--text-muted);font-size:0.82rem;margin:0 0 0.75rem;">Bir bara tıkla → tabloyu o türe göre filtreler.</p>
            {_bars}
        </div>
    </div>
    """
    return charts_html


def _build_remediation_html(_EFFORT_COLOR, _matrix_items, priority_rows, type_map):
    """Duzeltme matrisi tablosu."""
    _rem_rows_html = ""
    for rank, (vtype, info) in enumerate(priority_rows[:25], 1):
        sev_lbl = info["sev_label"]
        effort  = info["effort"]
        ec      = _EFFORT_COLOR.get(effort, "var(--text-muted)")
        # Safe JS string: use JSON encoding to avoid quote/special-char issues
        # json.dumps çift-tırnak üretir ("...") — onclick="..." ÇİFT-tırnak attribute'u
        # içinde ham bırakılırsa attribute'u kırar (onclick="filterByType(" + serbest
        # "Weak Cipher Suite" + ")"). _escape ile " → &quot; yapılır; tarayıcı attribute'u
        # çözerken &quot;'i " 'ye geri çevirir → JS doğru string'i alır. Tıkla-filtrele çalışır.
        vtype_js = _escape(json.dumps(vtype))
        sev_js   = _escape(json.dumps(sev_lbl))

        # Açılır detay satırı — etkilenen URL/parametre örnekleri ("oklara bilgi koy")
        _ex_rows = ""
        for _ex in info.get("examples", []):
            _ex_url = _ex.get("url") or "-"
            _ex_url_html = (
                f"<a href='{_escape(_ex_url)}' target='_blank' rel='noopener' style='color:var(--accent);text-decoration:none;'>{_escape(_ex_url)}</a>"
                if _ex_url and _ex_url != "-" else "-"
            )
            _ex_rows += (
                f"<tr>"
                f"<td><span class='tag {_escape(_ex.get('severity','Info'))}'>{_escape(_ex.get('severity','Info'))}</span></td>"
                f"<td class='method'>{_escape(_ex.get('method','GET'))}</td>"
                f"<td class='url' style='font-size:0.82rem'>{_ex_url_html}</td>"
                f"<td><code style='font-size:0.8rem;color:var(--sev-high)'>{_escape(_ex.get('param','-'))}</code></td>"
                f"</tr>"
            )
        _detail_block = (
            f"<div style='padding:0.5rem 0;'>"
            f"<div style='font-size:0.8rem;color:var(--text-muted);margin-bottom:6px;'>"
            f"Etkilenen yerler (ilk {len(info.get('examples', []))} örnek):</div>"
            f"<table style='width:100%;'><thead><tr>"
            f"<th width='90'>Severity</th><th width='70'>Method</th><th>URL</th><th width='130'>Parametre</th>"
            f"</tr></thead><tbody>{_ex_rows}</tbody></table>"
            f"<div style='margin-top:8px;'>"
            f"<button class='btn' style='font-size:0.78rem;padding:3px 10px;' onclick=\"filterByType({vtype_js})\">Tabloda hepsini filtrele &#8594;</button>"
            f"</div></div>"
        )

        _rem_rows_html += (
            f"<tr class='rem-main' onclick=\"toggleRemRow({rank})\" style='cursor:pointer;'>"
            f"<td style='text-align:center; color:var(--text-muted); font-weight:600'>{rank}</td>"
            f"<td style='font-weight:500;'>"
            f"  <span class='rem-caret' id='rem-caret-{rank}' style='display:inline-block;color:var(--accent);transition:transform 0.15s;font-size:0.8rem;'>&#9654;</span> "
            f"  {_escape(vtype)}"
            f"</td>"
            f"<td onclick=\"event.stopPropagation();filterBySeverity({sev_js})\" "
            f"    title='Sadece {_escape(sev_lbl)} bulguları filtrele' style='cursor:pointer;'>"
            f"  <span class='tag {_escape(sev_lbl)}'>{_escape(sev_lbl)}</span>"
            f"</td>"
            f"<td style='text-align:center; color:var(--accent); font-weight:600'>{info['count']}</td>"
            f"<td style='font-size:0.88rem; color:var(--text-muted)'>{_escape(info['advice'])}</td>"
            f"<td style='font-weight:600; color:{ec}'>{_escape(effort)}</td>"
            f"</tr>"
            f"<tr class='rem-detail' id='rem-detail-{rank}' style='display:none;'>"
            f"<td colspan='6' style='background:var(--bg-body);'>{_detail_block}</td>"
            f"</tr>"
        )

    remediation_html = ""
    if _rem_rows_html:
        remediation_html = f"""
        <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0;">[target] Öncelikli Düzeltme Matrisi</h3>
            <p style="color:var(--text-muted); font-size:0.88rem; margin:0 0 1rem;">
                Önem (severity) ve sıklığa göre sıralı — önce Critical/High olanları düzelt.
                <strong style="color:var(--text-main);">Satıra tıkla</strong> → etkilenen URL/parametreleri aç;
                <strong style="color:var(--text-main);">severity etiketine tıkla</strong> → tabloyu o seviyeye filtrele.
                <em>Çözüm Eforu</em> = düzeltmenin geliştirici maliyeti (severity ile aynı şey değildir).
                <br><span style="color:var(--text-muted);">Not: WAF/sertifika/teknoloji gibi bilgilendirici gözlemler ZAFİYET değildir; bu matriste yer almaz.</span>
            </p>
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th width="40">#</th>
                            <th>Zafiyet Türü</th>
                            <th width="100">Maks. Severity</th>
                            <th width="60">Adet</th>
                            <th>Önerilen Çözüm</th>
                            <th width="110">Çözüm Eforu</th>
                        </tr>
                    </thead>
                    <tbody>{_rem_rows_html}</tbody>
                </table>
            </div>
        </div>
        """
    else:
        # MATRİS BOŞ → DÜRÜST SÖYLE. Eskiden boş kalınca bölüm tamamen kayboluyordu;
        # ama daha kötüsü, filtre yokken Info/pozitif/tanı (Certificate Valid, WAF
        # Detected, "origin IP bulunamadı") "düzeltilecek zafiyet" gibi listeleniyordu.
        # Artık: düzeltilecek gerçek zafiyet yoksa bunu açıkça yaz; bilgilendirici
        # gözlemleri "zafiyet değildir" diye ayır (rapor alıcısı yanılmasın).
        _info_obs = max(0, len(type_map) - len(_matrix_items))
        _obs_line = (
            f"<br>Taramada <strong>{_info_obs} bilgilendirici gözlem</strong> "
            f"(WAF varlığı, geçerli sertifika, teknoloji tespiti, CDN/origin notu) "
            f"toplandı — <strong>bunlar zafiyet DEĞİLDİR, düzeltme gerektirmez</strong>; "
            f"aşağıdaki tam bulgu tablosunda görülebilir."
            if _info_obs else ""
        )
        remediation_html = f"""
        <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0;">[target] Öncelikli Düzeltme Matrisi</h3>
            <p style="color:var(--text-main); font-size:0.92rem; margin:0;">
                <span style="color:var(--sev-low); font-weight:600;">&#10003; Düzeltilecek (Low ve üzeri) onaylı zafiyet bulunamadı.</span>
                {_obs_line}
            </p>
        </div>
        """
    return remediation_html


def _build_manual_verification_html(findings):
    """Kanıt standardını karşılamayan bulgular — "Manuel doğrulama gerekli" bölümü (O6a).

    Bu bulgular silinmez (tam tabloda da durur) ama Düzeltme Matrisi'ne girmez;
    şiddeti kanıtsız olduğu için bir kademe düşürülmüştür (asıl değer gösterilir).
    """
    rows = []
    for f in findings:
        detail = f.get("detail") if isinstance(f.get("detail"), dict) else {}
        if not needs_manual_verification(detail):
            continue
        sev = f.get("severity") or "Info"
        orig = detail.get("original_severity")
        sev_cell = f"<span class='tag {_escape(sev)}'>{_escape(sev)}</span>"
        if orig and orig != sev:
            sev_cell += f" <span style='color:var(--text-muted)'>(asıl: {_escape(orig)})</span>"
        rows.append(
            "<tr>"
            f"<td>{_escape(f['type'].rsplit(' (', 1)[0])}</td>"
            f"<td style='word-break:break-all'>{_escape(f.get('url') or '-')}</td>"
            f"<td>{_escape(f.get('param') or '-')}</td>"
            f"<td>{sev_cell}</td>"
            f"<td style='font-size:0.85rem; color:var(--text-muted)'>"
            f"{_escape(detail.get('verification_note') or 'Kesin kanıt yok.')}</td>"
            "</tr>"
        )
    if not rows:
        return ""
    return f"""
        <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0;">[?] Manuel Doğrulama Gerekli ({len(rows)})</h3>
            <p style="color:var(--text-muted); font-size:0.88rem; margin:0 0 1rem;">
                Bu bulgular için tarayıcı <strong style="color:var(--text-main);">kesin kanıt</strong>
                (OOB callback, dosya imzası, komut çıktısı, DB hatası, yürütme) toplayamadı.
                Şiddetleri bir kademe düşürüldü ve Düzeltme Matrisi'ne alınmadı — elle doğrulayın.
            </p>
            <div class="table-container">
                <table>
                    <thead><tr><th>Zafiyet Türü</th><th>URL</th><th width="120">Parametre</th>
                    <th width="170">Severity</th><th>Not</th></tr></thead>
                    <tbody>{''.join(rows)}</tbody>
                </table>
            </div>
        </div>
        """
