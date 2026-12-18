"""Altyapi bolumleri: nmap portlari, WAF rozeti, TLS sertifikasi (+ nmap ssl-cert ayristirici).

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

import re
from datetime import datetime
from websecure.reporters.html_dashboard._common import (
    _escape,
    _logger,
)


# ---------------------------------------------------------------------------
# Helper: parse nmap ssl-cert script text into a cert dict.
# Used as fallback when results["tls"]["certificate"] is absent.
# ---------------------------------------------------------------------------
def _parse_nmap_ssl_cert(text: str) -> dict:
    """Parse nmap ssl-cert NSE script output into a cert dict for ssl_html."""
    cert: dict = {}
    for line in text.splitlines():
        line = line.strip()
        lower = line.lower()

        if lower.startswith("subject:"):
            m = re.search(r"commonName\s*=\s*([^/,\n]+)", line, re.I)
            if m:
                cert["subject_CN"] = m.group(1).strip()

        elif lower.startswith("issuer:"):
            m = re.search(r"commonName\s*=\s*([^/,\n]+)", line, re.I)
            if m:
                cert["issuer_CN"] = m.group(1).strip()
            m2 = re.search(r"organizationName\s*=\s*([^/,\n]+)", line, re.I)
            if m2:
                cert["issuer_O"] = m2.group(1).strip()

        elif re.match(r"not valid before\s*:", line, re.I):
            ts = line.split(":", 1)[1].strip()
            cert["not_before"] = ts

        elif re.match(r"not valid after\s*:", line, re.I):
            ts = line.split(":", 1)[1].strip()
            cert["not_after"] = ts
            try:
                exp = datetime.fromisoformat(
                    ts.rstrip("Z").replace(" ", "T").split("+")[0]
                )
                cert["days_remaining"] = (datetime.now().date() - exp.date()).days * -1
            except Exception as _fix_e:
                _logger.debug(f"[reporters.html_dashboard] {type(_fix_e).__name__}: {_fix_e!r}")

        elif lower.startswith("sig_algo:") or lower.startswith("signature algorithm:"):
            cert["sig_algo"] = line.split(":", 1)[1].strip()

        elif lower.startswith("sha-1:") or lower.startswith("sha1:"):
            cert["fingerprint"] = line.split(":", 1)[1].strip()

        elif lower.startswith("sha-256:") or lower.startswith("sha256:"):
            cert.setdefault("fingerprint", line.split(":", 1)[1].strip())

        elif re.match(r"subject alt(ernative)? name", line, re.I):
            san_raw = line.split(":", 1)[1].strip() if ":" in line else ""
            san_list = [
                s.strip().split(":")[-1]
                for s in san_raw.split(",")
                if re.match(r"\s*(DNS|IP)\s*:", s, re.I)
            ]
            if san_list:
                cert["san"] = san_list

    # nmap çoğu zaman issuer/pubkey satırlarını boş bırakır ama PEM gömülüdür.
    # cryptography varsa PEM'i çözüp issuer (CA), imza algoritması ve anahtar
    # boyutunu doldur — "veriler tam gelsin" hedefi.
    if not cert.get("issuer_CN"):
        _pem_m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
        if _pem_m:
            try:
                from cryptography import x509 as _x509
                _c = _x509.load_pem_x509_certificate(_pem_m.group(0).encode())
                def _attr(name_obj, oid):
                    try:
                        vals = name_obj.get_attributes_for_oid(oid)
                        return vals[0].value if vals else ""
                    except Exception as _swallowed:
                        _logger.debug("%s yutuldu: %r", "reporters.html_dashboard._infra._attr", _swallowed)
                        return ""
                from cryptography.x509.oid import NameOID as _NameOID
                _icn = _attr(_c.issuer, _NameOID.COMMON_NAME)
                _ion = _attr(_c.issuer, _NameOID.ORGANIZATION_NAME)
                if _icn:
                    cert["issuer_CN"] = _icn
                if _ion:
                    cert["issuer_O"] = _ion
                if not cert.get("subject_CN"):
                    _scn = _attr(_c.subject, _NameOID.COMMON_NAME)
                    if _scn:
                        cert["subject_CN"] = _scn
                if not cert.get("sig_algo") and getattr(_c, "signature_algorithm_oid", None):
                    cert["sig_algo"] = _c.signature_algorithm_oid._name
                try:
                    # Ed25519/Ed448 anahtarlarında key_size yok (AttributeError yutulmasın).
                    _ks = getattr(_c.public_key(), "key_size", None)
                    if _ks:
                        cert["key_bits"] = int(_ks)
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "reporters.html_dashboard._infra._parse_nmap_ssl_cert", _swallowed)
            except Exception as _pem_e:
                _logger.debug(f"[reporters.html_dashboard] PEM decode skipped: {_pem_e!r}")

    if cert.get("subject_CN") or cert.get("not_after"):
        cert.setdefault("valid", True)
        cert.setdefault(
            "self_signed",
            bool(cert.get("issuer_CN"))
            and cert.get("subject_CN", "").lower() == cert.get("issuer_CN", "").lower(),
        )
    return cert


def _build_ports_html(results, findings):
    """nmap port tablosu (port_scan/ports/portscan kaynaklari normalize edilir)."""
    # --- Ports Data Prep ---
    ports_html = ""
    nmap_data = results.get("nmap") or results.get("port_scan") or results.get("ports") or []
    # Try bucket results directly
    if not nmap_data:
        _bkt_nmap = results.get("_buckets", {}).get("nmap") or []
        if isinstance(_bkt_nmap, list):
            nmap_data = _bkt_nmap
    # Fallback: extract port records from findings we already collected via all_buckets
    if not nmap_data:
        nmap_data = [
            f["detail"] for f in findings
            if isinstance(f.get("detail"), dict)
            and f["detail"].get("port")
            and ("(nmap)" in f.get("type", "") or "(portscan)" in f.get("type", ""))
        ]
    # Normalize: ensure every item is a dict with expected keys
    _nmap_norm = []
    for _nd in nmap_data:
        if not isinstance(_nd, dict):
            continue
        # Items might have "ip" but not "host"
        if not _nd.get("host"):
            _nd = dict(_nd)
            _nd["host"] = _nd.get("ip") or _nd.get("hostname") or "-"
        # Items might have "protocol" but not "proto"
        if not _nd.get("proto"):
            _nd = dict(_nd)
            _nd["proto"] = _nd.get("protocol") or "tcp"
        _nmap_norm.append(_nd)
    nmap_data = _nmap_norm

    nmap_ran = bool(nmap_data) or bool(results.get("port_scan_summary")) or bool(results.get("open_ports"))

    if isinstance(nmap_data, list):
        rows = []
        for p in nmap_data:
             if not isinstance(p, dict): continue
             # Normalize fields
             host = p.get("host") or p.get("ip") or p.get("hostname") or "-"
             port = p.get("port") or p.get("dst_port") or "-"
             proto = p.get("proto") or p.get("protocol") or "tcp"
             service = p.get("service") or p.get("name") or "-"
             product = p.get("product") or ""
             version = p.get("version") or ""
             svc_label = f"{service}{' '+product if product else ''}{' '+version if version else ''}".strip()
             state = p.get("state") or "open"

             if "open" in str(state).lower():
                 # Build collapsible details from NSE scripts
                 _scripts = p.get("scripts") or {}
                 _detail_parts = []

                 def _first_line(text, *needles, limit=120):
                     for _l in str(text).split("\n"):
                         _ls = _l.strip()
                         if not _ls:
                             continue
                         if not needles or any(n.lower() in _ls.lower() for n in needles):
                             return _ls[:limit]
                     return ""

                 # Üst düzey servis bilgisi (CPE / OS guess)
                 _cpe = p.get("cpe")
                 if _cpe:
                     _cpe_s = ", ".join(_cpe) if isinstance(_cpe, list) else str(_cpe)
                     _detail_parts.append(f"<b>CPE:</b> {_escape(_cpe_s[:160])}")
                 if p.get("os_guess"):
                     _detail_parts.append(f"<b>OS Tahmini:</b> {_escape(str(p['os_guess'])[:120])}")

                 if "http-title" in _scripts:
                     _detail_parts.append(f"<b>Başlık:</b> {_escape(_scripts['http-title'][:120])}")

                 _srv = _scripts.get("http-server-header") or _first_line(_scripts.get("http-headers", ""), "Server:")
                 if _srv:
                     _detail_parts.append(f"<b>Server:</b> {_escape(str(_srv)[:120])}")

                 if "http-security-headers" in _scripts:
                     _sh = [l.strip() for l in str(_scripts["http-security-headers"]).split("\n") if l.strip()]
                     if _sh:
                         _detail_parts.append(
                             "<b>Güvenlik Header'ları:</b><br>" +
                             "<br>".join(_escape(l[:90]) for l in _sh[:8])
                         )

                 if "ssl-cert" in _scripts:
                     _cert_lines = [l.strip() for l in _scripts["ssl-cert"].split("\n")
                                    if any(k in l for k in ("commonName", "Not valid", "Subject:", "Issuer:", "Public Key", "bits"))]
                     if _cert_lines:
                         _detail_parts.append("<b>SSL Sertifikası:</b><br>" + "<br>".join(_escape(l[:110]) for l in _cert_lines[:7]))

                 if "ssl-enum-ciphers" in _scripts:
                     _ct = _scripts["ssl-enum-ciphers"]
                     _ls = _first_line(_ct, "least strength")
                     _tv = _first_line(_ct, "TLSv", "SSLv")
                     _cipher_summary = " | ".join(x for x in [_tv, _ls] if x)
                     if _cipher_summary:
                         _detail_parts.append(f"<b>TLS Cipher:</b> {_escape(_cipher_summary)}")

                 if "ssl-date" in _scripts:
                     _sd = _first_line(_scripts["ssl-date"])
                     if _sd:
                         _detail_parts.append(f"<b>Sunucu Saati (TLS):</b> {_escape(_sd)}")

                 _geo = _scripts.get("ip-geolocation-geoplugin") or _scripts.get("ip-geolocation-maxmind")
                 if _geo:
                     _geo_lines = [l.strip() for l in str(_geo).split("\n") if l.strip() and "coordinates" not in l.lower()]
                     if _geo_lines:
                         _detail_parts.append("<b>Coğrafi Konum:</b> " + _escape(" / ".join(_geo_lines[:3])[:160]))

                 _asn = _scripts.get("asn-query")
                 if _asn:
                     _asn_l = _first_line(_asn, "BGP", "Country", "Origin", "AS")
                     if _asn_l:
                         _detail_parts.append(f"<b>ASN:</b> {_escape(_asn_l[:160])}")

                 _whois = _scripts.get("whois-ip")
                 if _whois:
                     _wl = _first_line(_whois, "Organization", "OrgName", "netname", "descr", "inetnum")
                     if _wl:
                         _detail_parts.append(f"<b>WHOIS:</b> {_escape(_wl[:160])}")

                 for _sid in ("ssl-heartbleed", "ssl-poodle", "ssl-ccs-injection"):
                     if _sid in _scripts and "VULNERABLE" in str(_scripts[_sid]).upper():
                         _detail_parts.append(f"<b style='color:var(--sev-critical)'>ZAFİYET: {_escape(_sid)}</b>")

                 # Geriye kalan, henüz gösterilmeyen script'leri de ham olarak ekle
                 _shown = {"http-title", "http-server-header", "http-headers", "http-security-headers",
                           "ssl-cert", "ssl-enum-ciphers", "ssl-date", "ip-geolocation-geoplugin",
                           "ip-geolocation-maxmind", "asn-query", "whois-ip", "ssl-heartbleed",
                           "ssl-poodle", "ssl-ccs-injection", "port-states", "fingerprint-strings"}
                 _extra = []
                 for _sk, _sv in _scripts.items():
                     if _sk in _shown:
                         continue
                     _line = _first_line(_sv)
                     if _line:
                         _extra.append(f"<b>{_escape(_sk)}:</b> {_escape(_line[:120])}")
                 if _extra:
                     _detail_parts.append("<br>".join(_extra[:6]))

                 _details_html = ""
                 if _detail_parts:
                     _inner = "<br><br>".join(_detail_parts)
                     _details_html = (
                         f"<details style='cursor:pointer'>"
                         f"<summary style='color:var(--accent);font-size:0.8rem;list-style:none'>&#9656; ayrıntılar</summary>"
                         f"<div style='font-size:0.78rem;margin-top:6px;line-height:1.6;color:var(--text-muted)'>{_inner}</div>"
                         f"</details>"
                     )

                 rows.append(
                     f"<tr>"
                     f"<td style='font-family:monospace'>{_escape(host)}</td>"
                     f"<td style='font-weight:600; color:var(--accent)'>{port}</td>"
                     f"<td><span style='font-size:0.8rem; color:var(--text-muted)'>{_escape(proto)}</span></td>"
                     f"<td>{_escape(svc_label)}</td>"
                     f"<td><span class='tag Low'>{_escape(state)}</span></td>"
                     f"<td style='max-width:320px'>{_details_html}</td>"
                     f"</tr>"
                 )

        if rows:
             ports_html = f"""
             <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
                <h3 style="margin-top:0;">[web] Açık Portlar — Nmap ({len(rows)} bulundu)</h3>
                <div class="table-container">
                    <table>
                        <thead><tr><th>Host</th><th>Port</th><th>Proto</th><th>Servis</th><th>Durum</th><th>Ayrıntılar</th></tr></thead>
                        <tbody>{''.join(rows)}</tbody>
                    </table>
                </div>
             </div>
             """
        else:
             # Nmap ran but found no open ports — show the section with a notice
             _no_ports_msg = "Nmap taraması tamamlandı — açık port bulunamadı." if nmap_ran else "Nmap taraması çalıştırılmadı veya veri bulunamadı."
             ports_html = f"""
             <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
                <h3 style="margin-top:0;">[web] Port Taraması — Nmap</h3>
                <p style="color:var(--text-muted); font-size:0.9rem; margin:0;">
                    <span style="color:var(--sev-low)">&#9632;</span> {_escape(_no_ports_msg)}
                </p>
             </div>
             """
    return nmap_data, ports_html


def _build_waf_badge(results):
    """WAF tespit rozeti."""
    # --- WAF Detection Status ---
    # Birincil kaynak: results["waf_detection"]; yedek: results["waf"] kovası (son kayıt).
    waf_raw = results.get("waf_detection") or {}
    if isinstance(waf_raw, list):
        waf_raw = next((x for x in waf_raw if isinstance(x, dict)), {})
    if not waf_raw:
        _waf_bucket = results.get("waf") or []
        if isinstance(_waf_bucket, list):
            # En yüksek confidence'lı / detected olan kaydı seç
            _cand = [x for x in _waf_bucket if isinstance(x, dict)]
            waf_raw = next((x for x in _cand if x.get("detected")),
                           (_cand[-1] if _cand else {}))
        elif isinstance(_waf_bucket, dict):
            waf_raw = _waf_bucket
    waf_detected = bool(waf_raw.get("detected"))
    _waf_vendor = waf_raw.get("vendor") or "Yok"
    if isinstance(_waf_vendor, str) and _waf_vendor.lower() in ("unknown", "none", ""):
        _waf_vendor = "Bilinmiyor" if waf_detected else "Yok"
    waf_confidence = waf_raw.get("confidence") or 0.0
    waf_badge_color = "var(--sev-critical)" if waf_detected else "var(--sev-low)"
    try:
        _wc = int(float(waf_confidence) * 100)
    except (TypeError, ValueError):
        _wc = 0
    waf_label = f"{_escape(_waf_vendor)} ({_wc}%)" if waf_detected else "Tespit Edilmedi"
    return waf_badge_color, waf_label


def _build_ssl_html(results, nmap_data):
    """TLS sertifika karti (tls kovasi, yoksa nmap ssl-cert ciktisi)."""
    # --- SSL Data Prep ---
    ssl_html = ""
    tls_raw = results.get("tls") or {}
    # tls may be a list (from add_result) or a single dict
    if isinstance(tls_raw, list):
        tls_data = next((x for x in tls_raw if isinstance(x, dict) and "certificate" in x), {})
    else:
        tls_data = tls_raw
    # TLS fazının sakladığı sertifika özeti önceliklidir (scan_tls → tls_certificate).
    _tc = results.get("tls_certificate")
    cert = (_tc if isinstance(_tc, dict) else None) or tls_data.get("certificate") or {}

    # -------------------------------------------------------------------
    # Fallback: build cert dict from nmap ssl-cert script output when the
    # tls results bucket has no "certificate" key (common when only nmap
    # ran and the dedicated TLS scanner was skipped / timed out).
    # nmap_data is already normalised a few hundred lines above.
    # -------------------------------------------------------------------
    if not cert and isinstance(nmap_data, list):
        for _np in nmap_data:
            if not isinstance(_np, dict):
                continue
            _scripts = _np.get("scripts") or {}
            _ssl_text = _scripts.get("ssl-cert") or ""
            if not _ssl_text:
                continue
            _nc = _parse_nmap_ssl_cert(_ssl_text)
            if not _nc:
                continue
            cert = _nc
            # Augment with TLS versions + cipher sample from ssl-enum-ciphers
            _enum_text = _scripts.get("ssl-enum-ciphers") or ""
            _tls_versions = []
            _ciphers = []
            _least = ""
            for _el in _enum_text.splitlines():
                _els = _el.strip()
                _m = re.match(r"(TLSv[0-9.]+|SSLv[0-9]+)\s*:?\s*$", _els)
                if _m:
                    _tls_versions.append(_m.group(1))
                # cipher satırları genelde "TLS_..." içerir
                if "TLS_" in _els and len(_ciphers) < 6:
                    _ciphers.append(_els.split(" - ")[0].strip()[:70])
                if "least strength" in _els.lower():
                    _least = _els.split(":", 1)[-1].strip()
            if _tls_versions:
                cert["tls_version"] = ", ".join(dict.fromkeys(_tls_versions))
            if _ciphers:
                cert["ciphers"] = _ciphers
            if _least:
                cert["least_strength"] = _least
            # ssl-date'ten sunucu saati
            _sdt = _scripts.get("ssl-date") or ""
            if _sdt:
                cert.setdefault("server_time", _sdt.strip().split("\n")[0][:80])
            break  # use first port that has ssl-cert (usually 443)

    if cert:
        valid_icon = "[OK] Geçerli" if cert.get("valid") else "[X] Geçersiz"
        if cert.get("self_signed"):
            valid_icon = "[!] Self-Signed (kendinden imzalı)"

        probs = cert.get("problems") or []
        probs_html = (
            "<br><span style='color:var(--sev-critical)'>" + "<br>".join(_escape(p) for p in probs) + "</span>"
            if probs else ""
        )

        warnings = cert.get("warnings") or []
        warnings_html = (
            "<br><span style='color:var(--sev-high)'>" + "<br>".join(_escape(w) for w in warnings) + "</span>"
            if warnings else ""
        )

        days = cert.get("days_remaining")
        expiry_color = "var(--sev-critical)" if isinstance(days, int) and days < 0 else (
            "var(--sev-high)" if isinstance(days, int) and days < 30 else "var(--text-main)"
        )
        days_label = f"{days} gün" if isinstance(days, int) else "-"

        # SAN (Subject Alternative Names = domain/subdomain list)
        san_list = cert.get("san") or []
        san_html = ""
        if san_list:
            san_items = "".join(
                f"<span style='display:inline-block; background:var(--bg-body); border:1px solid var(--border); "
                f"border-radius:3px; padding:2px 8px; margin:2px; font-family:monospace; font-size:0.85rem;'>"
                f"{_escape(s)}</span>"
                for s in san_list
            )
            san_html = f"<div class='label'>Alt Adlar (SAN)</div><div>{san_items}</div>"

        # Cipher listesi + en zayıf güç
        _ciphers = cert.get("ciphers") or []
        cipher_html = ""
        if _ciphers:
            _ch_items = "".join(
                f"<div style='font-family:monospace;font-size:0.8rem;color:var(--text-muted)'>{_escape(c)}</div>"
                for c in _ciphers
            )
            cipher_html = f"<div class='label'>Cipher Suite'ler</div><div>{_ch_items}</div>"
        least_html = ""
        if cert.get("least_strength"):
            least_html = (
                f"<div class='label'>En Zayıf Güç</div>"
                f"<div><span class='tag {'High' if str(cert.get('least_strength')).upper().startswith(('C','D','E','F')) else 'Low'}'>"
                f"{_escape(str(cert.get('least_strength')))}</span></div>"
            )
        servertime_html = ""
        if cert.get("server_time"):
            servertime_html = f"<div class='label'>Sunucu Saati (TLS)</div><div>{_escape(str(cert.get('server_time')))}</div>"

        hsts_on = bool(cert.get("hsts") or (isinstance(tls_data, dict) and tls_data.get("hsts")))
        hsts_icon = "[OK]" if hsts_on else "[X]"

        ssl_html = f"""
        <div class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0;">[lock] SSL/TLS Sertifikası</h3>
            <div class="kv-grid" style="grid-template-columns: 200px 1fr; gap:0.5rem; margin-bottom:0;">
                <div class="label">Durum</div>        <div>{valid_icon} {probs_html}{warnings_html}</div>
                <div class="label">HSTS</div>         <div>{hsts_icon} Strict-Transport-Security</div>
                <div class="label">Subject CN</div>   <div><code>{_escape(cert.get('subject_CN') or '-')}</code></div>
                <div class="label">Issuer (CA)</div>  <div>{_escape(cert.get('issuer_CN') or '-')}{(' (' + _escape(cert.get('issuer_O')) + ')') if cert.get('issuer_O') else ''}</div>
                <div class="label">Geçerlilik</div>   <div>{_escape(str(cert.get('not_before') or ''))} &mdash; {_escape(str(cert.get('not_after') or ''))}</div>
                <div class="label">Kalan Süre</div>   <div style="color:{expiry_color}"><strong>{days_label}</strong></div>
                <div class="label">Protokol</div>     <div>{_escape(cert.get('tls_version') or '-')}</div>
                {f'<div class="label">İmza Algoritması</div><div><code>{_escape(cert.get("sig_algo"))}</code></div>' if cert.get('sig_algo') else ''}
                {f'<div class="label">Anahtar Boyutu</div><div>{cert.get("key_bits")} bit</div>' if cert.get('key_bits') else ''}
                {least_html}
                {cipher_html}
                {servertime_html}
                <div class="label">Fingerprint</div>  <div style="font-family:monospace; font-size:0.82rem; word-break:break-all;">{_escape(cert.get('fingerprint') or '-')}</div>
                {san_html}
            </div>
        </div>
        """
    return ssl_html
