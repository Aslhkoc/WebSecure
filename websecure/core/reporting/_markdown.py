"""Markdown rapor parçaları: port/TLS tabloları, taranan alanlar, exploit playbook, E-faz raporu.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from websecure.reporters import normalize_severity, severity_rank
from websecure.core.reporting._state import (
    _now_iso,
)
from websecure.core.reporting._findings import (
    _coerce_final,
    _dedupe_findings,
    _norm_sev_en,
    summarize_by_severity,
)


def _render_ports(results: Dict) -> str:
    """
    Açık portları tam detayla render eder.
    Host | Port | Proto | Servis | Ürün/Versiyon | NSE Çıktıları | CPE
    """
    cand_keys = ["nmap", "port_scan", "ports", "nmap_summary", "services"]
    rows = []

    def _as_int(val):
        s = str(val).strip()
        return int(s) if re.fullmatch(r"[+-]?\d+", s) else val

    def _script_highlights(scripts: dict) -> str:
        if not isinstance(scripts, dict):
            return ""
        parts = []
        for key in ("http-title", "banner", "ssl-cert", "http-server-header",
                    "ssh-hostkey", "ftp-anon", "smtp-commands",
                    "ssl-heartbleed", "ssl-poodle"):
            val = scripts.get(key, "")
            if val:
                first = val.strip().split("\n")[0].strip()[:120]
                parts.append(f"{key}: {first}")
        for k, v in scripts.items():
            if v and any(w in v.lower() for w in ("vuln", "vulnerable", "cve-")):
                parts.append(f"[!] {k}: {v.strip().split(chr(10))[0][:120]}")
        return " // ".join(parts)

    for k in cand_keys:
        v = results.get(k)
        if not isinstance(v, list):
            continue
        for it in v:
            if not isinstance(it, dict):
                continue
            port = it.get("port") or it.get("dst_port")
            if port is None:
                continue
            product = str(it.get("product") or "")
            version = str(it.get("version") or "")
            pv = (product + " " + version).strip()
            cpe = it.get("cpe") or []
            rows.append({
                "host":    str(it.get("host") or it.get("ip") or ""),
                "port":    _as_int(port),
                "proto":   (str(it.get("proto") or it.get("protocol") or "tcp")).lower(),
                "service": str(it.get("service") or ""),
                "pv":      pv,
                "scripts": _script_highlights(it.get("scripts") or {}),
                "cpe":     ", ".join(cpe[:2]) if cpe else "",
                "os":      str(it.get("os_guess") or ""),
            })

    if not rows:
        return ""

    # Dedupe by (host, port, proto)
    seen = {}
    for r in rows:
        key = (r["host"], r["port"], r["proto"])
        if key not in seen:
            seen[key] = r

    sorted_rows = sorted(seen.values(), key=lambda r: (r["host"], r["port"] if isinstance(r["port"], int) else 99999))

    os_info = next((r["os"] for r in sorted_rows if r["os"]), "")

    out = ["## Açık Portlar", ""]
    if os_info:
        out.append(f"> **OS Tahmini:** {os_info}\n")
    out.append("| Host | Port | Proto | Servis | Ürün / Versiyon | NSE Script Çıktıları | CPE |")
    out.append("|-|-:|-|-|-|-|-|")
    for r in sorted_rows[:500]:
        out.append(
            f"| {r['host']} | **{r['port']}** | {r['proto']} "
            f"| {r['service']} | {r['pv']} | {r['scripts']} | {r['cpe']} |"
        )
    return "\n".join(out)


def _render_ssl_table(results: Dict) -> str:
    """Renders SSL/TLS certificate details including SAN, warnings, and self-signed status."""
    tls = results.get("tls") or {}
    if isinstance(tls, list):
        tls = next((x for x in tls if isinstance(x, dict) and "certificate" in x), {})
    cert = tls.get("certificate") or {}
    if not cert:
        return ""

    out = []
    out.append("## SSL/TLS Yapılandırma Detayları")
    out.append("")
    out.append("| Özellik | Değer |")
    out.append("|-|-|")

    # Status
    if cert.get("self_signed"):
        valid_icon = "[!] Self-Signed (Güvensiz)"
    elif cert.get("valid"):
        valid_icon = "[OK] Geçerli"
    else:
        valid_icon = "[X] Geçersiz"
    out.append(f"| Durum | {valid_icon} |")

    # HSTS
    hsts = "[OK] Aktif" if (cert.get("hsts") or tls.get("hsts")) else "[X] Eksik"
    out.append(f"| HSTS | {hsts} |")

    # Certificate fields
    out.append(f"| Subject CN | `{cert.get('subject_CN') or 'Unknown'}` |")
    out.append(f"| Issuer CN | `{cert.get('issuer_CN') or 'Unknown'}` |")
    out.append(f"| Issuer Org | `{cert.get('issuer_O') or '-'}` |")
    out.append(f"| Geçerlilik Başlangıcı | `{cert.get('not_before') or '-'}` |")
    out.append(f"| Geçerlilik Bitişi | `{cert.get('not_after') or '-'}` |")

    days = cert.get("days_remaining")
    if isinstance(days, int):
        if days < 0:
            days_str = f"[X] **Süresi Dolmuş** ({abs(days)} gün önce)"
        elif days < 30:
            days_str = f"[!] {days} gün (Kritik — Yakında Doluyor)"
        else:
            days_str = f"{days} gün"
    else:
        days_str = "-"
    out.append(f"| Kalan Süre | {days_str} |")

    out.append(f"| TLS Versiyonu | `{cert.get('tls_version') or '-'}` |")
    out.append(f"| SHA-256 Parmak İzi | `{cert.get('fingerprint') or '-'}` |")

    # SAN — domain/subdomain names in certificate
    san_list = cert.get("san") or []
    if san_list:
        san_str = ", ".join(f"`{s}`" for s in san_list)
        out.append(f"| Alt Adlar (SAN) | {san_str} |")

    # Problems
    probs = cert.get("problems") or []
    if probs:
        out.append(f"| **Problemler** | {' / '.join(probs)} |")

    # Warnings (TLS version weakness, expiry, self-signed)
    warnings = cert.get("warnings") or []
    if warnings:
        out.append(f"| **Uyarılar** | {' / '.join(warnings)} |")

    out.append("")
    return "\n".join(out)


def render_markdown_report(results: Dict) -> str:
    """Markdown raporu — tek uygulama: websecure.reporters.markdown.render."""
    from websecure.reporters import markdown  # noqa: PLC0415 — döngüsel import'u önler
    return markdown.render(results)


# -------- Auth-Gap yardımcıları --------

def _summarize_auth_gap(results: Dict[str, Any]) -> Dict[str, Any]:
    items: List[Dict[str, Any]] = list(results.get("auth_gap") or [])
    by_class = {"waf": 0, "auth": 0, "rate-limit": 0, "unknown": 0}
    for it in items:
        c = str(it.get("class") or "unknown")
        by_class[c] = by_class.get(c, 0) + 1
    top_urls: Dict[str, int] = {}
    for it in items:
        u = it.get("url")
        if not u: continue
        top_urls[u] = top_urls.get(u, 0) + 1
    top = sorted(top_urls.items(), key=lambda kv: kv[1], reverse=True)[:10]
    return {"total": len(items), "by_class": by_class, "top_urls": top}


def _summarize_public_surface(results: Dict[str, Any]) -> Dict[str, Any]:
    eps = list(set(results.get("endpoints") or []))
    js_hints = list((results.get("artifacts") or {}).get("js_hints") or []) if isinstance(results.get("artifacts"), dict) else []
    js_candidates = list((results.get("artifacts") or {}).get("js_candidates") or []) if isinstance(results.get("artifacts"), dict) else []
    return {"endpoints": len(eps), "js_hints": len(js_hints), "js_candidates": len(js_candidates)}


def finalize_addendum(results: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    out_dir = ((cfg.get("reporting") or {}).get("output_dir") or "output")
    sections = {
        "auth_coverage_delta": _summarize_auth_gap(results),
        "public_surface": _summarize_public_surface(results),
    }
    sections['egress_health'] = (results.get('egress_health') or {})

    Path(out_dir).mkdir(parents=True, exist_ok=True)
    md = ["# WebSecure Report — Addendum",
          "## Auth Coverage Delta",
          f"- Toplam 401/403/429 olayı: {sections['auth_coverage_delta']['total']}",
          f"- Sınıflar: {json.dumps(sections['auth_coverage_delta']['by_class'])}",
          "### En çok tetiklenen ilk 10 URL:"]
    for u, n in sections["auth_coverage_delta"]["top_urls"]:
        md.append(f"  - {u} — {n}")
    md.append("\n## Public Surface Summary")
    md.append(f"- Unique endpoints: {sections['public_surface']['endpoints']}")
    md.append(f"- JS hints: {sections['public_surface']['js_hints']}")
    md.append(f"- JS candidates: {sections['public_surface']['js_candidates']}")
    md_path = str(Path(out_dir, "report_addendum.md"))
    json_path = str(Path(out_dir, "report_addendum.json"))
    Path(md_path).write_text("\n".join(md), encoding="utf-8")
    Path(json_path).write_text(json.dumps(sections, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"written": {"addendum_md": md_path, "addendum_json": json_path}}


def _gen_curl_for_finding(it: Dict) -> str:
    url = str(it.get("url") or it.get("location") or "http://example.test/")
    method = str(it.get("method") or "GET").upper()
    payload = None
    pl = it.get("payloads")
    if isinstance(pl, list) and pl:
        payload = pl[0]
    elif isinstance(it.get("evidence"), dict):
        ev = it.get("evidence") or {}
        pv = ev.get("payload") or ev.get("value")
        if pv is not None:
            payload = pv
    if method in ("GET", "HEAD"):
        if it.get("param") and payload is not None:
            from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl
            u = urlsplit(url)
            q = dict(parse_qsl(u.query, keep_blank_values=True))
            q[str(it.get("param"))] = str(payload)
            url = urlunsplit((u.scheme, u.netloc, u.path, urlencode(q), u.fragment))
        return f"curl -i -X {method} '{url}'"
    body = '' if payload is None else str(payload).replace("'", "'\\''")
    return f"curl -i -X {method} '{url}' -d '{body}'"


def _render_scanned_areas(results: Dict) -> str:
    lines = []
    lines.append("## Taranan Alanlar / Modüller")
    pt = results.get("phase_timings") or {}
    if pt:
        lines.append("| Faz | Süre (sn) |")
        lines.append("|-|-:|")
        for k in sorted(pt.keys()):
            v = pt.get(k)
            lines.append(f"| {k} | {v} |")
    buckets = []
    for k, v in (results or {}).items():
        if isinstance(v, list) and k not in ('final',):
            buckets.append(k)
    if buckets:
        lines.append("")
        lines.append("**Toplanan veri kovaları:** " + ", ".join(sorted(buckets)))
    cov = results.get("coverage_summary") or {}
    if cov:
        lines.append("")
        lines.append("### Kapsam Özeti")
        lines.append("| Metrik | Değer |")
        lines.append("|-|-:|")
        keys = ("crawled_pages", "crawl_endpoints", "content_discovery_endpoints", "total_unique_endpoints")
        for k in keys:
            if k in cov:
                lines.append(f"| {k} | {cov.get(k)} |")
    return "\n".join(lines)


_AV_LABELS = {"confirmed": "✓ bağımsız olarak yeniden üretildi",
              "refuted": "✗ yeniden üretilemedi",
              "inconclusive": "? belirsiz (bu yöntemle gözlenemez)"}


def _active_verification_line(it: Dict[str, Any]) -> str:
    """core.active_verifier hükmünü tek satır olarak ver (yoksa boş)."""
    av = it.get("active_verification")
    if not isinstance(av, dict) or not av.get("verdict"):
        return ""
    label = _AV_LABELS.get(str(av["verdict"]), str(av["verdict"]))
    return (f"**{label}** (`{av.get('method') or '-'}`, {av.get('requests', 0)} istek) — "
            f"{av.get('evidence') or ''}")


_LV_LABELS = {"confirmed": "🤖 LLM doğruladı (alıntı yanıtta kontrol edildi)",
              "likely_false_positive": "🤖 LLM: muhtemelen sahte — manuel doğrulama",
              "inconclusive": "🤖 LLM: belirsiz"}


def _llm_verification_line(it: Dict[str, Any]) -> str:
    """core.llm_verifier (katman 2) hükmünü tek satır olarak ver (yoksa boş)."""
    lv = it.get("llm_verification")
    if not isinstance(lv, dict) or not lv.get("verdict"):
        return ""
    label = _LV_LABELS.get(str(lv["verdict"]), str(lv["verdict"]))
    quote = f" Kanıt ({lv.get('exchange_id')}): `{lv.get('evidence_quote')}`" \
        if lv.get("verdict") == "confirmed" and lv.get("evidence_quote") else ""
    return (f"**{label}** (`{lv.get('model') or lv.get('provider') or '-'}`) — "
            f"{lv.get('reasoning') or ''}{quote}")


def _verification_lines(it: Dict[str, Any]) -> str:
    return "  \n".join(x for x in (_active_verification_line(it), _llm_verification_line(it)) if x)


def _render_exploit_playbook(items: List[Dict]) -> str:
    krit = []
    for i in (items or []):
        if severity_rank(i.get('severity')) >= 2:
            krit.append(i)
    if not krit:
        return ""
    # Sort by severity desc, then by score desc
    krit = sorted(krit, key=lambda x: (-severity_rank(x.get('severity')), -float(x.get('score') or 0)))
    lines = []
    lines.append("## Exploit Playbook (PoC ve Adımlar)")
    for idx, it in enumerate(krit, 1):
        t = str(it.get('type') or 'GEN').upper()
        sev = _norm_sev_en(it.get('severity'))
        url = it.get('url') or it.get('location') or ''
        param = it.get('param') or ''
        reason = it.get('reason') or it.get('description') or ''
        lines.append(f"### {idx}. {t} • {sev}")
        lines.append(f"- Hedef: `{url}`  • Param: `{param}`  • Method: `{it.get('method') or 'GET'}`")
        if reason:
            lines.append(f"- Anlam: {reason}")
        if it.get('authenticated'):
            lines.append("- Durum: **Kimlikli** koşulda tetikleniyor.")
        if it.get('auth_only'):
            lines.append("- Not: Sadece kimlikli kullanıcıya açık uç.")
        sim = it.get('similar_params')
        if sim is not None:
            lines.append(f"- Benzer Parametreler: `{json.dumps(sim, ensure_ascii=False)}`")
        pls = it.get('payloads')
        if isinstance(pls, list) and pls:
            sample = pls[:3]
            lines.append("- Örnek Payloadlar:")
            for p in sample:
                lines.append(f"  - `{str(p)}`")
        _avl = _active_verification_line(it)
        if _avl:
            lines.append(f"- Aktif Doğrulama: {_avl}")
        _lvl = _llm_verification_line(it)
        if _lvl:
            lines.append(f"- LLM Doğrulama: {_lvl}")
        poc_block = str(it.get('poc') or '').strip()
        if poc_block:
            lines.append("#### PoC (ham)")
            lines.append("```bash")
            lines.append(poc_block if len(poc_block) <= 4000 else poc_block[:4000] + "...")
            lines.append("```")

        # Plan C: structured PoC blocks
        pm = it.get("poc_multi") or {}
        if isinstance(pm, dict) and pm:
            lines.append("")
            lines.append("**PoC (Detaylı)**")
            for name in ["curl", "httpie", "python", "node", "powershell", "raw"]:
                val = pm.get(name)
                if isinstance(val, str) and val.strip():
                    lines.append(f"<details><summary>{name}</summary>")
                    lines.append("")
                    fence = "```powershell" if name == "powershell" else ("```http" if name == "raw" else "```")
                    lines.append(fence)
                    lines.append(val.strip())
                    lines.append("```")
                    lines.append("</details>")
        curl_cmd = _gen_curl_for_finding(it)
        if curl_cmd:
            lines.append("#### PoC (curl)")
            lines.append("```bash")
            lines.append(curl_cmd)
            lines.append("```")

    return "\n".join(lines)


# Fallback: if not wired above, enrich overview via direct call from caller.


# ===================== E-FAZI RAPORLAMA (Dil & Yapı) =====================

def _e_autofill_payload_sample(it: Dict[str, Any]) -> str:
    # payload_sample türetimi: payloads -> payload -> poc -> evidence
    if isinstance(it.get("payload_sample"), str) and it.get("payload_sample"):
        return str(it.get("payload_sample"))
    plds = it.get("payloads")
    if isinstance(plds, list) and plds:
        s = str(plds[0])
        return s[:400]
    if isinstance(plds, dict) and plds:
        # first value
        first_val = next(iter(plds.values()))
        s = str(first_val)
        return s[:400]
    p = it.get("payload") or it.get("poc") or ""
    if isinstance(p, (dict, list)):
        p = json.dumps(p, ensure_ascii=False)
    s = str(p or "")
    if not s and isinstance(it.get("evidence"), dict):
        ev = it["evidence"]
        if "request" in ev:
            s = str(ev.get("request") or "")
        elif "raw" in ev:
            s = str(ev.get("raw") or "")
    return s[:400] if s else ""


def _e_autofill_repro_steps(it: Dict[str, Any]) -> list[str]:
    # Basit yeniden üretim adımları: HTTP method + URL + param/payload
    steps: list[str] = []
    m = str(it.get("method") or "GET").upper()
    u = str(it.get("url") or it.get("location") or "")
    pr = str(it.get("param") or "")
    payload = _e_autofill_payload_sample(it)
    if u:
        steps.append(f"1) {m} {u}")
    if pr:
        steps.append(f"2) Parametre: {pr}")
    if payload:
        steps.append(f"3) Payload/Poc uygula: {payload}")
    ev = it.get("evidence") or {}
    if isinstance(ev, dict) and (ev.get("callback_type") or ev.get("indicator")):
        ind = ev.get("indicator") or ev.get("callback_type")
        steps.append(f"4) Doğrulama: Gözlenen belirti -> {ind}")
    return steps


def _e_autofill(items: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
    out = []
    for it in items or []:
        d = dict(it or {})
        d.setdefault("payload_sample", _e_autofill_payload_sample(d))
        if not d.get("repro_steps"):
            d["repro_steps"] = _e_autofill_repro_steps(d)
        out.append(d)
    return out


def _e_table_engelleme(results: Dict[str, Any]) -> str:
    rl = results.get("rate_limit_obs") or []
    abe = results.get("anti_block_event") or []
    http_skipped = results.get("http_skipped") or []
    rows = []
    for r in rl:
        rows.append(["rate_limit", str(r.get("url") or ""), str(r.get("status") or ""),
                     str(r.get("retry_after") or r.get("window") or "")])
    for a in abe:
        rows.append(["anti_block", str(a.get("kind") or a.get("reason") or ""), str(a.get("url") or ""),
                     str(a.get("action") or "")])
    for s in http_skipped:
        rows.append(["http_skipped", str(s.get("reason") or ""), str(s.get("url") or ""), "-"])
    if not rows:
        return "_Engelleme olayına rastlanmadı._"
    lines = ["| Tür | URL/Detay | Kod | Aksiyon/Zaman |", "|-|-|-|-|"]
    for t, u, k, ra in rows[:200]:
        lines.append(f"| {t} | {u} | {k} | {ra} |")
    return "\n".join(lines)


def _e_table_input_coverage(results: Dict[str, Any]) -> str:
    pub = results.get("public_surface") or []
    crawl = results.get("crawl_summary") or {}
    endpoints = int(crawl.get("endpoints") or 0)
    forms = int(crawl.get("forms") or 0)
    inputs = int(crawl.get("inputs") or 0)
    lines = ["| Alan | Değer |", "|-|-|"]
    lines.append(f"| Keşfedilen endpoint | {endpoints} |")
    lines.append(f"| Form sayısı | {forms} |")
    lines.append(f"| Input alanı | {inputs} |")
    lines.append(f"| Public Surface kayıtları | {len(pub)} |")
    return "\n".join(lines)


def _e_table_oast(results: Dict[str, Any]) -> str:
    items = results.get("final") or []
    rows = []
    for it in items:
        if not isinstance(it, dict):
            continue
        ev = it.get("evidence") or {}
        if not isinstance(ev, dict):
            ev = {}
        cb = ev.get("callback_type") or it.get("callback_type")
        if cb:
            rows.append([str(cb), str(it.get("type") or ""), str(it.get("url") or ""), str(it.get("param") or "")])
    if not rows:
        return "_OAST etkileşimi kaydedilmedi._"
    lines = ["| Callback | Tür | URL | Param |", "|-|-|-|-|"]
    for cb, t, u, p in rows[:200]:
        lines.append(f"| {cb} | {t} | {u} | {p} |")
    return "\n".join(lines)


def _e_table_ports(results: Dict) -> str:
    """
    Nmap sonuçlarını tam detayla render eder:
    Port | Proto | Servis | Ürün/Versiyon | NSE Script Çıktıları | CPE | OS
    """

    def _as_int(x):
        if isinstance(x, bool):
            return None
        if isinstance(x, int):
            return x
        if isinstance(x, str):
            s = x.strip()
            if s and (s.isdigit() or (s[0] in "+-" and s[1:].isdigit())):
                return int(s)
        return None

    def _script_highlights(scripts: dict) -> str:
        """NSE scriptlerinden en önemli bilgileri tek satıra toplar."""
        if not isinstance(scripts, dict):
            return ""
        parts = []
        # Önemli scriptler sırayla
        for key in ("http-title", "http-server-header", "banner", "ssl-cert",
                    "ssh-hostkey", "ftp-anon", "smtp-commands",
                    "ssl-heartbleed", "ssl-poodle", "ssl-dh-params",
                    "http-auth-finder", "http-methods"):
            val = scripts.get(key, "")
            if not val:
                continue
            # İlk satır yeterli
            first_line = val.strip().split("\n")[0].strip()
            if first_line:
                parts.append(f"**{key}**: {first_line[:120]}")
        # Vuln scriptleri — varsa ekle
        for k, v in scripts.items():
            if k not in parts and v and any(w in v.lower() for w in ("vuln", "vulnerable", "cve-", "exploit")):
                first_line = v.strip().split("\n")[0].strip()
                parts.append(f"[!] **{k}**: {first_line[:120]}")
        return " | ".join(parts)

    rows: list[dict] = []

    # nmap bucket'ı > port_scan bucket'ı
    scan_list = results.get("nmap") or results.get("port_scan") or []

    if isinstance(scan_list, list) and scan_list:
        for it in scan_list:
            if not isinstance(it, dict):
                continue
            port = _as_int(it.get("port"))
            if port is None:
                continue
            product = str(it.get("product") or "")
            version = str(it.get("version") or "")
            pv = (product + " " + version).strip()
            cpe = it.get("cpe") or []
            cpe_str = ", ".join(cpe[:2]) if cpe else ""
            rows.append({
                "host":    str(it.get("host") or it.get("ip") or ""),
                "port":    port,
                "proto":   str(it.get("proto") or it.get("protocol") or "tcp"),
                "service": str(it.get("service") or ""),
                "pv":      pv,
                "scripts": _script_highlights(it.get("scripts") or {}),
                "cpe":     cpe_str,
                "os":      str(it.get("os_guess") or ""),
            })
    else:
        # Özet mod fallback
        summ = results.get("port_scan_summary") or {}
        opened = summ.get("open") or summ.get("open_ports") or []
        host_default = str(summ.get("host") or "")
        for it in opened:
            port = _as_int(it.get("port") if isinstance(it, dict) else it)
            if port is None:
                continue
            rows.append({
                "host": str(it.get("host") if isinstance(it, dict) else "") or host_default,
                "port": port, "proto": "tcp", "service": str(it.get("service", "") if isinstance(it, dict) else ""),
                "pv": "", "scripts": "", "cpe": "", "os": "",
            })

    if not rows:
        return "_Açık port bulunamadı._"

    rows.sort(key=lambda r: (r["host"], r["port"]))

    # OS bilgisi varsa bir kez başa yaz
    os_info = next((r["os"] for r in rows if r["os"]), "")
    header_lines = []
    if os_info:
        header_lines.append(f"> **İşletim Sistemi Tahmini:** {os_info}\n")

    header_lines += ["| Host | Port | Proto | Servis | Ürün / Versiyon | NSE Script Çıktıları | CPE |",
                     "|-|-|-|-|-|-|-|"]
    for r in rows[:500]:
        header_lines.append(
            f"| {r['host']} | **{r['port']}** | {r['proto']} "
            f"| {r['service']} | {r['pv']} | {r['scripts']} | {r['cpe']} |"
        )
    return "\n".join(header_lines)


def _e_table_tls_headers(results: Dict[str, Any]) -> str:
    # tls_summary (yapılandırılmış özet) veya tls bucket'ından normalize et
    tls_raw = results.get("tls_summary") or results.get("tls") or []
    tls: list[dict] = []
    if isinstance(tls_raw, dict):
        # Tek dict — scanner çıktısı: {"certificate": {...}, "issues": [...]}
        cert = tls_raw.get("certificate") or {}
        tls.append({
            "host": tls_raw.get("host") or cert.get("host") or "",
            "tls_version": cert.get("tls_version") or tls_raw.get("tls_version") or "",
            "cn": cert.get("subject_CN") or cert.get("common_name") or cert.get("cn") or "",
            "status": "Geçerli [OK]" if cert.get("valid") else ("Geçersiz [FAIL]" if "valid" in cert else ""),
            "issues": tls_raw.get("issues") or [],
        })
    elif isinstance(tls_raw, list):
        for item in tls_raw:
            if not isinstance(item, dict):
                continue
            cert = item.get("certificate") or {}
            if cert:
                # Scanner formatı: item içinde certificate anahtarı var
                tls.append({
                    "host": item.get("host") or cert.get("host") or "",
                    "tls_version": cert.get("tls_version") or item.get("tls_version") or "",
                    "cn": cert.get("subject_CN") or cert.get("common_name") or cert.get("cn") or "",
                    "status": "Geçerli [OK]" if cert.get("valid") else ("Geçersiz [FAIL]" if "valid" in cert else ""),
                    "issues": item.get("issues") or [],
                })
            elif item.get("tls_version") or item.get("host") or item.get("cn"):
                # Zaten özet formatında
                tls.append(item)

    hdr = results.get("security_headers_summary") or {}
    # headers bucket'ından da dene
    if not hdr:
        hdr_raw = results.get("headers") or results.get("security_headers") or {}
        if isinstance(hdr_raw, list) and hdr_raw:
            hdr_raw = hdr_raw[0] if isinstance(hdr_raw[0], dict) else {}
        if isinstance(hdr_raw, dict):
            hdr = hdr_raw

    lines = []
    if tls:
        lines.append("**TLS / Sertifika Özeti**")
        lines.append("")
        lines.append("| Host | TLS Versiyon | CN (Subject) | Durum | Sorunlar |")
        lines.append("|-|-|-|-|-|")
        for t in tls[:50]:
            if not isinstance(t, dict):
                continue
            issues = ", ".join(t.get("issues") or []) or "—"
            lines.append(
                f"| {t.get('host') or '—'} | {t.get('tls_version') or '—'} | "
                f"`{t.get('cn') or '—'}` | {t.get('status') or '—'} | {issues} |"
            )
        lines.append("")
    if hdr:
        matrix = hdr.get("matrix") or hdr.get("headers") or {}
        if not matrix and isinstance(hdr, dict):
            # Bazı formatlarda doğrudan {header: {status,note}} gelir
            matrix = {k: v for k, v in hdr.items() if isinstance(v, dict)}
        if matrix:
            lines.append("**Security Headers Özeti**")
            lines.append("")
            lines.append("| Başlık | Durum | Not |")
            lines.append("|-|-|-|")
            for k, v in matrix.items():
                if isinstance(v, dict):
                    lines.append(f"| `{k}` | {v.get('status') or ''} | {v.get('note') or ''} |")
            lines.append("")
    return "\n".join(lines) if lines else "_TLS/Headers özeti mevcut değil._"


def _e_table_discovery(results: Dict[str, Any]) -> str:
    """
    FFUF / Feroxbuster / gobuster tarzı dizin-dosya keşif sonuçlarını tablo olarak render eder.
    Bucket keys: 'discovery', 'files_discovered', 'discovery_summary'
    """
    disc_items = results.get("discovery") or []
    files_items = results.get("files_discovered") or []
    disc_summary = results.get("discovery_summary") or {}

    # discovery_summary içinde list varsa onu da al
    if isinstance(disc_summary, dict):
        for key in ("paths", "urls", "discovered", "items"):
            extra = disc_summary.get(key) or []
            if isinstance(extra, list):
                disc_items = list(disc_items) + extra

    all_items = []
    seen = set()
    for it in list(disc_items) + list(files_items):
        if not isinstance(it, dict):
            continue
        url = str(it.get("url") or it.get("path") or it.get("input") or "")
        if not url or url in seen:
            continue
        seen.add(url)
        all_items.append({
            "url": url,
            "status": str(it.get("status") or it.get("status_code") or ""),
            "size": str(it.get("length") or it.get("size") or it.get("content_length") or ""),
            "tool": str(it.get("tool") or it.get("source") or ""),
            "category": str(it.get("category") or ""),
        })

    if not all_items:
        return "_Dizin/dosya keşfi sonucu bulunamadı._"

    # Durum koduna göre sırala: 200 önce
    def _sort_key(r):
        try:
            return int(r["status"])
        except Exception:
            return 999

    all_items.sort(key=_sort_key)

    lines = [
        f"_Toplam {len(all_items)} yol keşfedildi._",
        "",
        "| URL / Yol | HTTP Durum | Boyut | Araç | Kategori |",
        "|-|-|-|-|-|",
    ]
    for r in all_items[:500]:
        lines.append(
            f"| `{r['url']}` | {r['status']} | {r['size']} | {r['tool']} | {r['category']} |"
        )
    if len(all_items) > 500:
        lines.append(f"| _... ve {len(all_items) - 500} sonuç daha_ | | | | |")
    return "\n".join(lines)


def _e_glossary() -> str:
    return (
        "### Sözlük\n"
        "- **SQLi (SQL Injection):** Kullanıcı girdisinin SQL sorgusunun parçası hâline getirilmesiyle veritabanına izinsiz erişim veya değişiklik yapılması.\n"
        "- **XSS (Cross-Site Scripting):** Zararlı JavaScript’in kullanıcı tarayıcısında çalıştırılmasıyla oturum çalma, sahte arayüz vb.\n"
        "- **SSRF (Server-Side Request Forgery):** Sunucunun iç ağ/metadata gibi beklenmeyen hedeflere istek atmaya zorlanması.\n"
        "- **XXE (XML External Entity):** XML parser’ın harici entity okuması sonucu dosya sızdırma veya SSRF etkisine yol açması.\n"
        "- **JWT:** JSON Web Token üzerinde doğrulama/alg/manipülasyon zaafiyetleri (ör. RS256->HS256, kid injection).\n"
        "- **NoSQL Injection:** Şema-esnek veritabanlarında (Mongo/Elasticsearch vb.) operatör enjeksiyonu ile yetkisiz veri erişimi.\n"
        "- **GraphQL:** Şema/rol sızıntısı, alias-storm, persisted query kötüye kullanımı, introspection kaçakları vb.\n"
    )


def render_e_phase_markdown_report(results: Dict) -> str:
    # Güvence: results dict değilse boş dict kabul et
    res = results if isinstance(results, dict) else {}
    # Güvence: meta dict değilse boş dict
    meta = res.get("meta") if isinstance(res, dict) else {}
    if not isinstance(meta, dict):
        # Bazı akışlarda meta liste olarak gelebiliyor; raporlama için boş sözlüğe indir.
        meta = {}
    items_raw = _coerce_final(results)
    items = _dedupe_findings(items_raw)
    # Autofill payload_sample & repro_steps
    items = _e_autofill(items)

    # ===== Başlık & Yönetici Özeti =====
    meta = (res.get("meta") if isinstance(res, dict) else {})
    if isinstance(meta, list):
        meta = next((x for x in meta if isinstance(x, dict)), {})
    target = (meta.get("target") if isinstance(meta, dict) else "") or ""
    when = _now_iso()
    sev_counts = summarize_by_severity({"final": items})
    total = sum(sev_counts.values())
    risk_brief = []
    if sev_counts.get("Critical", 0):
        risk_brief.append(f"{sev_counts['Critical']} critical")
    if sev_counts.get("High", 0):
        risk_brief.append(f"{sev_counts['High']} high")
    if not risk_brief:
        risk_brief.append("no critical/high findings")
    risk_sentence = ", ".join(risk_brief)

    lines: list[str] = []
    lines.append(f"# WebSecure Raporu — {target}")
    lines.append("")
    lines.append(f"_Tarih:_ {when}")
    lines.append("")
    lines.append("## Özet (Yönetici)")
    lines.append(
        f"{total} bulgu tespit edildi; {risk_sentence}. İş etkisi: müşteri verisi, kimlik doğrulama ve hizmet sürekliliği risk altında olabilir; acil öncelik kritik/yüksek bulguların giderilmesidir.")
    lines.append("")

    # ===== Grafikler =====
    charts = (results.get('charts') or results.get('_charts') or [])
    if charts:
        kinds = {str(ch.get('kind') or ''): ch for ch in charts}

        def _img(ch: Dict | None) -> str:
            if not ch: return ""
            title = str(ch.get("title") or "Grafik")
            relp = str(ch.get("rel_path") or ch.get("path") or "")
            return f'<figure class="chart"><img alt="{title}" src="{relp}"/><figcaption>{title}</figcaption></figure>'

        lines.append("### Grafikler")
        lines.append('<div class="chart-row">')
        lines.append(_img(kinds.get("risk")))
        lines.append(_img(kinds.get("success")))
        lines.append(_img(kinds.get("tried")))  # denenen saldırılar
        lines.append("</div>")
        lines.append("")

    # ===== Tablolar =====
    lines.append("## Tablolar")
    lines.append("### Engelleme Metrikleri")
    lines.append(_e_table_engelleme(results))
    lines.append("")
    lines.append("### Input Coverage")
    lines.append(_e_table_input_coverage(results))
    lines.append("")
    lines.append("### OAST Etkileşimleri")
    lines.append(_e_table_oast(results))
    lines.append("")
    lines.append("### Açık Portlar")
    lines.append(_e_table_ports(results))
    lines.append("")
    lines.append("### TLS/Headers")
    lines.append(_e_table_tls_headers(results))
    lines.append("")
    lines.append("### Dizin & Dosya Keşfi (FFUF / Feroxbuster)")
    lines.append(_e_table_discovery(results))
    lines.append("")

    # ===== Teknik Detay (Her bulgu) =====
    lines.append("## Teknik Detay")
    rank_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    items_sorted = sorted(items, key=lambda i: -rank_order.get(normalize_severity(i.get("severity")), 0))
    for idx, it in enumerate(items_sorted, 1):
        sev = _norm_sev_en(it.get("severity"))
        lines.append(f"### {idx}. {it.get('type') or 'GEN'} — {sev}")
        lines.append("**Açıklama**")
        lines.append(str(it.get("description") or it.get("reason") or "—"))
        lines.append("")
        lines.append("**Etki**")
        lines.append(str(it.get("impact") or "—"))
        lines.append("")
        lines.append("**Kök Neden**")
        lines.append(str(it.get("root_cause") or "—"))
        lines.append("")
        lines.append("**Nasıl Tespit Edildi**")
        lines.append(str(it.get("how_detected") or "—"))
        lines.append("")
        lines.append("**Nasıl Doğrulandı**")
        lines.append(_verification_lines(it) or str(it.get("how_verified") or "—"))
        lines.append("")
        lines.append("**Kullanılan Payload/Komut**")
        lines.append("")
        ps = it.get("payload_sample") or ""
        lines.append("```")
        lines.append(str(ps))
        lines.append("```")
        lines.append("")
        lines.append("**Yeniden Üretim Adımları**")
        for s in (it.get("repro_steps") or []):
            if isinstance(s, str):
                lines.append(f"- {s}")
        _av_poc = (it.get("active_verification") or {}).get("poc") if isinstance(
            it.get("active_verification"), dict) else ""
        if _av_poc:
            lines.append("- Doğrulanmış yeniden üretme komutu:")
            lines.append("```bash")
            lines.append(str(_av_poc))
            lines.append("```")
        lines.append("")
        lines.append("**Düzeltme Önerisi**")
        lines.append(str(it.get("remediation") or "—"))
        lines.append("")
        lines.append("**POC Artefaktları (dosya yolu)**")
        p = it.get("poc_path") or it.get("artifact_path") or ""
        lines.append(str(p or "—"))
        lines.append("")

    # ===== Sözlük =====
    lines.append(_e_glossary())

    return "\n".join(lines)


# --- Phase logging helpers (no try/except) ---


def _render_skipped_summary(items: list[dict]) -> str:
    skipped = [i for i in items if str(i.get("status","")).startswith("skipped:")]
    if not skipped:
        return ""
    by_reason: dict[str,int] = {}
    for it in skipped:
        r = str(it.get("status"))
        by_reason[r] = by_reason.get(r, 0) + 1
    lines = ["\n### Skipped / Atlanan Görevler"]
    for r, n in sorted(by_reason.items(), key=lambda kv: kv[0]):
        lines.append(f"- {r}: {n}")
    return "\n".join(lines)
