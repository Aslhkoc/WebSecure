"""Markdown rapor parçaları: port/TLS tabloları, taranan alanlar, exploit playbook, E-faz raporu.

websecure.core.reporting paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations
import logging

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
    coerce_meta,
    finding_description,
    finding_title,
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
    # TLS fazının sakladığı sertifika özeti önceliklidir (scan_tls → tls_certificate).
    _tc = results.get("tls_certificate")
    cert = (_tc if isinstance(_tc, dict) else None) or tls.get("certificate") or {}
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

# Durum kodu → engel sınıfı. 403 tek başına WAF mı yetki mi ayırt edilemez.
_BLOCK_CLASSES = (("401", "auth"), ("403", "forbidden"), ("429", "rate-limit"))


def _summarize_auth_gap() -> Dict[str, Any]:
    """401/403/429 yanıtlarının sınıf ve path dağılımı.

    Kaynak, tüm HTTP sürücülerinin (SmartSession dahil) beslediği path-bazlı
    canlı sayaçlardır (``HTTP_STATUS_LOCATIONS``, ilk 400 path). Eskiden hiçbir
    kodun yazmadığı 'auth_gap' kovası okunuyordu → bölüm her taramada 0'dı."""
    from websecure.core.http import get_http_metrics  # noqa: PLC0415 — döngüsel import
    locs = (get_http_metrics() or {}).get("status_locations") or {}
    by_class = {name: 0 for _code, name in _BLOCK_CLASSES}
    per_path: Dict[str, int] = {}
    for path, slot in locs.items():
        n = 0
        for code, name in _BLOCK_CLASSES:
            v = int((slot or {}).get(code, 0) or 0)
            by_class[name] += v
            n += v
        if n:
            per_path[path] = n
    top = sorted(per_path.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {"total": sum(by_class.values()), "by_class": by_class, "top_urls": top}


def _endpoint_key(ep: Any) -> Any:
    if isinstance(ep, dict):
        return (str(ep.get("method") or "GET").upper(), str(ep.get("url") or ""))
    return ("GET", str(ep))


def _summarize_public_surface(results: Dict[str, Any]) -> Dict[str, Any]:
    # endpoints kovası {url, method, …} sözlükleri tutar (düz URL de olabilir);
    # set(sözlük) 'unhashable dict' ile tüm eki düşürüyordu.
    eps = {_endpoint_key(e) for e in (results.get("endpoints") or [])}
    js_hints = list((results.get("artifacts") or {}).get("js_hints") or []) if isinstance(results.get("artifacts"), dict) else []
    js_candidates = list((results.get("artifacts") or {}).get("js_candidates") or []) if isinstance(results.get("artifacts"), dict) else []
    return {"endpoints": len(eps), "js_hints": len(js_hints), "js_candidates": len(js_candidates)}


def finalize_addendum(results: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    out_dir = ((cfg.get("reporting") or {}).get("output_dir") or "output")
    sections = {
        "auth_coverage_delta": _summarize_auth_gap(),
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
    """WAF/rate-limit engel özeti + tekil engel olayları.

    Sütunlar her satır türünde aynı anlamı taşır (eskiden http_skipped satırında
    neden 'URL' sütununa, URL 'Kod' sütununa kayıyordu)."""
    lines: list[str] = []
    blk = results.get("block_summary")
    if isinstance(blk, dict) and blk:
        reqs = int(blk.get("requests") or 0)
        bans = int(blk.get("bans") or 0)
        rot = int(blk.get("rotations") or 0)
        ratio = f" (%{bans * 100 // reqs})" if reqs else ""
        lines += ["| Metrik | Değer |", "|-|-|",
                  f"| Toplam istek | {reqs} |",
                  f"| WAF/rate-limit engeli (403/429/503) | {bans}{ratio} |",
                  f"| Tor IP rotasyonu | {rot} |", ""]
        if bans and not rot:
            lines += ["_Engel alındı ama çıkış IP'si hiç değişmedi — Tor kontrol portu "
                      "(proxy.tor_control) erişilebilir değildi._", ""]
    rows = []
    for r in results.get("rate_limit_obs") or []:
        if isinstance(r, dict):
            rows.append(["rate_limit", "", str(r.get("url") or ""), str(r.get("status") or ""),
                         str(r.get("retry_after") or r.get("window") or "")])
    for ev in results.get("anti_block_event") or []:
        if isinstance(ev, dict):
            rows.append(["anti_block", str(ev.get("kind") or ev.get("reason") or ""),
                         str(ev.get("url") or ""), str(ev.get("status") or ""),
                         str(ev.get("action") or "")])
    for sk in results.get("http_skipped") or []:
        if isinstance(sk, dict):
            rows.append(["http_skipped", str(sk.get("reason") or ""), str(sk.get("url") or ""),
                         str(sk.get("status") or ""), str(sk.get("error") or "-")[:80]])
    if rows:
        lines += ["| Tür | Neden | URL | Kod | Aksiyon / Hata |", "|-|-|-|-|-|"]
        lines += [f"| {t} | {why} | {u} | {k} | {act} |" for t, why, u, k, act in rows[:200]]
    return "\n".join(lines).rstrip() if lines else "_Engelleme olayına rastlanmadı._"


def _e_table_input_coverage(results: Dict[str, Any]) -> str:
    """Keşfedilen saldırı yüzeyi. ``crawl_summary`` yalnız klasik crawler yolunda
    yazılıyor; yoksa (SPA/tarayıcı keşfi) gerçek kovalardan sayılır — eskiden
    46 endpoint/12 form keşfedilmişken tablo hep 0 gösteriyordu."""
    _crawl_raw = results.get("crawl_summary")
    crawl: Dict[str, Any] = _crawl_raw if isinstance(_crawl_raw, dict) else {}
    _cov_raw = results.get("coverage_summary")
    if isinstance(_cov_raw, list) and _cov_raw and isinstance(_cov_raw[-1], dict):
        _cov_raw = _cov_raw[-1]
    cov: Dict[str, Any] = _cov_raw if isinstance(_cov_raw, dict) else {}
    eps = results.get("endpoints")
    endpoints = int(crawl.get("endpoints") or cov.get("total_unique_endpoints")
                    or (len(eps) if isinstance(eps, list) else 0))
    pages = [p for p in (results.get("forms_meta") or []) if isinstance(p, dict)]
    forms = [f for p in pages for f in (p.get("forms") or []) if isinstance(f, dict)]
    n_forms = int(crawl.get("forms") or len(forms))
    n_inputs = int(crawl.get("inputs") or sum(len(f.get("inputs") or []) for f in forms))
    params = results.get("discovered_params")
    lines = ["| Alan | Değer |", "|-|-|"]
    lines.append(f"| Keşfedilen endpoint | {endpoints} |")
    lines.append(f"| Form sayısı | {n_forms} |")
    lines.append(f"| Input alanı | {n_inputs} |")
    if isinstance(params, list) and params:
        lines.append(f"| Keşfedilen parametre | {len(params)} |")
    # JS analizinden çıkan saldırı yüzeyi ("js" kovası: dosya/uç/sır). Eskiden
    # burada hiç yazılmayan "public_surface" sayılıyordu → satır HEP 0 idi.
    _js = [j for j in (results.get("js") or []) if isinstance(j, dict) and j.get("type")]
    if _js:
        lines.append(f"| JS'den çıkan uç/dosya/sır | {len(_js)} |")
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


_SECURITY_HEADERS = (
    "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
)


def _is_2xx(status: Any) -> bool:
    try:
        return 200 <= int(status) < 300
    except (TypeError, ValueError):
        return False


def _security_header_matrix(rec: Dict[str, Any]) -> Dict[str, Any]:
    """security_headers kovası ham yanıt başlıklarını ({ad: değer}) taşır; tablo
    {ad: {status, note}} bekliyordu → başlık satırı basılıp tablo boş kalıyordu."""
    raw = rec.get("headers")
    if not isinstance(raw, dict) or not raw or any(isinstance(v, dict) for v in raw.values()):
        return rec
    present = {str(k).lower(): str(v) for k, v in raw.items()}
    matrix = {}
    for h in _SECURITY_HEADERS:
        val = present.get(h.lower())
        matrix[h] = ({"status": "Var", "note": val[:80]} if val is not None
                     else {"status": "Eksik", "note": ""})
    note = f"{rec.get('url') or ''} (HTTP {rec.get('status')})" if rec.get("status") else ""
    return {"matrix": matrix, "source": note}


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
        if isinstance(hdr_raw, list):
            recs = [r for r in hdr_raw if isinstance(r, dict)]
            # Başlık özeti gerçek bir sayfadan (2xx) alınmalı; WAF engel/hata sayfası
            # sitenin başlıklarını temsil etmez (circlecoffee: 403 sayfası → hepsi "Eksik").
            hdr_raw = next((r for r in recs if _is_2xx(r.get("status"))), None)
            if hdr_raw is None and recs:
                bad = recs[0]
                lines_note = (f"_Güvenlik başlığı özeti yalnız engel/hata yanıtından alınabildi "
                              f"({bad.get('url') or ''}, HTTP {bad.get('status')}) — sitenin "
                              f"gerçek başlıklarını temsil etmez; başlık bulgularına bakın._")
                hdr_raw = {"_note": lines_note}
        if isinstance(hdr_raw, dict):
            hdr = _security_header_matrix(hdr_raw)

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
    if isinstance(hdr, dict) and hdr.get("_note"):
        lines.append(str(hdr["_note"]))
        lines.append("")
    elif hdr:
        matrix = hdr.get("matrix") or hdr.get("headers") or {}
        if not matrix and isinstance(hdr, dict):
            # Bazı formatlarda doğrudan {header: {status,note}} gelir
            matrix = {k: v for k, v in hdr.items() if isinstance(v, dict)}
        if matrix:
            lines.append("**Security Headers Özeti**"
                         + (f" — {hdr['source']}" if hdr.get("source") else ""))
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
        except (KeyError, TypeError, ValueError) as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "core.reporting._markdown._sort_key", _swallowed)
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


def _section(title: str, body: Any) -> list[str]:
    """Boş bölüm basılmaz (eskiden her bulguda 5 adet "**Başlık** —" satırı vardı)."""
    text = str(body or "").strip()
    return [f"**{title}**", text, ""] if text and text != "—" else []


def _excerpt(val: Any, limit: int = 1200) -> str:
    if isinstance(val, (dict, list)):
        val = json.dumps(val, ensure_ascii=False, default=str)
    text = str(val or "").strip()
    return text[:limit] + ("\n…" if len(text) > limit else "")


def _render_finding_detail(idx: int, it: Dict[str, Any]) -> list[str]:
    sev = _norm_sev_en(it.get("severity"))
    out = [f"### {idx}. {finding_title(it)} — {sev}"]
    out += _section("Açıklama", finding_description(it))
    out += _section("Etki", it.get("impact"))
    out += _section("Kök Neden", it.get("root_cause"))
    loc = [f"- URL: {it.get('url')}"] if it.get("url") else []
    param = it.get("parameter") or it.get("param")
    if param:
        loc.append(f"- Parametre: `{param}`")
    if it.get("source") or it.get("tool"):
        loc.append(f"- Araç: {it.get('source') or it.get('tool')}")
    out += _section("Konum", "\n".join(loc))
    out += _section("Nasıl Tespit Edildi", it.get("how_detected"))
    out += _section("Nasıl Doğrulandı", _verification_lines(it) or it.get("how_verified"))
    ps = it.get("payload_sample") or ""
    if ps:
        out += ["**Kullanılan Payload/Komut**", "", "```", str(ps), "```", ""]
    req = it.get("request") or it.get("raw_request")
    resp = it.get("response") or it.get("raw_response")
    if req or resp:
        out.append("**Kanıt (istek / yanıt)**")
        out.append("")
        out.append("```http")
        if req:
            out.append(_excerpt(req))
        if req and resp:
            out.append("")
            out.append("--- yanıt ---")
        if resp:
            out.append(_excerpt(resp))
        out.append("```")
        out.append("")
    steps = [s for s in (it.get("repro_steps") or []) if isinstance(s, str)]
    _av_poc = (it.get("active_verification") or {}).get("poc") if isinstance(
        it.get("active_verification"), dict) else ""
    if steps or _av_poc:
        out.append("**Yeniden Üretim Adımları**")
        out += [f"- {s}" for s in steps]
        if _av_poc:
            out += ["- Doğrulanmış yeniden üretme komutu:", "```bash", str(_av_poc), "```"]
        out.append("")
    out += _section("Düzeltme Önerisi", it.get("remediation"))
    out += _section("POC Artefaktları (dosya yolu)", it.get("poc_path") or it.get("artifact_path"))
    return out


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
    # Canlı panelle aynı tanım: "açık" = Low ve üstü; Info kayıtları ayrıca sayılır
    # (eskiden 136 "bulgu" yazıyordu, panel 45 açık gösteriyordu).
    n_info = sev_counts.get("Informational", 0)
    n_vuln = sum(sev_counts.values()) - n_info
    risk_brief = [f"{sev_counts[k]} {k.lower()}" for k in ("Critical", "High", "Medium", "Low")
                  if sev_counts.get(k, 0)]
    risk_sentence = ", ".join(risk_brief) if risk_brief else "kritik/yüksek açık yok"

    lines: list[str] = []
    lines.append(f"# WebSecure Raporu — {target}")
    lines.append("")
    lines.append(f"_Tarih:_ {when}")
    lines.append("")
    lines.append("## Özet (Yönetici)")
    _impact = (" İş etkisi: müşteri verisi, kimlik doğrulama ve hizmet sürekliliği risk altında "
               "olabilir; acil öncelik kritik/yüksek bulguların giderilmesidir."
               if sev_counts.get("Critical") or sev_counts.get("High") else "")
    lines.append(f"{n_vuln} açık bulgu (Low ve üstü): {risk_sentence}; ayrıca {n_info} bilgi kaydı.{_impact}")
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
        # Üretilen her grafik (risk önce). Eskiden yalnız risk/success/tried türleri
        # aranıyordu; üretilen 'failed' grafiği rapora hiç girmiyordu.
        for _kind in sorted(kinds, key=lambda k: (k != "risk", k)):
            lines.append(_img(kinds[_kind]))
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
    _skipped = _render_skipped_summary(results)
    if _skipped:
        lines.append(_skipped)
        lines.append("")

    # ===== Teknik Detay (Her bulgu) =====
    lines.append("## Teknik Detay")
    rank_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    items_sorted = sorted(items, key=lambda i: -rank_order.get(normalize_severity(i.get("severity")), 0))
    for idx, it in enumerate(items_sorted, 1):
        lines.extend(_render_finding_detail(idx, it))

    # ===== Sözlük =====
    lines.append(_e_glossary())

    return "\n".join(lines)


# --- Phase logging helpers (no try/except) ---


def _render_skipped_summary(results: Dict[str, Any]) -> str:
    """Tamamlanamayan / atlanan fazlar: watchdog zaman aşımı, faz hatası ve aşama
    atlama nedenleri. Eskiden bu fonksiyon hiçbir yerden çağrılmıyordu ve meta
    ezildiği için atlanan aşamalar rapora hiç ulaşmıyordu."""
    rows: list[tuple[str, str, str]] = []
    for e in results.get("errors") or []:
        if isinstance(e, dict) and e.get("type") == "phase_timeout":
            rows.append((str(e.get("phase") or "?"), "süre doldu",
                         f"{e.get('timeout_secs')} sn sonra watchdog tarafından kesildi"))
        elif isinstance(e, dict) and e.get("type") == "internal_error":
            rows.append((str(e.get("phase") or "?"), f"iç kod hatası ({e.get('exc_type') or '?'})",
                         str(e.get("error") or "")[:160]))
    for e in results.get("phase_error") or []:
        if isinstance(e, dict):
            _m_raw = e.get("meta")
            m: Dict[str, Any] = _m_raw if isinstance(_m_raw, dict) else {}
            rows.append((str(m.get("phase") or e.get("target") or "?"),
                         str(m.get("exc_type") or "hata"), str(e.get("message") or "")[:160]))
    meta = results.get("meta")
    stages = coerce_meta(meta).get("stages", []) if meta is not None else []
    for st in stages:
        status = str(st.get("status") or "")
        sev = str(st.get("severity") or "").lower()
        why = st.get("reason") or st.get("error") or st.get("message") or ""
        if (status and status != "ok") or st.get("error") or sev == "warning":
            rows.append((str(st.get("stage")), status or sev or "uyarı", str(why)[:160]))
    if not rows:
        return ""
    lines = ["### Tamamlanamayan / Atlanan Fazlar",
             "_Bu fazların sonuçları eksik ya da hiç yok; ilgili açık türleri test edilmemiş olabilir._",
             "", "| Faz | Durum | Ayrıntı |", "|-|-|-|"]
    seen = set()
    for row in rows:
        if row not in seen:
            seen.add(row)
            lines.append("| {} | {} | {} |".format(*(c.replace("|", "/") for c in row)))
    return "\n".join(lines)
