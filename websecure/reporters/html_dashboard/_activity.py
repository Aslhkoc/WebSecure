"""Tarama aktivitesi: saldiri denemeleri paneli ve faz hatalari.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations
import logging

from websecure.reporters.html_dashboard._common import (
    _escape,
)


def _render_attack_attempts(results: dict) -> str:
    """Collapsed per-input log of injection attempts (which payload was tried at
    which input, and what came back). Successful/confirmed attempts also appear in
    the Findings table; this panel is the full record incl. the misses, kept
    collapsed so it never clutters the report ("basınca açılsın başarısızlıklar").

    Reads ``results['attack_attempts']`` (set by reporting._attach_runtime_telemetry);
    falls back to the live HTTP-layer snapshot if a caller rendered without it.
    """
    attempts = results.get("attack_attempts") if isinstance(results, dict) else None
    if not attempts:
        try:
            from websecure.core.http import snapshot_attack_attempts
            attempts = snapshot_attack_attempts()
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "reporters.html_dashboard._activity._render_attack_attempts", _swallowed)
            attempts = None
    if not isinstance(attempts, list) or not attempts:
        return ""

    _OUT = {
        "passed":       ("Geçti / Yansıdı", "var(--sev-high)"),
        "server_error": ("Sunucu Hatası (500)", "var(--sev-critical)"),
        "blocked":      ("Engellendi (WAF/4xx)", "var(--text-muted)"),
        "error":        ("Bağlantı Hatası", "var(--text-muted)"),
        "other":        ("Diğer", "var(--text-muted)"),
    }
    total_inputs = len(attempts)
    total_payloads = sum(len(a.get("payloads") or []) for a in attempts)
    total_reqs = sum(int(a.get("total") or 0) for a in attempts)

    rows = []
    for a in attempts[:80]:
        method = _escape(str(a.get("method", "GET")))
        endpoint = _escape(str(a.get("endpoint", ""))[:160])
        param = _escape(str(a.get("param", "")))
        total = int(a.get("total") or 0)
        outcomes = a.get("outcomes") or {}
        badges = ""
        for oc, cnt in sorted(outcomes.items(), key=lambda x: -x[1]):
            lbl, col = _OUT.get(oc, (oc, "var(--text-muted)"))
            badges += (f"<span style='background:rgba(0,0,0,0.25); border:1px solid {col}; color:{col}; "
                       f"border-radius:4px; padding:1px 6px; font-size:0.73rem; margin-right:4px; white-space:nowrap;'>"
                       f"{_escape(lbl)}: {cnt}</span>")
        pl_rows = "".join(
            f"<li><code style='color:var(--sev-high); font-size:0.8rem; word-break:break-all;'>{_escape(str(p)[:160])}</code></li>"
            for p in (a.get("payloads") or [])
        )
        samp_html = ""
        for s in (a.get("samples") or []):
            lbl, col = _OUT.get(s.get("outcome"), ("?", "var(--text-muted)"))
            resp = str(s.get("response", "") or "")
            resp_block = (
                f"<details style='margin-top:3px;'><summary style='cursor:pointer; font-size:0.74rem; color:var(--accent);'>dönen yanıt</summary>"
                f"<pre style='font-size:0.74rem; max-height:170px; overflow:auto; margin:3px 0 0;'>{_escape(resp[:600])}</pre></details>"
                if resp else ""
            )
            samp_html += (
                f"<div style='margin:6px 0; padding:6px 8px; background:#0d1117; border-left:3px solid {col}; border-radius:3px;'>"
                f"<div style='font-size:0.78rem; word-break:break-all;'>💉 <code style='color:var(--sev-high)'>{_escape(str(s.get('payload',''))[:160])}</code> "
                f"→ <strong style='color:{col}'>HTTP {int(s.get('status') or 0)} ({_escape(lbl)})</strong></div>"
                f"{resp_block}</div>"
            )
        rows.append(
            f"<details style='border:1px solid var(--border); border-radius:5px; margin-bottom:6px; padding:6px 10px;'>"
            f"<summary style='cursor:pointer; line-height:1.7;'><code style='color:var(--accent)'>{method}</code> "
            f"<code style='font-size:0.82rem;'>{endpoint}</code> — giriş: <code style='color:var(--sev-high)'>{param}</code> "
            f"<span style='color:var(--text-muted); font-size:0.8rem;'>({total} istek)</span> {badges}</summary>"
            f"<div style='margin-top:8px;'>"
            f"<div style='font-weight:600; font-size:0.82rem; margin-bottom:4px;'>Denenen payloadlar ({len(a.get('payloads') or [])}):</div>"
            f"<ul style='margin:0 0 8px 18px;'>{pl_rows}</ul>"
            + (f"<div style='font-weight:600; font-size:0.82rem; margin:8px 0 4px;'>Örnek istek/yanıtlar:</div>{samp_html}" if samp_html else "")
            + "</div></details>"
        )
    more = ("<p style='color:var(--text-muted); font-size:0.8rem; margin-top:8px;'>… ve daha fazla giriş noktası "
            f"(en yoğun ilk 80 gösteriliyor / toplam {total_inputs})</p>") if total_inputs > 80 else ""

    return f"""
    <details class="card" style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
        <summary style="cursor:pointer; font-size:1.05rem; font-weight:600;">[flask] Saldırı Denemeleri — {total_inputs} giriş noktası · {total_payloads} farklı payload · {total_reqs} istek</summary>
        <p style="color:var(--text-muted); font-size:0.85rem; margin:0.8rem 0;">
            Her giriş noktasında denenen payloadlar ve dönen yanıtlar. <strong>Başarılı/doğrulanan</strong> denemeler ayrıca yukarıdaki <strong>Bulgular</strong> tablosunda yer alır; bu panel başarısız denemeleri de kapsar. Satıra tıkla → payload listesi ve örnek yanıtları aç.
        </p>
        <div style="margin-top:1rem;">{"".join(rows)}{more}</div>
    </details>
    """


def _build_phase_errors_html(results):
    """Faz hatalari paneli."""
    # --- Phase Errors Section ---
    # Faz hataları İKİ ayrı kovaya yazılıyordu ve rapor yalnızca birini okuyordu:
    #   • results["phase_error"]  → runner-seviyesi yakalanan hatalar (ssrf/idor/…)
    #   • results["errors"]       → watchdog timeout'ları (type="phase_timeout") ve
    #                                yakalanmamış thread çökmeleri (type="phase_error")
    # Eski kod sadece "phase_error" kovasını gösterdiği için sqlmap/waf_detect/ffuf
    # gibi TIMEOUT'a düşen ~18 faz raporda görünmüyordu (terminalde "exceeded …s —
    # skipped" yazsa da). Artık her iki kaynağı birleştir, normalize et, tekilleştir.
    def _norm_phase_errs(res):
        out = []
        seen = set()

        def _push(phase, exc_type, message):
            phase = (phase or "-").strip() or "-"
            exc_type = (exc_type or "").strip()
            message = (message or "").strip()
            key = (phase, exc_type, message)
            if key in seen:
                return
            seen.add(key)
            out.append({"phase": phase, "exc_type": exc_type, "message": message})

        # 1) Dedicated phase_error bucket (already in {meta:{phase,exc_type}, message})
        for e in (res.get("phase_error") or []):
            if not isinstance(e, dict):
                continue
            m = e.get("meta") if isinstance(e.get("meta"), dict) else {}
            _push(m.get("phase") or e.get("phase"), m.get("exc_type"), e.get("message"))

        # 2) errors bucket: surface phase_timeout + phase_error entries too
        for e in (res.get("errors") or []):
            if not isinstance(e, dict):
                continue
            etype = str(e.get("type") or "").strip().lower()
            if etype == "phase_timeout":
                secs = e.get("timeout_secs")
                _push(
                    e.get("phase"),
                    "PhaseTimeout",
                    f"phase exceeded {secs}s — skipped to prevent hang" if secs
                    else "phase timed out — skipped to prevent hang",
                )
            elif etype == "internal_error":
                # core/swallow_watch: geniş except'te yutulan programlama hatası
                _push(e.get("phase"), e.get("exc_type") or "InternalError",
                      f"İç kod hatası — {e.get('error') or ''}")
            elif etype == "phase_error":
                m = e.get("meta") if isinstance(e.get("meta"), dict) else {}
                raw = str(e.get("error") or e.get("message") or "")
                exc = m.get("exc_type") or (raw.split(":", 1)[0] if ":" in raw else "")
                _push(e.get("phase") or m.get("phase"), exc, raw or e.get("message"))
            else:
                # 3) type'sız ama gerçek başarısızlık taşıyan kayıtlar — main.py'nin
                #    offensive bölümü hataları {stage:X, error:Y} (type YOK) olarak
                #    yazıyor (ör. ssrf_xxe "missing ctx", bizlogic "'str'.items()",
                #    "module_missing"). Eskiden bunlar HİÇBİR yerde görünmüyordu →
                #    "çalışmayan tarama" raporda gizli kalıyordu. error/message taşıyan
                #    her errors-kovası kaydını yüzeye çıkar (stage→phase).
                raw = e.get("error") or e.get("message")
                if not raw:
                    continue
                raw = str(raw)
                phase = e.get("phase") or e.get("stage")
                if not phase:
                    continue
                exc = raw.split(":", 1)[0].strip() if ":" in raw else "ScanError"
                # Çok uzun exc_type (aslında düz mesaj) → kısalt
                if len(exc) > 40 or " " in exc:
                    exc = "ScanError"
                _push(phase, exc, raw)
        return out

    phase_errors = _norm_phase_errs(results)
    phase_errors_html = ""
    if phase_errors:
        err_rows = "".join(
            f"<tr>"
            f"<td style='font-family:monospace; color:var(--sev-high)'>{_escape(e.get('phase', '-'))}</td>"
            f"<td style='color:var(--sev-medium)'>{_escape(e.get('exc_type', ''))}</td>"
            f"<td style='font-size:0.85rem; color:var(--text-muted)'>{_escape(e.get('message', ''))}</td>"
            f"</tr>"
            for e in phase_errors
        )
        phase_errors_html = f"""
        <div class="card" style="background:rgba(210,153,34,0.07); border:1px solid var(--sev-high); border-radius:6px; padding:1.5rem; margin-bottom:2rem;">
            <h3 style="margin-top:0; color:var(--sev-high);">[!] Tarama Faz Hataları ({len(phase_errors)})</h3>
            <p style="color:var(--text-muted); font-size:0.9rem; margin-bottom:1rem;">Bazı tarama fazları hata aldı, zaman aşımına uğradı ya da içlerinde bir kod hatası yutuldu. Bu fazlardan gelen sonuçlar eksik olabilir.</p>
            <div class="table-container">
                <table>
                    <thead><tr><th>Faz</th><th>Hata Tipi</th><th>Mesaj</th></tr></thead>
                    <tbody>{err_rows}</tbody>
                </table>
            </div>
        </div>
        """
    return phase_errors_html
