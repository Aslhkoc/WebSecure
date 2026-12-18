"""
websecure.core.live_monitor
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Tarama sırasında terminal çıktısı: olay merkezi (LiveMonitor) + iki görünüm.

LiveMonitor tüm tarama olaylarını (HTTP isteği, faz başlangıcı/bitişi, bulgu,
IP rotasyonu, ban, checkpoint) TEK noktadan alır, sayaçları tutar ve çizimi
bir görünüme (MonitorView) devreder:

* PanelView — gerçek terminalde (rich mevcut): yerinde güncellenen TEK panel.
  Hedef/süre/profil, faz ilerleme çubuğu, şu an çalışan fazlar ve her birinin
  son yaptığı istek, renkli bulgu kutusu, istek/hız/engel sayaçları. İstek
  satırları ekrana DEĞİL günlük dosyasına (output/logs/requests_*.log) yazılır.
  Tarayıcı penceresi ya da ses YOKTUR.
* LineView — terminal değilse (çıktı dosyaya/CI'ya yönlendirilmiş), --debug
  ya da WEBSECURE_LIVE_PANEL=0: eski satır-satır çıktı (her istek bir satır).

SOLID: görünümler MonitorView soyutlamasını uygular (LSP/OCP); LiveMonitor
yalnız olay toplama + sayaçtan sorumludur (SRP) ve görünüme bağımlılığı
soyutlama üzerindendir (DIP). Geriye dönük: reporting paketi bu modülü
re-export eder (get_live_monitor, console_alert).
"""
from __future__ import annotations

import logging
import atexit
import os
import sys
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from websecure.core.redaction import mask_known_secrets

_logger = logging.getLogger(__name__)

# Buckets that are NOT security findings — VULN sayacına girmez
_SYSTEM_BUCKETS: frozenset = frozenset({
    "errors", "meta", "nmap", "portscan", "tls", "sessions",
    "security_headers", "tech_stack", "egress_degraded",
    "passive_recon", "passive", "dns", "subdomain", "subdomains",
    # circuit_breaker trip = operasyonel teşhis, zafiyet değil
    "circuit_breaker",
})
# "Gerçek açık değil" anlamındaki severity değerleri
_NON_VULN_SEVS: frozenset = frozenset({"info", "informational", "note", "notice", "debug"})

_SEV_ORDER = ("critical", "high", "medium", "low")
_SEV_LABEL = {"critical": "KRİTİK", "high": "YÜKSEK", "medium": "ORTA", "low": "DÜŞÜK"}


class _Theme:
    """Panel renk paleti — tek kaynak (terminal truecolor; 256 renge rich düşürür).

    Siber/SOC konsolu: kırmızı = saldırı & kritik, mavi = çerçeve & bilgi,
    yeşil = başarı & ilerleme, kehribar = uyarı. Gri tonlar etiketler için.
    """
    RED = "#ff2a4f"
    RED_SOFT = "#ff6b85"
    BLUE = "#1fa3ff"
    CYAN = "#3fe0ff"
    GREEN = "#2bff88"
    AMBER = "#ffb020"
    TEXT = "#c8d3de"
    BRIGHT = "#eef5fb"
    LABEL = "#6b7c8f"
    FAINT = "#3b4857"
    INK = "#0a0e13"

    SEV = {
        "critical": f"bold {INK} on {RED}",
        "high": f"bold {RED}",
        "medium": f"bold {AMBER}",
        "low": f"{BLUE}",
    }
    METHOD = {"GET": BLUE, "POST": RED_SOFT, "PUT": AMBER, "PATCH": AMBER, "DELETE": RED}


_SEV_STYLE = _Theme.SEV
_SPIN = "▖▘▝▗"


def _sev_key(sev: str) -> str:
    s = (sev or "").lower()
    for k in _SEV_ORDER:
        if k in s:
            return k
    if "yuksek" in s or "yüksek" in s:
        return "high"
    if "orta" in s:
        return "medium"
    return "low"


def _short(text: str, n: int) -> str:
    text = str(text or "")
    return text if len(text) <= n else text[: n - 1] + "…"


def _printable(text: Any, limit: int = 240) -> str:
    """Payload'u tek satırlık, kontrol karakteri içermeyen metne çevirir
    (\\n, \\r, \\t görünür kaçışa dönüşür; panel satırı bozulmaz)."""
    s = str(text or "")
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    s = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in s)
    return _short(s, limit)


def _path_of(url: str) -> str:
    """Panelde gösterilecek kısa yol: /rest/products/search?q=… (#/rota dahil)."""
    try:
        p = urlparse(url)
    except ValueError:
        return url
    out = p.path or "/"
    if p.query:
        out += "?" + p.query
    if p.fragment:
        out += "#" + p.fragment
    return out


def _fmt_dur(sec: float) -> str:
    sec = max(0, int(sec))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


# ---------------------------------------------------------------------------
# Görünüm soyutlaması
# ---------------------------------------------------------------------------

@dataclass
class ScanInfo:
    """Panel başlığı için tarama bilgisi."""
    target: str = ""
    profile: str = ""
    authenticated: Optional[bool] = None
    tor: bool = False
    phases: List[Tuple[str, str]] = field(default_factory=list)   # (id, başlık)


class MonitorView(ABC):
    """LiveMonitor olaylarını çizen görünüm. Her yöntem çağıran thread'de çalışır."""

    def begin(self, info: ScanInfo) -> None:            # tarama planı başladı
        """Varsayılan: yapılacak bir şey yok (kancalı isteğe bağlı yöntem)."""
        return None

    @abstractmethod
    def phase_started(self, pid: str, title: str) -> None: ...

    def phase_finished(self, pid: str, status: str) -> None:
        """Varsayılan: bitiş satırı yok (LineView'de faz başlığı yeterli)."""
        return None

    @abstractmethod
    def request(self, n: int, method: str, url: str, phase: str, param: str, payload: str) -> None: ...

    @abstractmethod
    def event(self, kind: str, text: str) -> None: ...   # rotasyon / ban / resume

    @abstractmethod
    def finding(self, n: int, bucket: str, item: Dict[str, Any]) -> None: ...

    @abstractmethod
    def note(self, bucket: str, text: str) -> None: ...  # bilgi amaçlı (zafiyet değil) kayıt

    @abstractmethod
    def alert(self, item: Dict[str, Any]) -> None: ...   # "Kill Cam" uyarısı (console_alert)

    @abstractmethod
    def finish(self, totals: Dict[str, int]) -> None: ...


class LineView(MonitorView):
    """Satır-satır çıktı (terminal değilken / --debug): her olay bir satır."""

    _R, _Y, _G, _C, _M = "\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[95m"
    _DIM, _B, _RS = "\033[2m", "\033[1m", "\033[0m"

    _TECH_ICON: Dict[str, str] = {
        "sql": "[inject]", "sqli": "[inject]", "xss": "[!]", "ssti": "[fire]",
        "ssrf": "[web]", "lfi": "[dir]", "rce": "[!]", "idor": "[key]",
        "csrf": "[unlock]", "crlf": "<-", "smuggling": "[ship]", "race": "[done]",
        "prototype": "[bio]", "jwt": "[ticket]", "upload": "[send]", "redirect": "->",
        "discovery": "[search]", "crawler": "[spider]", "nmap": "[map]",
    }

    def __init__(self, show_requests: bool = True) -> None:
        # show_requests=False: panelli tarama bittikten sonra (rapor/skorlama) gelen
        # istekler ekrana satır satır dökülmesin — panelin sözü: istek akışı ekranda yok.
        self._show_requests = show_requests
        try:
            from rich.console import Console
            self._console: Any = Console(highlight=False)
        except ImportError:
            self._console = None

    @staticmethod
    def _ts() -> str:
        return time.strftime("%H:%M:%S")

    def _print(self, line: str) -> None:
        if self._console is not None:
            self._console.print(line, markup=False, highlight=False)
        else:
            print(line)

    def phase_started(self, pid: str, title: str) -> None:
        print(f"[•] Faz: {title}")
        self._print(f"\n{self._DIM}[{self._ts()}]{self._RS}  "
                    f"{self._B}{self._C}{'-' * 10} PHASE: {title.upper()} {'-' * 10}{self._RS}\n")

    def request(self, n, method, url, phase, param, payload) -> None:
        if not self._show_requests:
            return
        icon = self._TECH_ICON.get((phase or "").lower(), "->")
        parts = [f"{self._DIM}[{self._ts()}]{self._RS}", f"{self._C}{icon} #{n:05d}{self._RS}",
                 f"{self._B}{method:6s}{self._RS}", _short(url, 80)]
        if param:
            parts.append(f"{self._Y}param={param}{self._RS}")
        if payload:
            parts.append(f"{self._M}payload={_short(payload, 60)!r}{self._RS}")
        self._print("  ".join(parts))

    def event(self, kind: str, text: str) -> None:
        color = {"rotation": self._M, "ban": self._Y, "resume": self._G}.get(kind, self._C)
        label = {"rotation": "-> IP ROTATED", "ban": "[!] BAN DETECTED", "resume": "-> RESUME"}.get(kind, kind)
        self._print(f"{self._DIM}[{self._ts()}]{self._RS}  {color}{label}{self._RS}  {text}")

    def note(self, bucket: str, text: str) -> None:
        self._print(f"{self._DIM}[{self._ts()}]{self._RS}  {self._G}[{bucket.upper()}]{self._RS}  {text}")

    def finding(self, n: int, bucket: str, item: Dict[str, Any]) -> None:
        sev = str(item.get("severity") or "Info").lower().strip()
        vtype = str(item.get("type") or bucket)
        url = str(item.get("url") or item.get("target") or "")[:70]
        param = str(item.get("parameter") or item.get("param") or "")
        payload = str(item.get("payload") or "")[:60]
        msg = str(item.get("message") or item.get("details") or "")[:120]
        color, icon = {"critical": (self._R, "[Critical]"), "high": (self._Y, "[High]"),
                       "medium": (self._C, "[Medium]")}.get(_sev_key(sev), (self._G, "[Low]"))
        self._print(
            f"\n{color}{self._B}{'#' * 60}\n"
            f"  {icon} VULN #{n}: {vtype.upper()}  [{sev.upper()}]\n"
            + (f"  URL    : {url}\n" if url else "")
            + (f"  PARAM  : {param}\n" if param else "")
            + (f"  PAYLOAD: {payload}\n" if payload else "")
            + (f"  DETAY  : {msg}\n" if msg and not url else "")
            + f"{'#' * 60}{self._RS}\n"
        )

    def alert(self, item: Dict[str, Any]) -> None:
        sev = str(item.get("severity") or "Info").lower()
        color = self._R if ("critical" in sev or "high" in sev) else self._Y
        icon = "[[!]]" if "critical" in sev else ("[[fire]]" if "high" in sev else "[[!]]")
        title = str(item.get("type") or item.get("title") or "Vulnerability")
        print(f"\n{color}{self._B}{icon} {title.upper()} DETECTED!{self._RS}")
        print(f"{color} +- Target:  {item.get('url') or item.get('target') or 'N/A'}{self._RS}")
        print(f"{color} +- Payload: {item.get('payload') or 'N/A'}{self._RS}")
        print(f"{color} +- Severity: {sev.upper()}{self._RS}\n")

    def finish(self, totals: Dict[str, int]) -> None:
        self._print(f"\n{self._B}{self._G}[SCAN COMPLETE]  Requests: {totals['requests']}  "
                    f"Findings: {totals['findings']}  IP Rotations: {totals['rotations']}{self._RS}\n")


class MonitorState:
    """Canlı izleme DURUMU — terminal paneli (PanelView) ve masaüstü penceresi
    (core.monitor_window) aynı sınıfı kullanır (SRP: durum ≠ çizim). Thread-safe.

    Olay yöntemleri isteğe bağlı ``at`` (time.monotonic tabanlı an) alır: pencere
    süreci olayları dosyadan sonradan okuduğunda gerçek zamanlamayı korur.
    """

    _RATE_WINDOW_S = 10.0

    def __init__(self, feed_max: int = 8) -> None:
        self._lock = threading.RLock()
        self._info = ScanInfo()
        self._t0 = time.monotonic()
        self._running: Dict[str, Dict[str, Any]] = {}       # pid -> {title, t0, last, payload}
        self._done: List[Tuple[str, str, float]] = []      # (başlık, durum, süre)
        self._findings: List[Dict[str, Any]] = []
        self._finding_index: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
        self._sev_counts: Dict[str, int] = {k: 0 for k in _SEV_ORDER}
        self._events: Deque[str] = deque(maxlen=1)
        # Son denemeler (eski görünür-Chrome'un yerini alan canlı akış). Halka tampon:
        # bellek ve ekran boyu sabit; tam geçmiş istek günlüğü dosyasındadır.
        self._feed: Deque[Dict[str, Any]] = deque(maxlen=max(1, int(feed_max)))
        self._req_times: Deque[float] = deque()
        self._requests = 0
        self._blocked = 0

    @staticmethod
    def _now(at: Optional[float]) -> float:
        return time.monotonic() if at is None else float(at)

    def set_info(self, info: ScanInfo, at: Optional[float] = None) -> None:
        with self._lock:
            self._info = info
            self._t0 = self._now(at)

    def phase_started(self, pid: str, title: str, at: Optional[float] = None) -> None:
        with self._lock:
            self._running[pid] = {"title": title, "t0": self._now(at), "last": "", "payload": ""}

    def phase_finished(self, pid: str, status: str, at: Optional[float] = None) -> None:
        with self._lock:
            st = self._running.pop(pid, None)
            if st is not None:
                self._done.append((st["title"], status, self._now(at) - st["t0"]))

    def request(self, n, method, url, phase, param, payload, at: Optional[float] = None) -> None:
        now = self._now(at)
        with self._lock:
            self._requests = n
            self._req_times.append(now)
            while self._req_times and now - self._req_times[0] > self._RATE_WINDOW_S:
                self._req_times.popleft()
            doing = f"{method} {_path_of(url)}" + (f"  ({param})" if param else "")
            tried = _printable(payload) if payload else ""
            st = self._running.get(phase or "")
            if st is None and len(self._running) == 1:   # faz adı eşleşmezse tek çalışan faza yaz
                st = next(iter(self._running.values()))
            if st is not None:
                st["last"] = doing
                st["payload"] = tried
            self._feed.append({
                "ts": time.strftime("%H:%M:%S"), "n": n,
                "phase": st["title"] if st is not None else (phase or "-"),
                "method": (method or "").upper(), "path": _path_of(url),
                "param": _printable(param, 40) if param else "", "payload": tried,
            })

    def event(self, kind: str, text: str, at: Optional[float] = None) -> None:
        with self._lock:
            if kind == "ban":
                self._blocked += 1
            label = {"rotation": "IP değişti", "ban": "Engellendi", "resume": "Kaldığı yerden"}.get(kind, kind)
            self._events.append(f"{time.strftime('%H:%M:%S')} {label}: {_short(text, 70)}")

    def finding(self, n: int, bucket: str, item: Dict[str, Any], at: Optional[float] = None) -> None:
        sev = _sev_key(str(item.get("severity") or ""))
        with self._lock:
            rec = {
                "t": self._now(at) - self._t0,
                "sev": sev,
                "type": str(item.get("type") or bucket),
                "where": _path_of(str(item.get("url") or item.get("target") or "")),
                "param": str(item.get("parameter") or item.get("param") or ""),
            }
            key = (sev, rec["type"], rec["where"], rec["param"])
            # Aynı açık birden çok kez kaydedilebilir (kova/araç tekrarı) → tek satır, ×N.
            prev = self._finding_index.get(key)
            if prev is not None:
                prev["count"] += 1
                return
            rec["count"] = 1
            self._finding_index[key] = rec
            self._findings.append(rec)
            self._sev_counts[sev] += 1

    def rate(self, now: Optional[float] = None) -> float:
        """Son pencere (10 sn) içindeki istek/sn; istek gelmese de pencere kayar."""
        now = self._now(now)
        with self._lock:
            while self._req_times and now - self._req_times[0] > self._RATE_WINDOW_S:
                self._req_times.popleft()
            return len(self._req_times) / self._RATE_WINDOW_S


class PanelView(MonitorState, MonitorView):
    """Yerinde güncellenen tek terminal paneli (rich.Live). Thread-safe."""

    _MAX_FINDINGS_SHOWN = 6
    _MAX_DONE_SHOWN = 4
    _MAX_FEED_SHOWN = 8          # canlı akışta görünen son deneme sayısı (sabit; birikmez)

    def __init__(self, console: Any, log_path: Optional[Path]) -> None:
        MonitorState.__init__(self, feed_max=self._MAX_FEED_SHOWN)
        self._console = console
        self._log_path = log_path
        self._log_fh: Any = None
        self._live: Any = None
        if log_path is not None:
            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                self._log_fh = open(log_path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
            except OSError as exc:
                _logger.debug("[LiveMonitor] istek günlüğü açılamadı %s: %r", log_path, exc)
                self._log_path = None

    # -- yaşam döngüsü -----------------------------------------------------
    def begin(self, info: ScanInfo) -> None:
        from rich.live import Live
        self.set_info(info)
        # Diğer modüllerin print/log çıktısı panelin ÜSTÜNE akar (redirect), panel sabit kalır.
        self._live = Live(get_renderable=self._render, console=self._console,
                          refresh_per_second=4, transient=True,
                          redirect_stdout=True, redirect_stderr=True)
        self._live.start()
        self._retarget_log_handlers()

    def _retarget_log_handlers(self) -> None:
        """Konsola yazan logging handler'ları açılışta ESKİ sys.stdout nesnesini
        tutar → Live'ın yönlendirmesini atlayıp paneli bozar. Panel süresince onları
        Live'ın vekil akımına çevir; finish'te eski akımı geri ver."""
        self._handler_streams: List[Tuple[Any, Any]] = []
        originals = {id(sys.__stdout__), id(sys.__stderr__)}
        for name in ("", "websecure"):
            for h in logging.getLogger(name).handlers:
                stream = getattr(h, "stream", None)
                if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) \
                        and id(stream) in originals:
                    target = sys.stderr if stream is sys.__stderr__ else sys.stdout
                    self._handler_streams.append((h, h.setStream(target)))

    def _restore_log_handlers(self) -> None:
        for h, old in getattr(self, "_handler_streams", []):
            try:
                h.setStream(old)
            except (ValueError, AttributeError):
                pass
        self._handler_streams = []

    def finish(self, totals: Dict[str, int]) -> None:
        live, self._live = self._live, None
        self._restore_log_handlers()
        if live is not None:
            try:
                live.stop()
            except Exception as exc:
                _logger.debug("[LiveMonitor] panel durdurulamadı: %r", exc)
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None
        self._print_final(totals)

    # -- olaylar (durum MonitorState'te; burada yalnız istek günlüğü) ---------
    def request(self, n, method, url, phase, param, payload, at: Optional[float] = None) -> None:
        MonitorState.request(self, n, method, url, phase, param, payload, at)
        line = f"{time.strftime('%H:%M:%S')} #{n:06d} [{phase or '-'}] {method} {url}"
        if param:
            line += f"  param={param}"
        if payload:
            line += f"  payload={payload!r}"
        with self._lock:
            if self._log_fh is not None:
                try:
                    self._log_fh.write(line + "\n")
                except (OSError, ValueError):
                    self._log_fh = None

    def note(self, bucket: str, text: str) -> None:
        """Bilgi kayıtları panelde gösterilmez (rapora girer)."""

    def alert(self, item: Dict[str, Any]) -> None:
        """Bulgu zaten panelin bulgu kutusunda; ayrı uyarı basılmaz."""

    # -- çizim ---------------------------------------------------------------
    def _render(self) -> Any:
        from rich import box
        from rich.console import Group
        from rich.panel import Panel
        from rich.progress_bar import ProgressBar
        from rich.rule import Rule
        from rich.table import Table
        from rich.text import Text

        T = _Theme
        with self._lock:
            info = self._info
            elapsed = time.monotonic() - self._t0
            running = sorted(self._running.items(), key=lambda kv: kv[1]["t0"])
            done = list(self._done)
            all_findings = list(self._findings)
            counts = dict(self._sev_counts)
            events = list(self._events)
            feed = list(self._feed)
            reqs, blocked = self._requests, self._blocked
            now = time.monotonic()            # istek gelmese de pencere kaysın (hız 0'a insin)
            while self._req_times and now - self._req_times[0] > self._RATE_WINDOW_S:
                self._req_times.popleft()
            rate = len(self._req_times) / self._RATE_WINDOW_S

        total = max(len(info.phases), len(done) + len(running), 1)
        n_done = len(done)

        # Panel terminal yüksekliğini AŞMAMALI: aşarsa rich her yenilemede kareyi
        # kaydırıp alt alta yığar. Sabit satırlar: çerçeve 2 + başlık + çubuk +
        # 3 bölüm çizgisi + sayaç satırı = 8 (+ olay). Kalan yer bölümlere bölünür;
        # boş bölüm de yer tutucu satırıyla 1 satır yer.
        try:
            height = int(self._console.size.height)
        except (AttributeError, TypeError, ValueError):
            height = 40
        room = max(height - 8 - len(events), 4)
        running = running[:max(1, room // 3)]
        room -= max(len(running), 1)
        n_find = min(self._MAX_FINDINGS_SHOWN, max(1, room // 3))
        findings = all_findings[-n_find:]
        room -= max(len(findings), 1) + (1 if len(all_findings) > len(findings) else 0)
        feed = feed[-max(1, min(self._MAX_FEED_SHOWN, room - 1)):] if room > 1 else feed[-1:]
        room -= max(len(feed), 1)
        done_shown = done[-min(self._MAX_DONE_SHOWN, room):] if room > 0 else []

        def section(title: str, extra: Optional[Text] = None) -> Rule:
            t = Text(f" {title} ", style=f"bold {T.BLUE}")
            if extra is not None:
                t.append_text(extra)
            return Rule(t, align="left", style=T.FAINT, characters="─")

        def kv(text: Text, label: str, value: str, style: str) -> None:
            text.append(f"{label} ", style=T.LABEL).append(value, style=style).append("   ")

        # -- başlık ------------------------------------------------------------
        head = Text(no_wrap=True, overflow="ellipsis")
        kv(head, "HEDEF", _short(info.target, 56), f"bold {T.BRIGHT}")
        kv(head, "SÜRE", _fmt_dur(elapsed), f"bold {T.CYAN}")
        if info.profile:
            kv(head, "PROFİL", info.profile.upper(), f"bold {T.BLUE}")
        if info.authenticated is not None:
            kv(head, "OTURUM", "AÇIK" if info.authenticated else "YOK",
               f"bold {T.GREEN}" if info.authenticated else T.LABEL)
        kv(head, "TOR", "● AKTİF" if info.tor else "○ KAPALI",
           f"bold {T.GREEN}" if info.tor else T.LABEL)

        bar = Table.grid(expand=True, padding=(0, 1))
        bar.add_column(ratio=1)
        bar.add_column(no_wrap=True)
        bar.add_row(
            ProgressBar(total=total, completed=n_done, style=T.FAINT,
                        complete_style=T.GREEN, finished_style=T.GREEN),
            Text(f"{n_done:02d}/{total:02d} FAZ ", style=f"bold {T.GREEN}")
            .append(f"{int(100 * n_done / total):3d}%", style=f"bold {T.BRIGHT}"))

        # -- modüller (çalışan + biten) ---------------------------------------
        spin = _SPIN[int(now * 4) % len(_SPIN)]
        work = Table.grid(expand=True, padding=(0, 1))
        work.add_column(no_wrap=True, width=1)
        work.add_column(no_wrap=True, max_width=26)
        work.add_column(no_wrap=True, width=7, justify="right")
        work.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        for _pid, st in running:
            doing = Text(st["last"] or "hazırlanıyor", style=T.TEXT if st["last"] else T.LABEL)
            if st.get("payload"):
                doing.append("  ⇢ ", style=T.LABEL).append(st["payload"], style=T.RED_SOFT)
            work.add_row(Text(spin, style=f"bold {T.CYAN}"),
                         Text(_short(st["title"], 26), style=f"bold {T.BRIGHT}"),
                         Text(_fmt_dur(now - st["t0"]), style=T.CYAN), doing)
        for title, status, dur in done_shown[::-1]:
            ok = status == "ok"
            work.add_row(Text("■" if ok else "×", style=T.GREEN if ok else T.AMBER),
                         Text(_short(title, 26), style=T.LABEL), Text(_fmt_dur(dur), style=T.FAINT),
                         Text("tamam" if ok else "süre doldu — atlandı",
                              style=T.FAINT if ok else T.AMBER))
        if not running and not done_shown:
            work.add_row("", Text("faz bekleniyor", style=T.LABEL), "", "")

        # -- canlı akış: son denemeler (yöntem, yol, parametre = payload) -----
        flow = Table.grid(expand=True, padding=(0, 1))
        flow.add_column(no_wrap=True, width=8)
        flow.add_column(no_wrap=True, width=7, justify="right")
        flow.add_column(no_wrap=True, max_width=14)
        flow.add_column(no_wrap=True, width=6)
        flow.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        for r in feed[::-1]:
            what = Text(r["path"], style=T.TEXT)
            if r["param"]:
                what.append("  ").append(r["param"], style=f"bold {T.CYAN}")
                if r["payload"]:
                    what.append(" = ", style=T.LABEL).append(r["payload"], style=T.RED_SOFT)
            elif r["payload"]:
                what.append("  ⇢ ", style=T.LABEL).append(r["payload"], style=T.RED_SOFT)
            flow.add_row(Text(r["ts"], style=T.FAINT), Text(f"#{r['n']}", style=T.LABEL),
                         Text(_short(r["phase"], 14), style=T.BLUE),
                         Text(r["method"], style=f"bold {T.METHOD.get(r['method'], T.TEXT)}"), what)
        if not feed:
            flow.add_row("", "", "", "", Text("henüz istek yok", style=T.LABEL))

        # -- bulgular -----------------------------------------------------------
        sev_line = Text()
        for k in _SEV_ORDER:
            sev_line.append(f" {_SEV_LABEL[k]} {counts[k]} ", style=_SEV_STYLE[k] if counts[k] else T.FAINT)
            sev_line.append(" ")
        ftab = Table.grid(expand=True, padding=(0, 1))
        ftab.add_column(no_wrap=True, width=8)
        ftab.add_column(no_wrap=True, width=8)
        ftab.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        for f in findings[::-1]:
            line = Text(f["type"], style=f"bold {T.BRIGHT}").append("  ").append(f["where"], style=T.TEXT)
            if f["param"]:
                line.append("  ").append(f["param"], style=T.CYAN)
            if f["count"] > 1:
                line.append(f"  ×{f['count']}", style=T.LABEL)
            ftab.add_row(Text(f"T+{_fmt_dur(f['t'])}", style=T.FAINT),
                         Text(_SEV_LABEL[f["sev"]], style=_SEV_STYLE[f["sev"]]), line)
        if len(all_findings) > len(findings):
            ftab.add_row("", "", Text(f"+{len(all_findings) - len(findings)} bulgu daha — sonda tam liste",
                                      style=T.LABEL))
        if not findings:
            ftab.add_row("", "", Text("henüz bulgu yok", style=T.LABEL))

        # -- sayaçlar ----------------------------------------------------------
        stats = Text(no_wrap=True, overflow="ellipsis")
        kv(stats, "İSTEK", f"{reqs:,}".replace(",", "."), f"bold {T.BRIGHT}")
        kv(stats, "HIZ", f"{rate:.0f}/sn", f"bold {T.GREEN}")
        kv(stats, "ENGEL", str(blocked), f"bold {T.RED}" if blocked else T.LABEL)
        if self._log_path is not None:
            kv(stats, "GÜNLÜK", self._log_path.name, T.LABEL)

        parts: List[Any] = [
            head, bar,
            section("MODÜLLER"), work,
            section("CANLI AKIŞ", Text("son denemeler", style=T.LABEL)), flow,
            section("BULGULAR", sev_line), ftab,
            stats,
        ]
        for e in events:
            parts.append(Text(f"» {e}", style=T.AMBER, no_wrap=True, overflow="ellipsis"))
        title = Text("▍WEBSECURE ", style=f"bold {T.RED}").append("// canlı operasyon ", style=T.LABEL)
        return Panel(Group(*parts), title=title, title_align="left", box=box.SQUARE,
                     border_style=T.BLUE, padding=(0, 1))

    def _print_final(self, totals: Dict[str, int]) -> None:
        from rich import box
        from rich.console import Group
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text

        T = _Theme
        with self._lock:
            findings = list(self._findings)
            counts = dict(self._sev_counts)
            skipped = [t for t, s, _ in self._done if s != "ok"]
            elapsed = time.monotonic() - self._t0
        tab = Table(expand=True, show_edge=False, box=None, padding=(0, 1))
        tab.add_column("ÖNEM", no_wrap=True, width=8, header_style=f"bold {T.LABEL}")
        tab.add_column("BULGU", ratio=1, overflow="fold", header_style=f"bold {T.LABEL}")
        order = {k: i for i, k in enumerate(_SEV_ORDER)}
        for f in sorted(findings, key=lambda r: order[r["sev"]]):
            line = Text(f["type"], style=f"bold {T.BRIGHT}").append("  ").append(f["where"], style=T.TEXT)
            if f["param"]:
                line.append("  ").append(f["param"], style=T.CYAN)
            if f.get("count", 1) > 1:
                line.append(f"  ×{f['count']}", style=T.LABEL)
            tab.add_row(Text(_SEV_LABEL[f["sev"]], style=_SEV_STYLE[f["sev"]]), line)
        summary = Text()
        summary.append("SÜRE ", style=T.LABEL).append(_fmt_dur(elapsed), style=f"bold {T.CYAN}")
        summary.append("   İSTEK ", style=T.LABEL).append(str(totals["requests"]), style=f"bold {T.BRIGHT}")
        summary.append("   ")
        for k in _SEV_ORDER:
            summary.append(f" {_SEV_LABEL[k]} {counts[k]} ", style=_SEV_STYLE[k] if counts[k] else T.FAINT)
            summary.append(" ")
        body: List[Any] = [summary, Text("")]
        body.append(tab if findings else Text("Açık bulunmadı.", style=f"bold {T.GREEN}"))
        if skipped:
            body.append(Text(f"\nSüresi dolup atlanan faz: {', '.join(skipped)}", style=T.AMBER))
        if self._log_path is not None:
            body.append(Text("\nİstek günlüğü ", style=T.LABEL).append(str(self._log_path), style=T.TEXT))
        title = Text("▍WEBSECURE ", style=f"bold {T.RED}").append("// operasyon tamamlandı ", style=T.LABEL)
        self._console.print(Panel(Group(*body), title=title, title_align="left", box=box.SQUARE,
                                  border_style=T.GREEN, padding=(0, 1)))


class EventStreamView(MonitorView):
    """Olayları JSON satırları olarak dosyaya yazar → masaüstü izleme penceresi
    (core.monitor_window, AYRI süreç) bu dosyayı izler.

    Dosya tabanlı aktarımın nedeni: pencere taramadan bağımsız yaşar (tarama
    bitince açık kalır, pencere kapanınca tarama etkilenmez) ve geç açılsa bile
    taramayı baştan yeniden oynatır. Yazma hatası taramayı ASLA bozmaz.
    """

    _MAX_FIELD = 400            # payload/URL alan tavanı (dosya ve pencere hafif kalsın)

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._fh: Any = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        except OSError as exc:
            _logger.debug("[LiveMonitor] olay akışı açılamadı %s: %r", path, exc)

    @property
    def path(self) -> Path:
        return self._path

    def _emit(self, rec: Dict[str, Any]) -> None:
        import json
        rec["w"] = time.time()
        with self._lock:
            if self._fh is None:
                return
            try:
                self._fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            except (OSError, ValueError, TypeError):
                self._fh = None

    def _cut(self, v: Any) -> str:
        return _short(str(v or ""), self._MAX_FIELD)

    def begin(self, info: ScanInfo) -> None:
        self._emit({"e": "begin", "target": info.target, "profile": info.profile,
                    "auth": info.authenticated, "tor": info.tor,
                    "phases": [list(p) for p in info.phases]})
        try:
            from websecure.core.monitor_window import launch
            launch(self._path)
        except Exception as exc:          # ekran yok / tkinter yok → tarama sürer
            _logger.debug("[LiveMonitor] izleme penceresi açılamadı: %r", exc)

    def phase_started(self, pid: str, title: str) -> None:
        self._emit({"e": "ps", "pid": pid, "title": title})

    def phase_finished(self, pid: str, status: str) -> None:
        self._emit({"e": "pf", "pid": pid, "status": status})

    def request(self, n, method, url, phase, param, payload) -> None:
        self._emit({"e": "rq", "n": n, "m": method, "u": self._cut(url), "ph": phase,
                    "pa": self._cut(param), "pl": self._cut(payload)})

    def event(self, kind: str, text: str) -> None:
        self._emit({"e": "ev", "k": kind, "x": self._cut(text)})

    def finding(self, n: int, bucket: str, item: Dict[str, Any]) -> None:
        self._emit({"e": "fd", "n": n, "b": bucket, "item": {
            k: self._cut(item.get(k)) for k in ("severity", "type", "url", "target", "parameter", "param")
            if item.get(k)}})

    def note(self, bucket: str, text: str) -> None:
        """Bilgi kayıtları pencerede gösterilmez."""

    def alert(self, item: Dict[str, Any]) -> None:
        """Bulgu zaten finding olayıyla gider."""

    def finish(self, totals: Dict[str, int]) -> None:
        self._emit({"e": "fin", "totals": dict(totals)})
        with self._lock:
            fh, self._fh = self._fh, None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass


class TeeView(MonitorView):
    """Olayları birincil görünüme (terminal) ve ek görünümlere (pencere akışı)
    dağıtır. Ek görünümdeki hata birincili ve taramayı etkilemez (Composite)."""

    def __init__(self, primary: MonitorView, *extras: MonitorView) -> None:
        self.primary = primary
        self._extras = list(extras)

    def _fan(self, name: str, *args: Any) -> None:
        getattr(self.primary, name)(*args)
        for v in self._extras:
            try:
                getattr(v, name)(*args)
            except Exception as exc:
                _logger.debug("[LiveMonitor] ek görünüm %s.%s hatası: %r", type(v).__name__, name, exc)

    def begin(self, info: ScanInfo) -> None:
        self._fan("begin", info)

    def phase_started(self, pid: str, title: str) -> None:
        self._fan("phase_started", pid, title)

    def phase_finished(self, pid: str, status: str) -> None:
        self._fan("phase_finished", pid, status)

    def request(self, n, method, url, phase, param, payload) -> None:
        self._fan("request", n, method, url, phase, param, payload)

    def event(self, kind: str, text: str) -> None:
        self._fan("event", kind, text)

    def finding(self, n: int, bucket: str, item: Dict[str, Any]) -> None:
        self._fan("finding", n, bucket, item)

    def note(self, bucket: str, text: str) -> None:
        self._fan("note", bucket, text)

    def alert(self, item: Dict[str, Any]) -> None:
        self._fan("alert", item)

    def finish(self, totals: Dict[str, int]) -> None:
        self._fan("finish", totals)


def monitor_window_requested() -> bool:
    """--monitor (main) → WEBSECURE_MONITOR_WINDOW=1: masaüstü izleme penceresi."""
    return os.environ.get("WEBSECURE_MONITOR_WINDOW", "").strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Olay merkezi
# ---------------------------------------------------------------------------

class LiveMonitor:
    """Tarama olaylarını toplayan, sayaçları tutan ve görünüme ileten merkez.
    Singleton — `get_live_monitor()` ile erişin."""

    def __init__(self, verbose: bool = True, view: Optional[MonitorView] = None) -> None:
        self.verbose = verbose
        self._lock = threading.Lock()
        self._counters = {"requests": 0, "findings": 0, "rotations": 0, "bans": 0}
        self._view: MonitorView = view or LineView()
        self._active = False          # begin_scan..finish arası
        self._atexit_set = False

    # -- yaşam döngüsü -----------------------------------------------------
    def begin_scan(self, info: ScanInfo, *, debug: bool = False) -> None:
        """Faz planı başlarken çağrılır: uygun görünümü seçer ve başlatır."""
        if self._active:
            return
        self._counters = {"requests": 0, "findings": 0, "rotations": 0, "bans": 0}
        view = _choose_view(info.target, debug=debug) if self.verbose else LineView()
        try:
            view.begin(info)
        except Exception as exc:              # panel kurulamadıysa satır görünümüne düş
            _logger.debug("[LiveMonitor] panel başlatılamadı, satır görünümü: %r", exc)
            view = LineView()
        if monitor_window_requested():        # --monitor: terminale EK masaüstü penceresi
            stream = EventStreamView(_event_stream_path(info.target))
            try:
                stream.begin(info)
                view = TeeView(view, stream)
            except Exception as exc:
                _logger.debug("[LiveMonitor] izleme akışı başlatılamadı: %r", exc)
        self._view = view
        self._active = True
        if not self._atexit_set:           # Ctrl+C / beklenmeyen çıkışta panel açık kalmasın
            atexit.register(self.finish)
            self._atexit_set = True

    def finish(self) -> None:
        """Tarama sonu: paneli kapatır ve özeti basar. Tekrar çağrı no-op."""
        if not self._active:
            return
        self._active = False
        totals = self._totals()
        primary = self._view.primary if isinstance(self._view, TeeView) else self._view
        was_panel = isinstance(primary, PanelView)
        try:
            self._view.finish(totals)
        finally:
            self._view = LineView(show_requests=not was_panel)

    def summary(self) -> None:
        """Geriye dönük ad: tarama sonu özeti (= finish; plan dışı kullanımda satır özeti)."""
        if self._active:
            self.finish()
        else:
            self._view.finish(self._totals())

    def totals(self) -> Dict[str, int]:
        """İstek / açık / IP rotasyonu / WAF-engel sayaçları (rapor Engelleme tablosu)."""
        return self._totals()

    def _totals(self) -> Dict[str, int]:
        c = dict(self._counters)
        try:
            from websecure.core.reporting import _counters as _gc
            c["requests"] = max(c["requests"], int(_gc.get("http_requests", 0)))
        except Exception as exc:
            _logger.debug("[LiveMonitor] global sayaç okunamadı: %r", exc)
        return c

    # -- olaylar -------------------------------------------------------------
    def phase_started(self, pid: str, title: str) -> None:
        self._view.phase_started(str(pid), str(title))

    def phase_finished(self, pid: str, status: str = "ok") -> None:
        self._view.phase_finished(str(pid), status)

    def log_request(self, method: str, url: str, *, phase: str = "",
                    payload: str = "", param: str = "") -> None:
        """Her giden HTTP isteği.

        Gizlilik: canlı izleme (panel + log dosyası + masaüstü penceresi) tek
        chokepoint burasıdır. DENENEN değerler (payload/tahmin) olduğu gibi
        görünür; yalnız kullanıcının GERÇEK config sırları (auth.password,
        token, cookie, api_key — register_config_secrets ile kaydedilmiş)
        url/param/payload içinde geçiyorsa maskelenir. _KNOWN_SECRETS boşsa
        (sır kaydı yok) mask_known_secrets O(1) döner — sıcak yolda ek yük yok.
        """
        if not self.verbose:
            return
        try:
            url = mask_known_secrets(url)
            param = mask_known_secrets(param)
            payload = mask_known_secrets(payload)
        except Exception as _swallowed:  # noqa: BLE001 — maskeleme asla isteği/izlemeyi kesmesin
            _logger.debug("%s yutuldu: %r", "core.live_monitor.log_request", _swallowed)
        with self._lock:
            self._counters["requests"] += 1
            n = self._counters["requests"]
        self._view.request(n, method, url, phase, param, payload)

    def log_rotation(self, req_count: int, proxy: str = "") -> None:
        with self._lock:
            self._counters["rotations"] += 1
        self._view.event("rotation", f"req#{req_count}" + (f" -> {proxy}" if proxy else ""))

    def log_ban_detected(self, status: int, url: str) -> None:
        with self._lock:
            self._counters["bans"] += 1
        self._view.event("ban", f"HTTP {status}  {_short(url, 70)}")

    def log_resume(self, pages_crawled: int, url: str = "") -> None:
        self._view.event("resume", f"Checkpoint'ten devam: {pages_crawled} sayfa tarandı"
                         + (f"  son={url}" if url else ""))

    def log_finding(self, bucket: str, item: dict) -> None:
        """add_result'tan çağrılır: gerçek açık → bulgu, sistem/bilgi kaydı → not."""
        sev = str(item.get("severity") or "Info").lower().strip()
        is_system = bucket in _SYSTEM_BUCKETS
        if not is_system and sev not in _NON_VULN_SEVS:
            with self._lock:
                self._counters["findings"] += 1
                n = self._counters["findings"]
            self._view.finding(n, bucket, item)
            return
        if not self.verbose or is_system:
            return
        # İçeriği birden çok alandan derle; anlamlı içerik yoksa (yalnız bucket adı) basma.
        msg = str(item.get("message") or item.get("reason") or item.get("details")
                  or item.get("url") or item.get("target") or item.get("endpoint")
                  or item.get("path") or item.get("name") or item.get("value") or "").strip()[:100]
        vt = str(item.get("type") or bucket).strip()
        if not msg and (not vt or vt.lower() == bucket.lower()):
            return
        label = vt[:60] if (vt and vt.lower() != bucket.lower()) else ""
        self._view.note(bucket, f"{label}  {msg}".strip())

    def alert(self, item: Dict[str, Any]) -> None:
        self._view.alert(item)


def _choose_view(target: str, *, debug: bool) -> MonitorView:
    """Gerçek terminal + rich + debug değil → PanelView; aksi halde LineView.
    WEBSECURE_LIVE_PANEL=0/1 ile zorlanabilir."""
    force = os.environ.get("WEBSECURE_LIVE_PANEL", "").strip()
    if force == "0" or (debug and force != "1"):
        return LineView()
    try:
        from rich.console import Console
    except ImportError:
        return LineView()
    console = Console(highlight=False)
    if force != "1" and not console.is_terminal:
        return LineView()
    return PanelView(console, _request_log_path(target))


def _scan_log_file(prefix: str, target: str, ext: str) -> Path:
    """output/logs/<prefix>_<hedef>_<zaman>.<ext> — dosya adına güvenli hedef."""
    from websecure.core.paths import output_dir
    host = (urlparse(target).netloc or target or "scan").replace(":", "_")
    safe = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in host)[:60]
    return output_dir() / "logs" / f"{prefix}_{safe}_{time.strftime('%Y%m%d_%H%M%S')}.{ext}"


def _request_log_path(target: str) -> Optional[Path]:
    try:
        return _scan_log_file("requests", target, "log")
    except Exception as exc:
        _logger.debug("[LiveMonitor] istek günlüğü yolu kurulamadı: %r", exc)
        return None


def _event_stream_path(target: str) -> Path:
    """İzleme penceresi olay dosyası: output/logs/monitor_<hedef>_<zaman>.jsonl."""
    return _scan_log_file("monitor", target, "jsonl")


def scan_info_from_ctx(ctx: Any, phases: Iterable[Tuple[str, str]]) -> ScanInfo:
    """ScanContext/dict'ten panel başlığı bilgisini çıkarır (eksik alanlar boş kalır)."""
    get = ctx.get if isinstance(ctx, dict) else (lambda k, d=None: getattr(ctx, k, d))
    cfg = get("config", {}) or {}
    results = get("results", {}) or {}
    auth_meta = results.get("auth_meta") if isinstance(results, dict) else None
    auth_type = str(((cfg.get("auth") or {}) if isinstance(cfg, dict) else {}).get("type") or "none").lower()
    authenticated: Optional[bool] = None
    if isinstance(auth_meta, dict) and "authenticated" in auth_meta:
        authenticated = bool(auth_meta.get("authenticated"))
    elif auth_type not in ("none", ""):
        authenticated = False
    return ScanInfo(
        target=str(get("url", "") or get("target", "") or ""),
        profile=str(((cfg.get("settings") or {}).get("scan_profile") or "") if isinstance(cfg, dict) else ""),
        authenticated=authenticated,
        tor=bool(cfg.get("_tor_proxy")) if isinstance(cfg, dict) else False,
        phases=list(phases),
    )


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------
_live_monitor: "LiveMonitor | None" = None
_live_monitor_lock = threading.Lock()


def get_live_monitor(verbose: bool = True) -> LiveMonitor:
    """Global LiveMonitor singleton'ını döner, gerekirse oluşturur (thread-safe)."""
    global _live_monitor
    if _live_monitor is None:
        with _live_monitor_lock:
            if _live_monitor is None:
                _live_monitor = LiveMonitor(verbose=verbose)
    return _live_monitor


def console_alert(bucket: str, item: Dict[str, Any]) -> None:
    """Medium+ bulgu için 'Kill Cam' uyarısı (panel açıkken panel zaten gösterir)."""
    sev = str(item.get("severity") or "Info").lower()
    if not any(s in sev for s in ("critical", "high", "yuksek", "medium")):
        return
    get_live_monitor().alert(item)


__all__ = [
    "LiveMonitor",
    "MonitorView",
    "LineView",
    "PanelView",
    "ScanInfo",
    "get_live_monitor",
    "console_alert",
    "scan_info_from_ctx",
]
