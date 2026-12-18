"""
websecure.core.monitor_window
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Masaüstü canlı izleme penceresi (``--monitor``): arka planda akan kod, ön yüzde
taramanın o an yaptıkları (fazlar, denenen parametre/payload, bulgular, telemetri).

Terminal panelinin YERİNE değil, ona EK'tir. AYRI süreçte çalışır:
  * tarama süreci olayları ``output/logs/monitor_*.jsonl`` dosyasına yazar
    (live_monitor.EventStreamView), bu pencere dosyayı izler;
  * pencereyi kapatmak taramayı etkilemez; tarama bitince pencere açık kalır;
  * geç açılırsa taramayı baştan yeniden oynatır.

Durum mantığı terminal paneliyle ORTAKTIR (live_monitor.MonitorState), renkler
tek kaynaktan gelir (live_monitor._Theme). Yalnız stdlib (tkinter) kullanır.

Çalıştırma: ``python -m websecure.core.monitor_window <olay_dosyası>`` (kaynak)
ya da ``websecure.exe --monitor-window <olay_dosyası>`` (PyInstaller).
"""
from __future__ import annotations

import json
import logging
import os
import random
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

from websecure.core.live_monitor import (
    MonitorState, ScanInfo, _SEV_LABEL, _SEV_ORDER, _Theme, _fmt_dur, _short,
)

_logger = logging.getLogger(__name__)

FROZEN_FLAG = "--monitor-window"     # run_websecure.py bu bayrakla pencereyi başlatır


# ---------------------------------------------------------------------------
# Başlatıcı (tarama sürecinde çalışır)
# ---------------------------------------------------------------------------

def _display_available() -> bool:
    if sys.platform.startswith("linux"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def launch(events_path: Path) -> bool:
    """Pencereyi bağımsız bir süreç olarak açar. Ekran yoksa False (tarama sürer)."""
    if not _display_available():
        _logger.info("[Monitor] ekran bulunamadı — izleme penceresi açılmadı")
        return False
    kwargs: Dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                              "stderr": subprocess.DEVNULL, "close_fds": True}
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, FROZEN_FLAG, str(events_path)]
    else:
        exe = sys.executable
        if os.name == "nt":                       # konsol penceresi açmadan
            pyw = Path(exe).with_name("pythonw.exe")
            if pyw.exists():
                exe = str(pyw)
        cmd = [exe, "-m", "websecure.core.monitor_window", str(events_path)]
        pkg_root = str(Path(__file__).resolve().parents[2])
        env = dict(os.environ)
        env["PYTHONPATH"] = pkg_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        kwargs["env"] = env
    if os.name == "nt":
        kwargs["creationflags"] = (getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                                   | getattr(subprocess, "DETACHED_PROCESS", 0))
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(cmd, **kwargs)  # noqa: S603 — kendi modülümüz, sabit argümanlar
    return True


# ---------------------------------------------------------------------------
# Olay okuyucu
# ---------------------------------------------------------------------------

class EventTail:
    """JSONL olay dosyasını artımlı okur (yarım satırı bir sonraki tura bırakır)."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._pos = 0
        self._buf = ""

    def read(self, max_lines: int = 2000) -> Iterator[Dict[str, Any]]:
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                fh.seek(self._pos)
                chunk = fh.read(1 << 20)
                self._pos = fh.tell()
        except OSError:
            return
        if not chunk:
            return
        self._buf += chunk
        lines = self._buf.split("\n")
        self._buf = lines.pop()               # son parça tamamlanmamış olabilir
        if len(lines) > max_lines:            # okunmayanları sonraki tura geri koy
            self._buf = "\n".join(lines[max_lines:]) + "\n" + self._buf
            lines = lines[:max_lines]
        for ln in lines:
            if not ln.strip():
                continue
            try:
                yield json.loads(ln)
            except ValueError:
                continue


class ScanFeed:
    """Olayları MonitorState'e uygular (gerçek zamanlamayı ``w`` duvar saatiyle korur)."""

    def __init__(self, state: MonitorState) -> None:
        self.state = state
        self.started = False
        self.finished_at: Optional[float] = None
        self.totals: Dict[str, int] = {}
        self.last_event = 0.0
        self.recent_payloads: Deque[str] = deque(maxlen=64)   # arka plana gerçek trafik

    @staticmethod
    def _at(rec: Dict[str, Any]) -> float:
        w = rec.get("w")
        if not isinstance(w, (int, float)):
            return time.monotonic()
        return time.monotonic() - max(0.0, time.time() - float(w))

    def apply(self, rec: Dict[str, Any]) -> None:
        e, at, st = rec.get("e"), self._at(rec), self.state
        self.last_event = time.monotonic()
        if e == "begin":
            phases = [tuple(p) for p in rec.get("phases") or [] if isinstance(p, (list, tuple)) and len(p) == 2]
            st.set_info(ScanInfo(target=str(rec.get("target") or ""), profile=str(rec.get("profile") or ""),
                                 authenticated=rec.get("auth"), tor=bool(rec.get("tor")),
                                 phases=phases), at)
            self.started = True
        elif e == "ps":
            st.phase_started(str(rec.get("pid")), str(rec.get("title") or rec.get("pid")), at)
        elif e == "pf":
            st.phase_finished(str(rec.get("pid")), str(rec.get("status") or "ok"), at)
        elif e == "rq":
            pl = str(rec.get("pl") or "")
            st.request(int(rec.get("n") or 0), str(rec.get("m") or ""), str(rec.get("u") or ""),
                       str(rec.get("ph") or ""), str(rec.get("pa") or ""), pl, at)
            if pl:
                self.recent_payloads.append(pl)
        elif e == "ev":
            st.event(str(rec.get("k") or ""), str(rec.get("x") or ""), at)
        elif e == "fd":
            item = rec.get("item") if isinstance(rec.get("item"), dict) else {}
            st.finding(int(rec.get("n") or 0), str(rec.get("b") or ""), item, at)
        elif e == "fin":
            self.finished_at = at
            self.totals = dict(rec.get("totals") or {})


# ---------------------------------------------------------------------------
# Arka plan: akan kod
# ---------------------------------------------------------------------------

class CodeSource:
    """Arka planda akacak kod satırları: Python standart kütüphanesinin gerçek
    kaynak kodu + taramada denenen payload'ların hex dökümü (gerçek trafik).
    Kaynak dosyası bulunamazsa (frozen exe) üretilmiş hex/asm satırlarına düşer."""

    _MODULES = ("http/client.py", "ssl.py", "socket.py", "urllib/parse.py", "asyncio/base_events.py",
                "email/feedparser.py", "json/decoder.py", "base64.py", "hashlib.py", "hmac.py",
                "http/cookiejar.py", "ipaddress.py", "selectors.py", "secrets.py", "uuid.py")

    def __init__(self, feed: ScanFeed) -> None:
        self._feed = feed
        self._lines: List[str] = []
        stdlib = Path(os.__file__).parent
        for rel in self._MODULES:
            try:
                text = (stdlib / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            self._lines.extend(ln.rstrip() for ln in text.splitlines() if ln.strip())
        self._cursor = random.randrange(len(self._lines)) if self._lines else 0

    def _synthetic(self) -> str:
        addr = random.randrange(0x400000, 0x7fffff)
        ops = " ".join(f"{random.randrange(256):02x}" for _ in range(random.randint(6, 12)))
        mnem = random.choice(("mov", "xor", "lea", "push", "call", "cmp", "jne", "test", "pop"))
        return f"0x{addr:06x}:  {ops:<36} {mnem}"

    def _hexdump(self, payload: str) -> List[str]:
        raw = payload.encode("utf-8", errors="replace")[:48]
        out = []
        for i in range(0, len(raw), 12):
            part = raw[i:i + 12]
            hx = " ".join(f"{b:02x}" for b in part)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in part)
            out.append(f"{i:04x}  {hx:<36} {asc}")
        return out

    def block(self, n: int) -> Tuple[str, bool]:
        """n satırlık blok ve 'trafik bloğu mu' bayrağı."""
        if self._feed.recent_payloads and random.random() < 0.22:
            lines: List[str] = []
            while len(lines) < n:
                lines.extend(self._hexdump(random.choice(list(self._feed.recent_payloads))))
                lines.append("")
            return "\n".join(lines[:n]), True
        if not self._lines:
            return "\n".join(self._synthetic() for _ in range(n)), False
        out = []
        for _ in range(n):
            out.append(self._lines[self._cursor % len(self._lines)][:60])
            self._cursor += 1
        if random.random() < 0.15:                      # modüller arasında atla
            self._cursor = random.randrange(len(self._lines))
        return "\n".join(out), False


# ---------------------------------------------------------------------------
# Pencere
# ---------------------------------------------------------------------------

class MonitorWindow:
    """tkinter penceresi: Canvas üzerinde akan kod sütunları + HUD kutuları."""

    _RAIN_MS = 33          # ~30 fps arka plan
    _HUD_MS = 250          # 4 fps ön yüz (terminal paneliyle aynı)
    _TAIL_MS = 100
    _BG = "#04070a"
    _BOX = "#070c12"
    _RAIN_COLORS = ("#0c3a22", "#0a2c46", "#0f4429", "#0b3352")
    _RAIN_HOT = "#4a1020"

    def __init__(self, events_path: Path) -> None:
        import tkinter as tk
        from tkinter import font as tkfont
        _enable_dpi_awareness()
        self.tk = tk
        self.root = tk.Tk()
        self.root.title("WebSecure — canlı operasyon")
        self.root.configure(bg=self._BG)
        self.root.geometry("1360x840")
        self.root.minsize(980, 620)
        self.canvas = tk.Canvas(self.root, bg=self._BG, highlightthickness=0, bd=0)
        self.canvas.pack(fill="both", expand=True)

        family = _pick_font(tkfont.families(self.root))
        self.f_body = tkfont.Font(root=self.root, family=family, size=10)
        self.f_small = tkfont.Font(root=self.root, family=family, size=9)
        self.f_rain = tkfont.Font(root=self.root, family=family, size=9)
        self.f_head = tkfont.Font(root=self.root, family=family, size=17, weight="bold")
        self.f_sec = tkfont.Font(root=self.root, family=family, size=10, weight="bold")
        self.f_tile = tkfont.Font(root=self.root, family=family, size=22, weight="bold")
        self.cw = max(1, self.f_body.measure("M"))
        self.lh = self.f_body.metrics("linespace") + 3

        self.state = MonitorState(feed_max=60)
        self.feed = ScanFeed(self.state)
        self.tail = EventTail(events_path)
        self.code = CodeSource(self.feed)
        self.rate_hist: Deque[float] = deque(maxlen=90)
        self._last_rate_sample = 0.0
        self._rain: List[Dict[str, Any]] = []
        self._size = (0, 0)
        self._scan_y = 0.0
        self._fullscreen = False

        self.root.bind("<F11>", self._toggle_fullscreen)
        self.root.bind("<Escape>", lambda _e: self._set_fullscreen(False))
        self.canvas.bind("<Configure>", self._on_resize)

    # -- döngüler -------------------------------------------------------------
    def run(self) -> None:
        self.root.after(10, self._tail_tick)
        self.root.after(30, self._rain_tick)
        self.root.after(60, self._hud_tick)
        self.root.mainloop()

    def _tail_tick(self) -> None:
        try:
            for rec in self.tail.read():
                self.feed.apply(rec)
        except Exception as exc:              # bozuk kayıt pencereyi düşürmesin
            _logger.debug("[Monitor] olay uygulanamadı: %r", exc)
        self.root.after(self._TAIL_MS, self._tail_tick)

    def _on_resize(self, ev: Any) -> None:
        size = (int(ev.width), int(ev.height))
        if size != self._size:
            self._size = size
            self._build_rain()
            self._draw_hud()

    def _toggle_fullscreen(self, _e: Any = None) -> None:
        self._set_fullscreen(not self._fullscreen)

    def _set_fullscreen(self, on: bool) -> None:
        self._fullscreen = on
        self.root.attributes("-fullscreen", on)

    # -- arka plan -----------------------------------------------------------
    def _build_rain(self) -> None:
        c = self.canvas
        c.delete("rain")
        self._rain = []
        w, h = self._size
        if w <= 0 or h <= 0:
            return
        col_w = self.f_rain.measure("M") * 46
        rows = h // max(1, self.f_rain.metrics("linespace")) + 4
        for i in range(max(1, w // col_w + 1)):
            x = i * col_w + random.randint(0, 18)
            speed = random.uniform(0.5, 2.1)
            items: List[int] = []
            y = -random.randint(0, h)                   # sütunlar farklı fazda başlasın
            for _k in range(2):                         # birbirini izleyen iki blok (üst üste)
                text, hot = self.code.block(rows)
                color = self._RAIN_HOT if hot else self._RAIN_COLORS[i % len(self._RAIN_COLORS)]
                item = c.create_text(x, y, text=text, anchor="nw", fill=color,
                                     font=self.f_rain, tags=("rain",))
                bb = c.bbox(item)
                if items and bb:                        # ikinci blok birincinin hemen üstüne
                    c.move(item, 0, -(bb[3] - bb[1]))
                items.append(item)
            self._rain.append({"items": items, "speed": speed, "x": x, "rows": rows})
        self._scan_line = c.create_line(0, 0, w, 0, fill="#0d2233", width=2, tags=("rain",))
        c.tag_raise("hud")

    def _rain_tick(self) -> None:
        c = self.canvas
        _w, h = self._size
        for col in self._rain:
            for idx, item in enumerate(col["items"]):
                c.move(item, 0, col["speed"])
                bbox = c.bbox(item)
                if bbox and bbox[1] > h:                # alttan çıktı → yeni blokla üste
                    text, hot = self.code.block(col["rows"])
                    other = col["items"][1 - idx]
                    ob = c.bbox(other)
                    top = (ob[1] if ob else 0) - (bbox[3] - bbox[1])
                    c.itemconfigure(item, text=text,
                                    fill=self._RAIN_HOT if hot else random.choice(self._RAIN_COLORS))
                    c.coords(item, col["x"], min(top, -10))
        if self._rain:
            self._scan_y = (self._scan_y + 2.5) % max(1, h)
            c.coords(self._scan_line, 0, self._scan_y, self._size[0], self._scan_y)
        self.root.after(self._RAIN_MS, self._rain_tick)

    # -- ön yüz (HUD) ------------------------------------------------------------
    def _hud_tick(self) -> None:
        try:
            self._draw_hud()
        except Exception as exc:
            _logger.debug("[Monitor] HUD çizilemedi: %r", exc)
        self.root.after(self._HUD_MS, self._hud_tick)

    def _fit(self, text: str, px: int, font: Any = None) -> str:
        cw = (font.measure("M") if font is not None else self.cw) or 1
        return _short(text, max(1, int(px // cw)))

    def _box(self, x0: int, y0: int, x1: int, y1: int, title: str, accent: str,
             extra: str = "") -> int:
        c = self.canvas
        c.create_rectangle(x0, y0, x1, y1, fill=self._BOX, outline=_Theme.FAINT, stipple="gray75",
                           tags=("hud",))
        c.create_rectangle(x0, y0, x1, y1, outline=_Theme.FAINT, tags=("hud",))
        c.create_line(x0, y0, x0 + 26, y0, fill=accent, width=2, tags=("hud",))   # köşe vurgusu
        c.create_line(x0, y0, x0, y0 + 26, fill=accent, width=2, tags=("hud",))
        c.create_text(x0 + 12, y0 + 10, text=title, anchor="nw", fill=accent, font=self.f_sec, tags=("hud",))
        if extra:
            c.create_text(x0 + 24 + self.f_sec.measure(title), y0 + 11, text=extra, anchor="nw",
                          fill=_Theme.LABEL, font=self.f_small, tags=("hud",))
        return y0 + 10 + self.lh + 6

    def _draw_hud(self) -> None:
        c, T, st = self.canvas, _Theme, self.state
        c.delete("hud")
        w, h = self._size
        if w <= 0 or h <= 0:
            return
        now = time.monotonic()
        fin = self.feed.finished_at
        with st._lock:
            info = st._info
            elapsed = (fin or now) - st._t0
            running = sorted(st._running.items(), key=lambda kv: kv[1]["t0"])
            done = list(st._done)
            findings = list(st._findings)
            counts = dict(st._sev_counts)
            feed = list(st._feed)
            events = list(st._events)
            reqs, blocked = st._requests, st._blocked
        rate = 0.0 if fin else st.rate(now)
        if now - self._last_rate_sample >= 1.0:
            self.rate_hist.append(rate)
            self._last_rate_sample = now

        m, gap = 18, 14
        accent = T.GREEN if fin else T.BLUE

        # -- başlık ----------------------------------------------------------
        c.create_rectangle(m, m, w - m, m + 54, fill=self._BOX, outline=accent, tags=("hud",))
        c.create_text(m + 16, m + 27, text="▍WEBSECURE", anchor="w", fill=T.RED, font=self.f_head, tags=("hud",))
        sub = "// operasyon tamamlandı" if fin else "// canlı operasyon"
        if not self.feed.started:
            sub = "// tarama bekleniyor"
        elif not fin and now - self.feed.last_event > 45:
            sub += "  ▲ veri gelmiyor"
        hx = m + 22 + self.f_head.measure("▍WEBSECURE")
        c.create_text(hx, m + 29, text=sub, anchor="w", fill=T.AMBER if "▲" in sub else T.LABEL,
                      font=self.f_body, tags=("hud",))
        chips: List[Tuple[str, str, str]] = [
            ("HEDEF", _short(info.target or "—", 44), T.BRIGHT),
            ("SÜRE", _fmt_dur(elapsed), T.CYAN),
            ("PROFİL", (info.profile or "—").upper(), T.BLUE),
        ]
        if info.authenticated is not None:
            chips.append(("OTURUM", "AÇIK" if info.authenticated else "YOK",
                          T.GREEN if info.authenticated else T.LABEL))
        chips.append(("TOR", "● AKTİF" if info.tor else "○ KAPALI", T.GREEN if info.tor else T.LABEL))
        x = w - m - 16
        for label, value, color in reversed(chips):
            vw = self.f_sec.measure(value)
            c.create_text(x, m + 34, text=value, anchor="e", fill=color, font=self.f_sec, tags=("hud",))
            c.create_text(x - vw, m + 14, text=label, anchor="w", fill=T.LABEL, font=self.f_small, tags=("hud",))
            x -= max(vw, self.f_small.measure(label)) + 28
            if x < hx + self.f_body.measure(sub) + 40:
                break

        # -- ilerleme çubuğu -------------------------------------------------------
        total = max(len(info.phases), len(done) + len(running), 1)
        pct = len(done) / total
        py = m + 66
        label = f"{len(done):02d}/{total:02d} FAZ  {int(pct * 100):3d}%"
        lw = self.f_sec.measure(label) + 16
        bx1 = w - m - lw
        c.create_rectangle(m, py, bx1, py + 10, fill="#0b1219", outline=T.FAINT, tags=("hud",))
        if pct > 0:
            c.create_rectangle(m, py, m + int((bx1 - m) * pct), py + 10, fill=T.GREEN, outline="", tags=("hud",))
        for k in range(1, total):                      # faz bölmeleri
            tx = m + int((bx1 - m) * k / total)
            c.create_line(tx, py, tx, py + 10, fill=self._BG, tags=("hud",))
        c.create_text(w - m, py + 5, text=label, anchor="e", fill=T.GREEN, font=self.f_sec, tags=("hud",))

        top = py + 24
        lx0, lx1 = m, int(w * 0.60)
        rx0, rx1 = lx1 + gap, w - m
        bottom = h - m

        # -- MODÜLLER --------------------------------------------------------------
        mod_rows = len(running) + min(len(done), 4)
        mod_h = 10 + self.lh + 10 + max(1, mod_rows) * self.lh + 12
        mod_h = min(mod_h, int((bottom - top) * 0.42))
        y = self._box(lx0, top, lx1, top + mod_h, "MODÜLLER", T.BLUE)
        cap = max(1, (top + mod_h - y - 8) // self.lh)
        spin = "▖▘▝▗"[int(now * 4) % 4]
        rows_drawn = 0
        for _pid, s in running[:cap]:
            dur = _fmt_dur(now - s["t0"])
            c.create_text(lx0 + 14, y, text=spin, anchor="nw", fill=T.CYAN, font=self.f_body, tags=("hud",))
            c.create_text(lx0 + 34, y, text=_short(s["title"], 22), anchor="nw", fill=T.BRIGHT,
                          font=self.f_sec, tags=("hud",))
            c.create_text(lx0 + 34 + 24 * self.cw, y, text=dur, anchor="nw", fill=T.CYAN,
                          font=self.f_body, tags=("hud",))
            ax = lx0 + 34 + 31 * self.cw
            last = s["last"] or "hazırlanıyor"
            room = lx1 - ax - 14
            last_txt = self._fit(last, room)
            c.create_text(ax, y, text=last_txt, anchor="nw", fill=T.TEXT if s["last"] else T.LABEL,
                          font=self.f_body, tags=("hud",))
            if s.get("payload"):
                px = ax + self.f_body.measure(last_txt + "  ")
                if lx1 - px > 6 * self.cw:
                    c.create_text(px, y, text=self._fit("⇢ " + s["payload"], lx1 - px - 14), anchor="nw",
                                  fill=T.RED_SOFT, font=self.f_body, tags=("hud",))
            y += self.lh
            rows_drawn += 1
        for title, status, dur in done[::-1][:max(0, cap - rows_drawn)]:
            ok = status == "ok"
            c.create_text(lx0 + 14, y, text="■" if ok else "×", anchor="nw", fill=T.GREEN if ok else T.AMBER,
                          font=self.f_body, tags=("hud",))
            c.create_text(lx0 + 34, y, text=_short(title, 22), anchor="nw", fill=T.LABEL,
                          font=self.f_body, tags=("hud",))
            c.create_text(lx0 + 34 + 24 * self.cw, y, text=_fmt_dur(dur), anchor="nw", fill=T.FAINT,
                          font=self.f_body, tags=("hud",))
            c.create_text(lx0 + 34 + 31 * self.cw, y, text="tamam" if ok else "süre doldu — atlandı",
                          anchor="nw", fill=T.FAINT if ok else T.AMBER, font=self.f_body, tags=("hud",))
            y += self.lh
            rows_drawn += 1
        if rows_drawn == 0:
            c.create_text(lx0 + 14, y, text="faz bekleniyor", anchor="nw", fill=T.LABEL,
                          font=self.f_body, tags=("hud",))

        # -- CANLI AKIŞ ------------------------------------------------------------
        fy0 = top + mod_h + gap
        y = self._box(lx0, fy0, lx1, bottom, "CANLI AKIŞ", T.RED, "son denemeler")
        cap = max(1, (bottom - y - 8) // self.lh)
        col_ts, col_n, col_ph, col_m = lx0 + 14, lx0 + 14 + 10 * self.cw, lx0 + 14 + 18 * self.cw, \
            lx0 + 14 + 33 * self.cw
        col_w = lx0 + 14 + 40 * self.cw
        for i, r in enumerate(feed[::-1][:cap]):
            fade = T.TEXT if i < 3 else T.LABEL
            c.create_text(col_ts, y, text=r["ts"], anchor="nw", fill=T.FAINT, font=self.f_body, tags=("hud",))
            c.create_text(col_n, y, text=f"#{r['n']}", anchor="nw", fill=T.LABEL, font=self.f_body, tags=("hud",))
            c.create_text(col_ph, y, text=_short(r["phase"], 14), anchor="nw", fill=T.BLUE,
                          font=self.f_body, tags=("hud",))
            c.create_text(col_m, y, text=r["method"], anchor="nw",
                          fill=_Theme.METHOD.get(r["method"], T.TEXT), font=self.f_sec, tags=("hud",))
            x = col_w
            path_txt = self._fit(r["path"], lx1 - x - 14)
            c.create_text(x, y, text=path_txt, anchor="nw", fill=fade, font=self.f_body, tags=("hud",))
            x += self.f_body.measure(path_txt + "  ")
            if r["param"] and lx1 - x > 4 * self.cw:
                ptxt = self._fit(r["param"], lx1 - x - 14)
                c.create_text(x, y, text=ptxt, anchor="nw", fill=T.CYAN, font=self.f_sec, tags=("hud",))
                x += self.f_sec.measure(ptxt + " ")
                if r["payload"] and lx1 - x > 4 * self.cw:
                    c.create_text(x, y, text=self._fit("= " + r["payload"], lx1 - x - 14), anchor="nw",
                                  fill=T.RED_SOFT, font=self.f_body, tags=("hud",))
            elif r["payload"] and lx1 - x > 4 * self.cw:
                c.create_text(x, y, text=self._fit("⇢ " + r["payload"], lx1 - x - 14), anchor="nw",
                              fill=T.RED_SOFT, font=self.f_body, tags=("hud",))
            y += self.lh
        if not feed:
            c.create_text(lx0 + 14, y, text="henüz istek yok", anchor="nw", fill=T.LABEL,
                          font=self.f_body, tags=("hud",))

        # -- BULGULAR --------------------------------------------------------------
        tel_h = 10 + self.lh + 10 + 3 * self.lh + 70
        fb1 = bottom - tel_h - gap
        y = self._box(rx0, top, rx1, fb1, "BULGULAR", T.RED, f"{len(findings)} benzersiz")
        tile_w = (rx1 - rx0 - 28 - 3 * 8) // 4
        nh = self.f_tile.metrics("linespace")
        sh = self.f_small.metrics("linespace")
        tile_h = 8 + nh + sh + 8
        for i, k in enumerate(_SEV_ORDER):
            tx0 = rx0 + 14 + i * (tile_w + 8)
            col = {"critical": T.RED, "high": T.RED_SOFT, "medium": T.AMBER, "low": T.BLUE}[k]
            on = counts[k] > 0
            c.create_rectangle(tx0, y, tx0 + tile_w, y + tile_h, fill="#0b1219",
                               outline=col if on else T.FAINT, width=2 if on else 1, tags=("hud",))
            c.create_text(tx0 + tile_w // 2, y + 8, text=str(counts[k]), anchor="n",
                          fill=col if on else T.FAINT, font=self.f_tile, tags=("hud",))
            c.create_text(tx0 + tile_w // 2, y + 8 + nh, text=_SEV_LABEL[k], anchor="n",
                          fill=col if on else T.FAINT, font=self.f_small, tags=("hud",))
        y += tile_h + 14
        cap = max(1, (fb1 - y - 8) // self.lh)
        order = {k: i for i, k in enumerate(_SEV_ORDER)}
        shown = sorted(findings, key=lambda f: (order[f["sev"]], -f["t"]))[:cap]
        for f in shown:
            col = {"critical": T.RED, "high": T.RED_SOFT, "medium": T.AMBER, "low": T.BLUE}[f["sev"]]
            c.create_rectangle(rx0 + 14, y + 3, rx0 + 18, y + self.lh - 4, fill=col, outline="", tags=("hud",))
            c.create_text(rx0 + 26, y, text=_SEV_LABEL[f["sev"]], anchor="nw", fill=col, font=self.f_sec,
                          tags=("hud",))
            where = f["where"] + (f"  {f['param']}" if f["param"] else "") + \
                (f"  ×{f['count']}" if f["count"] > 1 else "")
            tx = rx0 + 26 + 8 * self.cw
            ttxt = self._fit(f["type"], rx1 - tx - 14, self.f_sec)
            c.create_text(tx, y, text=ttxt, anchor="nw", fill=T.BRIGHT, font=self.f_sec, tags=("hud",))
            wx = tx + self.f_sec.measure(ttxt + "  ")
            if rx1 - wx > 4 * self.cw:
                c.create_text(wx, y, text=self._fit(where, rx1 - wx - 14), anchor="nw", fill=T.LABEL,
                              font=self.f_body, tags=("hud",))
            y += self.lh
        if not findings:
            c.create_text(rx0 + 14, y, text="henüz bulgu yok", anchor="nw", fill=T.LABEL,
                          font=self.f_body, tags=("hud",))
        elif len(findings) > len(shown):
            c.create_text(rx0 + 14, y, text=f"+{len(findings) - len(shown)} bulgu daha — raporda tam liste",
                          anchor="nw", fill=T.LABEL, font=self.f_small, tags=("hud",))

        # -- TELEMETRİ -------------------------------------------------------------
        ty0 = fb1 + gap
        y = self._box(rx0, ty0, rx1, bottom, "TELEMETRİ", T.GREEN)
        total_req = max(reqs, int(self.feed.totals.get("requests", 0) or 0))
        stats = [("İSTEK", f"{total_req:,}".replace(",", "."), T.BRIGHT),
                 ("HIZ", f"{rate:.1f}/sn", T.GREEN),
                 ("ENGEL", str(blocked), T.RED if blocked else T.LABEL)]
        sx = rx0 + 14
        for label, value, color in stats:
            c.create_text(sx, y, text=label, anchor="nw", fill=T.LABEL, font=self.f_small, tags=("hud",))
            c.create_text(sx, y + self.lh - 2, text=value, anchor="nw", fill=color, font=self.f_head,
                          tags=("hud",))
            sx += max(self.f_head.measure(value), self.f_small.measure(label)) + 36
        # hız çizgisi (son ~90 sn)
        gy0, gy1 = y + self.lh * 2 + 10, bottom - 14 - (self.lh if events else 0)
        gx0, gx1 = rx0 + 14, rx1 - 14
        if gy1 - gy0 > 12 and len(self.rate_hist) > 1:
            peak = max(max(self.rate_hist), 1.0)
            n = self.rate_hist.maxlen or 90
            pts: List[float] = []
            for i, v in enumerate(self.rate_hist):
                px = gx0 + (gx1 - gx0) * (i + n - len(self.rate_hist)) / max(1, n - 1)
                pts += [px, gy1 - (gy1 - gy0) * (v / peak)]
            c.create_line(gx0, gy1, gx1, gy1, fill=T.FAINT, tags=("hud",))
            c.create_line(*pts, fill=T.GREEN, width=2, smooth=True, tags=("hud",))
            c.create_text(gx1, gy0, text=f"tepe {peak:.1f}/sn", anchor="ne", fill=T.LABEL,
                          font=self.f_small, tags=("hud",))
        if events:
            c.create_text(rx0 + 14, bottom - 10, text=self._fit("» " + events[-1], rx1 - rx0 - 28),
                          anchor="sw", fill=T.AMBER, font=self.f_small, tags=("hud",))

        title = "operasyon tamamlandı" if fin else "canlı operasyon"
        self.root.title(f"WebSecure — {title} — {info.target or ''}")


def _pick_font(families: Any) -> str:
    have = {str(f).lower(): str(f) for f in families}
    for name in ("Cascadia Mono", "Cascadia Code", "JetBrains Mono", "Fira Code",
                 "Consolas", "DejaVu Sans Mono", "Menlo", "Courier New"):
        if name.lower() in have:
            return have[name.lower()]
    return "TkFixedFont"


def _enable_dpi_awareness() -> None:
    """Windows'ta yüksek DPI ekranda bulanık yazıyı önler."""
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.monitor_window._enable_dpi_awareness", _swallowed)


def run(events_path: Path) -> None:
    MonitorWindow(Path(events_path)).run()


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == FROZEN_FLAG:
        args = args[1:]
    if not args:
        print("kullanım: python -m websecure.core.monitor_window <monitor_*.jsonl>", file=sys.stderr)
        return 2
    run(Path(args[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
