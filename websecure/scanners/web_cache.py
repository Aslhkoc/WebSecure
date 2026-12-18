"""
websecure.scanners.web_cache
----------------------------
Web önbellek zehirleme / önbellek aldatma / Host başlığı enjeksiyonu (Madde 4).

Eski kontroller (infrastructure.HeaderScanner ve owasp.py'de iki kopya) yalnız
YANSIMAYA bakıp "önbelleğe alınabilir" sezgisiyle Critical/High veriyordu: değerin
önbelleğe GİRDİĞİ hiç kanıtlanmıyordu; aldatma testi "email/account" kelimesi geçen
her sayfada (Age başlığı ya da Cache-Control ≠ no-store yeter) High üretiyordu.

Kanıt ilkesi:
  * Zehirleme: benzersiz önbellek kırıcılı (``wsvcb=<rastgele>``) URL'ye zehirli istek,
    ardından AYNI URL'ye başlıksız, çerezsiz BAŞKA bir istemciden temiz istek. Temiz
    yanıtta etki (kanarya host / yönlendirme / yol değişimi) görünüyorsa değer
    önbellekte kalmıştır → doğrulanmış zehirleme. Benzersiz URL gerçek ziyaretçilerin
    önbellek kaydına dokunmaz.
  * Aldatma: yalnız kimlikli oturumda. Sayfa kimlikli yanıtta kimliksiz yanıtta
    olmayan kişisel değer taşımalı; ``/sayfa/<rastgele>.css`` (ve ``;`` / ``%2f``
    biçimleri) kimlikle istendiğinde aynı değerleri dönmeli; ardından kimliksiz
    istemci AYNI URL'den bu değerleri alıyorsa önbellek kişisel sayfayı saklamıştır.
  * Host yansıması önbelleksiz kalırsa yalnız URL bağlamındaki (Location ya da
    ``//kanarya`` bağlantısı) yansıma raporlanır; başlık yankılayan hata ayıklama
    sayfaları kanıt sayılmaz.
"""
from __future__ import annotations

import logging
import re
import secrets
import threading
import time
from concurrent.futures import as_completed
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse, urlunparse

import requests as _requests

from .base import BaseScanner
from websecure.core.concurrency import ContextThreadPoolExecutor

logger = logging.getLogger(__name__)

_BLOCKED = frozenset({0, 403, 423, 429, 503})
_REDIRECT = frozenset({301, 302, 303, 307, 308})
_STATIC_EXT = re.compile(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map|mp4|pdf)$", re.I)
_PRIVATE_HINT = re.compile(r"account|profile|/me\b|settings|user|dashboard|order|billing|"
                           r"wallet|cart|address|invoice|/api/", re.I)


def _status(resp: Any) -> int:
    try:
        return int(getattr(resp, "status_code", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _text(resp: Any) -> str:
    return str(getattr(resp, "text", "") or "")[:300_000]


def _header(resp: Any, name: str) -> str:
    try:
        return str((getattr(resp, "headers", None) or {}).get(name, "") or "")
    except Exception as _swallowed:  # noqa: BLE001 — sahte/eksik başlık nesnesi
        logger.debug("%s yutuldu: %r", "scanners.web_cache._header", _swallowed)
        return ""


def cache_signals(resp: Any) -> List[str]:
    """Yanıtın bir önbellekten geçtiğine dair başlık ipuçları (yalnız kanıt eki)."""
    out: List[str] = []
    for h in ("X-Cache", "CF-Cache-Status", "X-Cache-Status", "Akamai-Cache-Status",
              "X-Varnish", "X-Proxy-Cache", "Age", "Via"):
        v = _header(resp, h)
        if v:
            out.append(f"{h}: {v[:60]}")
    cc = _header(resp, "Cache-Control")
    if cc:
        out.append(f"Cache-Control: {cc[:80]}")
    return out


def with_buster(url: str, value: str) -> str:
    """URL'ye benzersiz önbellek anahtarı parametresi ekle (gerçek kayda dokunmaz)."""
    p = urlparse(url)
    q = (p.query + "&" if p.query else "") + f"wsvcb={value}"
    return urlunparse(p._replace(query=q, fragment=""))


def url_context(text: str, location: str, host: str) -> Optional[str]:
    """``host`` yanıtta URL olarak kullanıldı mı: Location ya da ``//host`` bağlantısı."""
    if host and host in (location or ""):
        return "Location"
    if host and re.search(r"(?:https?:)?(?:\\?/){2}" + re.escape(host), text or "", re.I):
        return "body-url"
    return None


class WebCacheScanner(BaseScanner):
    """Host başlığı + önbellek zehirleme (başlık / fat GET / parametre gizleme) +
    önbellek aldatma tarayıcısı."""

    name = "web_cache"

    MAX_PAGES = 8
    MAX_PARAM_URLS = 6
    MAX_DECEPTION_PAGES = 6
    CLEAN_TRIES = 2
    CLEAN_DELAY = 1.0

    # (başlık, değer şablonu) — {h}: kanarya host'u
    HOST_VARIANTS: Tuple[Tuple[str, str], ...] = (
        ("X-Forwarded-Host", "{h}"),
        ("X-Host", "{h}"),
        ("X-Forwarded-Server", "{h}"),
        ("X-Original-Host", "{h}"),
        ("Forwarded", "host={h}"),
        ("X-HTTP-Host-Override", "{h}"),
        ("Host", "{h}"),
    )
    DECEPTION_SUFFIXES: Tuple[str, ...] = ("/{r}.css", ";{r}.css", "%2f{r}.css", "/{r}.js")

    def __init__(self, session=None, results: Optional[Dict] = None, debug: bool = False,
                 timeout: float = 10.0, deadline: Optional[float] = None):
        super().__init__(session=session, results=results, debug=debug)
        self.timeout = float(timeout)
        self.deadline = deadline
        self.requests_sent = 0
        self._count_lock = threading.Lock()
        self._host_done = threading.Event()       # doğrulanmış zehirleme → diğer sayfalar durur
        self._reflect_lock = threading.Lock()
        self._reflect_reported = False            # önbelleksiz yansıma tek bulgu (site geneli)
        self.findings: List[Dict[str, Any]] = []
        from websecure.core.active_verifier import anonymous_session, fresh_session
        self._clean_session = fresh_session(self.session)
        anon = anonymous_session(self.session)
        self._anon_session = anon if anon is not self.session else None

    # ---- yardımcılar ---------------------------------------------------------
    def _time_left(self) -> bool:
        return self.deadline is None or time.monotonic() < self.deadline

    def _get(self, url: str, *, session: Any = None, headers: Optional[Dict[str, str]] = None,
             **kw) -> Optional[Any]:
        if not self._time_left():
            return None
        with self._count_lock:
            self.requests_sent += 1
        try:
            return (session or self.session).get(url, headers=headers or {}, timeout=self.timeout,
                                                 allow_redirects=False, **kw)
        except _requests.exceptions.RequestException as exc:
            self.logger.debug(f"[{self.name}] GET {url[:120]} başarısız: {exc!r}")
            return None

    def _clean(self, url: str, effect) -> Tuple[Optional[Any], bool]:
        """Başlıksız/çerezsiz başka bir istemciden temiz istek; ``effect(resp)`` doğruysa
        değer önbellekte kalmıştır. Önbellek kaydı birkaç yüz ms gecikebileceğinden
        bir kez daha denenir."""
        resp = None
        for i in range(self.CLEAN_TRIES):
            if i:
                time.sleep(self.CLEAN_DELAY)
            resp = self._get(url, session=self._clean_session)
            if resp is not None and effect(resp):
                return resp, True
        return resp, False

    def _emit(self, vuln_type: str, severity: str, url: str, param: str, payload: str,
              evidence: str, resp: Any = None, **extra: Any) -> None:
        data = {"scanner": self.name, **extra}
        if resp is not None:
            data["status_code"] = _status(resp)
            data["cache_signals"] = cache_signals(resp)
            data["response_snippet"] = _text(resp)[:600]
        before = len(self._seen_findings)
        self.report_finding(vuln_type=vuln_type, url=url, param=param, payload=payload,
                            severity=severity, evidence=evidence, extra=data)
        if len(self._seen_findings) > before:
            self.findings.append({"type": vuln_type, "url": url, "parameter": param,
                                  "severity": severity})

    @staticmethod
    def _rand() -> str:
        return "wsv" + secrets.token_hex(5)

    # ---- 1) Host başlığı / yansıyan başlık zehirleme --------------------------
    def _host_unit(self, url: str) -> None:
        base = self._get(url)
        if base is None or _status(base) in _BLOCKED:
            return
        reflected: Optional[Tuple[str, str, str, Any]] = None
        for header, tmpl in self.HOST_VARIANTS:
            if not self._time_left() or self._host_done.is_set():
                return
            canary_host = f"{self._rand()}.example"
            busted = with_buster(url, self._rand())
            value = tmpl.format(h=canary_host)
            resp = self._get(busted, headers={header: value})
            if resp is None or _status(resp) in _BLOCKED:
                continue
            where = url_context(_text(resp), _header(resp, "Location"), canary_host)
            if not where:
                continue
            clean, hit = self._clean(busted, lambda r, _h=canary_host: bool(
                url_context(_text(r), _header(r, "Location"), _h)))
            if hit:
                self._host_done.set()
                self._emit(
                    "Web Cache Poisoning — Unkeyed Header", "High", busted, header, value,
                    f"'{header}: {value}' isteğinin ardından AYNI URL'ye başlıksız ve çerezsiz "
                    f"başka bir istemcinin isteği de kanarya host'u {where} içinde aldı: değer "
                    "önbellek anahtarına girmiyor ve önbellekte kaldı — saldırgan sayfanın tüm "
                    "ziyaretçilerine kendi alanından betik/yönlendirme sunabilir",
                    clean, confidence="high", technique="unkeyed_header", reflected_in=where)
                return
            if reflected is None:
                reflected = (header, value, where, resp)
        if reflected is None or self._host_done.is_set():
            return
        with self._reflect_lock:
            if self._reflect_reported:
                return
            self._reflect_reported = True
        header, value, where, resp = reflected
        sev = "Medium" if where == "body-url" else "Low"
        self._emit(
            "Host Header Injection", sev, url, header, value,
            f"'{header}' ile gönderilen host yanıtta URL olarak kullanıldı ({where}); "
            "temiz istekte görünmedi (önbelleğe girmedi). Uygulama mutlak bağlantıları "
            "istek başlığından kuruyor: şifre sıfırlama e-postası bağlantısı gibi "
            "sunucu tarafı URL'ler saldırgan alanına yönlenebilir",
            resp, confidence="high", technique="host_header", reflected_in=where,
            needs_manual_verification=True)

    def _redirect_unit(self, url: str) -> None:
        """``X-Forwarded-Scheme/Proto: http`` → kökende https yönlendirmesi. Temiz
        istek de yönlendirme alıyorsa önbellek sayfayı yönlendirmeyle değiştirmiştir
        (yönlendirme döngüsü / önbellek kaynaklı hizmet dışı bırakma)."""
        base = self._get(url)
        if base is None or _status(base) != 200:
            return
        for header in ("X-Forwarded-Scheme", "X-Forwarded-Proto"):
            if not self._time_left():
                return
            busted = with_buster(url, self._rand())
            resp = self._get(busted, headers={header: "http"})
            if resp is None or _status(resp) not in _REDIRECT:
                continue
            clean, hit = self._clean(busted, lambda r: _status(r) in _REDIRECT)
            if hit:
                self._emit(
                    "Web Cache Poisoning — Cached Redirect (DoS)", "Medium", busted, header,
                    "http", f"'{header}: http' isteği {_status(resp)} yönlendirmesi üretti; "
                    f"AYNI URL'ye temiz istek de {_status(clean)} aldı (taban 200) — önbellek "
                    "yönlendirmeyi sakladı, sayfa tüm ziyaretçiler için erişilemez hâle "
                    "getirilebilir", clean, confidence="high", technique="cached_redirect")
                return

    # ---- 2) Fat GET / 3) parametre gizleme ------------------------------------
    def _param_unit(self, url: str) -> None:
        params = parse_qsl(urlparse(url).query, keep_blank_values=True)[:2]
        base = self._get(url)
        if base is None or _status(base) in _BLOCKED:
            return
        base_text = _text(base)
        for param, _orig in params:
            if not self._time_left():
                return
            canary = self._rand()
            busted = with_buster(url, self._rand())
            resp = self._get(busted, data={param: canary},
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
            if resp is not None and canary in _text(resp) and canary not in base_text:
                clean, hit = self._clean(busted, lambda r, _c=canary: _c in _text(r))
                if hit:
                    self._emit(
                        "Web Cache Poisoning — Fat GET", "High", busted, param, f"{param}={canary}",
                        f"GET gövdesindeki '{param}' değeri URL'dekinin yerine kullanıldı ve "
                        "AYNI URL'ye temiz istek de kanaryayı aldı — önbellek yalnız URL'yi "
                        "anahtarlıyor, gövdeyle zehirlenebiliyor", clean,
                        confidence="high", technique="fat_get")
                    return
                self._emit(
                    "Fat GET Body Override", "Low", url, param, f"{param}={canary}",
                    "Köken, GET gövdesindeki parametreyi URL'dekinin yerine kullanıyor; "
                    "temiz istek kanaryayı almadı (önbellek yok ya da gövdeyi anahtarlıyor). "
                    "Önünde URL-anahtarlı önbellek varsa zehirleme vektörüdür", resp,
                    confidence="medium", technique="fat_get", needs_manual_verification=True)
            # Parametre gizleme: önbellek "utm_content" parametresini anahtardan atar,
            # köken ";" ile ayırıp ikinci '<param>' değerini kullanır.
            canary = self._rand()
            r = self._rand()
            clean_url = with_buster(url, r)
            cloaked = clean_url + f"&utm_content=x;{param}={canary}"
            resp = self._get(cloaked)
            if resp is None or canary not in _text(resp) or canary in base_text:
                continue
            clean, hit = self._clean(clean_url, lambda x, _c=canary: _c in _text(x))
            if hit:
                self._emit(
                    "Web Cache Poisoning — Parameter Cloaking", "High", clean_url, param,
                    f"utm_content=x;{param}={canary}",
                    "Gizlenmiş ';' parametresi kökende işlendi ve önbellek anahtarına girmedi: "
                    "utm_content olmadan istenen AYNI URL kanaryayı döndürdü", clean,
                    confidence="high", technique="param_cloaking")
                return

    # ---- 4) Önbellek aldatma (kimlikli) ---------------------------------------
    def _deception_unit(self, page: str) -> None:
        from websecure.scanners.idor import describe_sensitive, new_sensitive
        auth = self._get(page)
        anon = self._get(page, session=self._anon_session)
        if auth is None or anon is None or _status(auth) != 200:
            return
        private = new_sensitive(_text(auth), _text(anon))
        if not private:
            return                      # kimliğe özgü veri yok → aldatılacak bir şey yok
        values = {v for vals in private.values() for v in vals}
        p = urlparse(page)
        for suffix in self.DECEPTION_SUFFIXES:
            if not self._time_left():
                return
            path = p.path.rstrip("/") or ""
            tail = suffix.format(r=self._rand())
            dec_url = urlunparse(p._replace(path=path + tail, fragment=""))
            served = self._get(dec_url)
            if served is None or _status(served) != 200 or not any(v in _text(served) for v in values):
                continue                # köken statik yolu sayfa olarak sunmuyor
            leak, hit = self._clean(dec_url, lambda r: any(v in _text(r) for v in values))
            if hit:
                leaked = new_sensitive(_text(leak), _text(anon))
                self._emit(
                    "Web Cache Deception", "High", dec_url, "", tail,
                    f"Kişisel sayfa statik görünümlü '{dec_url}' adresinde sunuldu ve önbelleğe "
                    f"alındı: kimliksiz istemci AYNI adresten oturum sahibinin verisini aldı "
                    f"({describe_sensitive(leaked or private)}). Saldırgan kurbana bu biçimde bir "
                    "bağlantı tıklatıp verisini önbellekten okuyabilir", leak,
                    confidence="high", technique="cache_deception", original_page=page)
                return

    # ---- orkestrasyon ---------------------------------------------------------
    def _same_host_pages(self, target: str, endpoints: List[str]) -> List[str]:
        host = urlparse(target).netloc.lower()
        out = []
        for u in [target, *endpoints]:
            try:
                pu = urlparse(u)
            except ValueError:
                continue
            if pu.scheme in ("http", "https") and pu.netloc.lower() == host \
                    and not _STATIC_EXT.search(pu.path):
                out.append(urlunparse(pu._replace(fragment="")))
        return list(dict.fromkeys(out))

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        pages = self._same_host_pages(target, list(kwargs.get("endpoints") or []))
        if not pages:
            return self.findings
        units: List[Tuple[Any, str]] = []
        for u in pages[: self.MAX_PAGES]:
            units.append((self._host_unit, u))
        units.append((self._redirect_unit, pages[0]))
        units += [(self._param_unit, u) for u in [u for u in pages if "?" in u][: self.MAX_PARAM_URLS]]
        if self._anon_session is not None:
            private = sorted(pages, key=lambda u: 0 if _PRIVATE_HINT.search(u) else 1)
            units += [(self._deception_unit, u) for u in private[: self.MAX_DECEPTION_PAGES]]

        # ContextThreadPoolExecutor: işçi ACTIVE_PHASE'i devralır.
        with ContextThreadPoolExecutor(max_workers=max(1, min(self._max_workers, 4))) as exe:
            futs = [exe.submit(fn, arg) for fn, arg in units]
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception as exc:  # noqa: BLE001 — birim hatası taramayı düşürmesin
                    self.logger.debug(f"[{self.name}] birim hatası: {exc!r}")
        self.add("meta", {"stage": self.name, "units": len(units), "requests": self.requests_sent,
                          "findings": len(self.findings),
                          "deception": "tested" if self._anon_session is not None
                          else "skipped:unauthenticated"})
        return self.findings


def run(url: str, session=None, results: Optional[Dict] = None, debug: bool = False,
        endpoints: Optional[List[str]] = None, timeout: float = 10.0,
        budget_seconds: Optional[float] = None, **_) -> List[Dict]:
    """Modül giriş noktası (faz runner'ı + benchmark ``run(url, session=…)`` uyumlu)."""
    deadline = time.monotonic() + float(budget_seconds) if budget_seconds else None
    if session is None:
        from websecure.core.http import hardened_session
        session = hardened_session({})
    scanner = WebCacheScanner(session=session, results=results, debug=debug,
                              timeout=timeout, deadline=deadline)
    return scanner.run(url, endpoints=endpoints or [])
