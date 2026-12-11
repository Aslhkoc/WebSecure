"""
websecure.core.active_verifier
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Aktif yeniden doğrulama (derin doğrulama katman 1).

``evidence_policy`` tarayıcının KAYDETTİĞİ kanıtı puanlar; bulguyu yeniden denemez.
Bu modül tarama bittikten sonra her bulguyu, onu bulan tarayıcıdan BAĞIMSIZ bir
kanıt yöntemiyle yeniden üretir:

  * saldırı isteği + aynı noktanın zararsız hali (kontrol) karşılaştırılır,
  * kanıt, gönderilen payload'dan türetilemeyen bir sinyaldir: rastgele büyük
    sayıların ÇARPIMI (CMDi/SSTI), dosya imzası + olmayan dosya kontrolü (LFI),
    hata aç/kapa + doğru/yanlış koşul farkı (SQLi), çalışan JS / kaçışsız etiket
    (XSS), yönlendirme hedefi (open redirect).

Hüküm: CONFIRMED (bağımsız kanıt tuttu) · REFUTED (yansıtıcı türde kesin olumsuz)
· INCONCLUSIVE (bu yöntemle gözlenemez — kör/zaman tabanlı, ulaşılamadı, bütçe).
Kör/zaman tabanlı bulgular asla REFUTED olmaz: gerçek açığı elemek, sahte bulgu
bırakmaktan daha pahalıdır.

Tasarım: ``Verifier`` stratejileri (Open/Closed — yeni tür = yeni sınıf),
``InjectionPointResolver`` (bulgu → yeniden oynatılabilir nokta), ``Requester``
(bütçeli, kapsam-korumalı gönderim), ``ActiveVerificationEngine`` (orkestrasyon +
bulgu üzerine işleme). Ağ hataları yutulur; motor taramayı asla düşürmez.
"""
from __future__ import annotations

import difflib
import logging
import random
import re
import shlex
import string
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

_logger = logging.getLogger(__name__)

_SEV_DOWN = {"Critical": "High", "High": "Medium", "Medium": "Low"}


class Verdict(str, Enum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


@dataclass
class VerificationResult:
    verdict: Verdict
    method: str = ""
    evidence: str = ""
    poc: str = ""

    def to_dict(self, requests_used: int) -> Dict[str, Any]:
        return {"verdict": self.verdict.value, "method": self.method,
                "evidence": self.evidence[:400], "poc": self.poc[:1500],
                "requests": requests_used}


# ---------------------------------------------------------------------------
# Enjeksiyon noktası: bulgu → yeniden oynatılabilir istek tarifi
# ---------------------------------------------------------------------------

@dataclass
class InjectionPoint:
    url: str                      # sorgusuz uç (query'yi params taşır)
    method: str                   # GET | POST | PUT | PATCH
    location: str                 # query | body
    param: str
    params: Dict[str, str] = field(default_factory=dict)  # diğer alanlar (zararsız)
    base_value: str = "1"
    variants: Tuple[str, ...] = ("form", "json")          # body gövde biçimleri
    guessed: bool = False   # uç kayıttan değil tahminle kuruldu → asla REFUTED olmaz

    def key(self) -> Tuple[str, str, str, str, Tuple[str, ...]]:
        return (self.method, self.url, self.location, self.param, self.variants)


_SUSPICIOUS = re.compile(r"[<>'\"`;|&$(){}\[\]\\]|\.\./|%2e|%3c|etc/passwd|win\.ini", re.I)


def _benign(value: str, name: str = "") -> str:
    """Tarayıcının bıraktığı payload'ı zararsız bir taban değere çevir."""
    v = unquote(str(value or ""))
    if v and not _SUSPICIOUS.search(v) and len(v) <= 64:
        return v
    n = (name or "").lower()
    if "mail" in n:
        return "test@example.com"
    if any(k in n for k in ("host", "ip", "addr")):
        return "127.0.0.1"
    if any(k in n for k in ("url", "redirect", "next", "return", "dest", "target")):
        return "/"
    if any(k in n for k in ("file", "path", "page", "doc", "template", "include")):
        return "index.html"
    return "1" if (n in ("id", "uid", "pid", "page_id") or n.endswith("_id")) else "test"


def _strip_query(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path, "", "", ""))


class InjectionPointResolver:
    """Bulgudan enjeksiyon noktasını kurar. Form bulguları metot/diğer alanları
    kaydetmez → keşifteki form kaydından (forms_meta) tamamlanır."""

    def __init__(self, forms: Iterable[Dict[str, Any]]):
        self._forms = [f for f in forms if isinstance(f, dict)]

    # Tarayıcıların konum önekleri: "json:nickname" = JSON gövde alanı.
    _PREFIX_VARIANTS = {"json": ("json",), "form": ("form",), "body": ("form", "json"),
                        "post": ("form", "json"), "query": (), "get": ()}

    @classmethod
    def _split_prefix(cls, raw: str) -> Tuple[str, Optional[Tuple[str, ...]]]:
        head, sep, tail = raw.partition(":")
        if sep and tail and head.lower() in cls._PREFIX_VARIANTS:
            return tail, cls._PREFIX_VARIANTS[head.lower()]
        return raw, None

    @staticmethod
    def _param_of(finding: Dict[str, Any], query: List[Tuple[str, str]]) -> str:
        p = str(finding.get("param") or finding.get("parameter") or "").strip()
        if p:
            return p
        payload = unquote(str(finding.get("payload") or ""))
        for k, v in query:                          # değeri payload'ı taşıyan parametre
            dv = unquote(v)
            if payload and payload in dv:
                return k
            if _SUSPICIOUS.search(dv):
                return k
        return query[0][0] if len(query) == 1 else ""

    def resolve(self, finding: Dict[str, Any]) -> Optional[InjectionPoint]:
        url = str(finding.get("url") or "")
        if not url.startswith(("http://", "https://")):
            return None
        query = parse_qsl(urlparse(url).query, keep_blank_values=True)
        param, forced = self._split_prefix(self._param_of(finding, query))
        if not param:
            return None
        if forced == () or (forced is None and any(k == param for k, _ in query)):
            params = {k: _benign(v, k) for k, v in query if k != param}
            base = _benign(dict(query).get(param, ""), param)
            return InjectionPoint(_strip_query(url), "GET", "query", param, params, base)
        form = self._match_form(url, param)
        if form is not None:
            method = str(form.get("method") or "GET").upper()
            inputs = [i for i in (form.get("inputs") or form.get("fields") or [])
                      if isinstance(i, dict) and i.get("name")]
            params = {str(i["name"]): _benign(i.get("value", ""), str(i["name"]))
                      for i in inputs if i.get("name") != param}
            base = next((_benign(i.get("value", ""), param) for i in inputs
                         if i.get("name") == param), _benign("", param))
            action = str(form.get("action") or url)
            if forced and method == "GET":
                method = "POST"
            return InjectionPoint(_strip_query(action), method,
                                  "query" if method == "GET" else "body", param, params, base,
                                  variants=forced or ("form", "json"))
        if forced:   # gövde alanı ama form kaydı yok: POST varsay (tahmin)
            return InjectionPoint(_strip_query(url), "POST", "body", param, {}, _benign("", param),
                                  variants=forced, guessed=True)
        # Form kaydı yok: tek parametreli GET varsay (tahmin — yalnız bu parametreyle).
        return InjectionPoint(_strip_query(url), "GET", "query", param, {}, _benign("", param),
                              guessed=True)

    def _match_form(self, url: str, param: str) -> Optional[Dict[str, Any]]:
        target = _strip_query(url).rstrip("/")
        fallback = None
        for f in self._forms:
            action = _strip_query(str(f.get("action") or f.get("url") or "")).rstrip("/")
            if action != target:
                continue
            names = {str(i.get("name")) for i in (f.get("inputs") or f.get("fields") or [])
                     if isinstance(i, dict)}
            if param in names:
                return f
            fallback = fallback or f
        return fallback


# ---------------------------------------------------------------------------
# Gönderici: bütçe + kapsam + iki gövde biçimi (form/json)
# ---------------------------------------------------------------------------

class BudgetExceeded(Exception):
    """Bulgu başı istek tavanı ya da motor son-tarihi aşıldı."""


@dataclass
class Sent:
    variant: str
    status: int
    text: str
    headers: Dict[str, str]
    poc: str


class Requester:
    TIMEOUT = 10

    def __init__(self, session: Any, scope_host: str, deadline: float,
                 max_requests: int = 40):
        self.session = session
        self.scope_host = (scope_host or "").lower()
        self.deadline = deadline
        self.max_requests = max_requests
        self.used = 0

    def reset(self) -> None:
        self.used = 0

    def _guard(self, url: str) -> None:
        if time.monotonic() > self.deadline or self.used >= self.max_requests:
            raise BudgetExceeded()
        host = (urlparse(url).hostname or "").lower()
        if self.scope_host and host != self.scope_host:
            raise BudgetExceeded()          # kapsam dışı: asla gönderme
        self.used += 1

    def send(self, point: InjectionPoint, value: str,
             follow_redirects: bool = True) -> List[Sent]:
        data = dict(point.params)
        data[point.param] = value
        out: List[Sent] = []
        if point.location == "query":
            self._guard(point.url)
            full = f"{point.url}?{urlencode(data)}"
            r = self._call("GET", full, follow_redirects=follow_redirects)
            if r is not None:
                out.append(self._wrap("query", r, f"curl -sk {shlex.quote(full)}"))
            return out
        for variant in point.variants:
            self._guard(point.url)
            kw = {"data": data} if variant == "form" else {"json": data}
            r = self._call(point.method, point.url, follow_redirects=follow_redirects, **kw)
            if r is None:
                continue
            body = urlencode(data) if variant == "form" else _json_dumps(data)
            ctype = ("application/x-www-form-urlencoded" if variant == "form"
                     else "application/json")
            poc = (f"curl -sk -X {point.method} {shlex.quote(point.url)} "
                   f"-H {shlex.quote('Content-Type: ' + ctype)} --data {shlex.quote(body)}")
            out.append(self._wrap(variant, r, poc))
        return out

    def _call(self, method: str, url: str, follow_redirects: bool, **kw: Any) -> Any:
        try:
            return self.session.request(method, url, timeout=self.TIMEOUT,
                                        allow_redirects=follow_redirects, **kw)
        except Exception as exc:  # noqa: BLE001 — ağ hatası doğrulamayı düşürmez
            _logger.debug("[ActiveVerify] %s %s failed: %r", method, url, exc)
            return None

    @staticmethod
    def _wrap(variant: str, r: Any, poc: str) -> Sent:
        try:
            text = r.text or ""
        except Exception:  # noqa: BLE001
            text = ""
        try:
            headers = {str(k).lower(): str(v) for k, v in (r.headers or {}).items()}
        except Exception:  # noqa: BLE001
            headers = {}
        return Sent(variant, int(getattr(r, "status_code", 0) or 0), text, headers, poc)


def _json_dumps(d: Dict[str, Any]) -> str:
    import json
    return json.dumps(d, ensure_ascii=False)


def _token(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _by_variant(sent: List[Sent]) -> Dict[str, Sent]:
    return {s.variant: s for s in sent}


def _is_blind(finding: Dict[str, Any]) -> bool:
    blob = " ".join(str(finding.get(k) or "") for k in
                    ("type", "vuln_type", "technique", "detection_method", "evidence")).lower()
    return any(k in blob for k in ("time", "blind", "oob", "oast", "sleep", "delay", "callback"))


# ---------------------------------------------------------------------------
# Doğrulayıcılar (Strategy)
# ---------------------------------------------------------------------------

class Verifier(ABC):
    name = "base"

    @abstractmethod
    def handles(self, vtype: str) -> bool: ...

    @abstractmethod
    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult: ...

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        """Tarayıcının KENDİ payload'ı yeniden gönderildiğinde orijinal sinyal hâlâ
        görünüyor mu? Görünüyorsa bağımsız kanıt alınamasa da bulgu çürütülmez."""
        return False


class _ProductOracleVerifier(Verifier):
    """Payload'da OLMAYAN bir sayı (x*y) yanıtta belirirse kod çalışmıştır.
    Payload yansıması bu sayıyı üretemez → yansıma FP'si imkânsız."""

    def _payloads(self, base: str, x: int, y: int) -> List[str]:
        raise NotImplementedError

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        x, y = random.randint(31000, 99000), random.randint(31000, 99000)
        product = str(x * y)
        base = _by_variant(req.send(point, point.base_value))
        if not base:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        for payload in self._payloads(point.base_value, x, y):
            for s in req.send(point, payload):
                b = base.get(s.variant)
                if product in s.text and (b is None or product not in b.text):
                    return VerificationResult(
                        Verdict.CONFIRMED, f"{self.name}:arithmetic",
                        f"{x}*{y}={product} yanıtta hesaplanmış ({s.variant}); payload: {payload}",
                        s.poc)
        if _is_blind(finding):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      "kör/zaman tabanlı bulgu — çıktı yansımıyor")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "hesaplanan çarpım hiçbir varyantta görünmedi")


_CMD_OUTPUT = re.compile(
    r"uid=\d+\([^)]*\)\s*gid=\d+|root:[x*!]?:0:0:|Volume Serial Number|"
    r"\[(?:fonts|extensions)\]|Windows IP Configuration|Linux \S+ \d+\.\d+\.\d+", re.I)


class CommandInjectionVerifier(_ProductOracleVerifier):
    name = "cmdi"

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        m = _CMD_OUTPUT.search(s.text or "")
        return bool(m) and (base is None or m.group(0) not in (base.text or ""))

    def handles(self, vtype: str) -> bool:
        return "command injection" in vtype or "cmdi" in vtype or "rce" in vtype

    def _payloads(self, base: str, x: int, y: int) -> List[str]:
        sh = f"echo $(({x}*{y}))"
        win = f"set /a {x}*{y}"
        return [f"{base};{sh}", f"{base}|{sh}", f"{base}&&{sh}", f"{base}`{sh}`",
                f"{base}$({sh})", f"{base}\n{sh}", f"{base}&{win}", f"{base}|{win}"]


class SSTIVerifier(_ProductOracleVerifier):
    name = "ssti"

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        m = re.search(r"(\d+)\s*\*\s*(\d+)", str(finding.get("payload") or ""))
        if not m:
            return False
        prod = str(int(m.group(1)) * int(m.group(2)))
        return prod in (s.text or "") and (base is None or prod not in (base.text or ""))

    def handles(self, vtype: str) -> bool:
        return "ssti" in vtype or "template injection" in vtype

    def _payloads(self, base: str, x: int, y: int) -> List[str]:
        e = f"{x}*{y}"
        return [f"{{{{{e}}}}}", f"${{{e}}}", f"<%= {e} %>", f"#{{{e}}}",
                f"[[${{{e}}}]]", f"{{{e}}}", f"@({e})", f"{{{{={e}}}}}"]


class LFIVerifier(Verifier):
    name = "lfi"
    _SIGS = (re.compile(r"root:[x*!]?:0:0:"), re.compile(r"\[(fonts|extensions|mci extensions)\]", re.I))

    def handles(self, vtype: str) -> bool:
        return any(k in vtype for k in ("lfi", "traversal", "file inclusion", "path traversal"))

    @staticmethod
    def _variants(target: str) -> List[str]:
        return ["../" * 8 + target, "/" + target, "....//" * 8 + target,
                "%2e%2e%2f" * 8 + target, "..%252f" * 8 + target]

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        return bool(self._hit(s.text)) and (base is None or not self._hit(base.text))

    def _hit(self, text: str) -> Optional[str]:
        for sig in self._SIGS:
            m = sig.search(text or "")
            if m:
                return m.group(0)
        return None

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        base = _by_variant(req.send(point, point.base_value))
        if not base:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        tok = _token()
        payloads = (self._variants("etc/passwd")
                    + ["..\\" * 8 + "windows\\win.ini", "../" * 8 + "windows/win.ini"])
        for payload in payloads:
            for s in req.send(point, payload):
                sig = self._hit(s.text)
                b = base.get(s.variant)
                if not sig or (b is not None and self._hit(b.text)):
                    continue
                # Negatif kontrol: aynı derinlikte OLMAYAN dosya imza üretmemeli.
                ctl = payload.replace("etc/passwd", f"etc/wsnx_{tok}").replace("win.ini", f"wsnx_{tok}.ini")
                ctl_hit = any(self._hit(c.text) for c in req.send(point, ctl) if c.variant == s.variant)
                if ctl_hit:
                    return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                              "imza olmayan dosyada da görünüyor (statik içerik)")
                return VerificationResult(Verdict.CONFIRMED, f"{self.name}:file_signature",
                                          f"dosya imzası '{sig}' ({s.variant}); olmayan dosya kontrolü temiz; "
                                          f"payload: {payload}", s.poc)
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "hiçbir traversal varyantı dosya imzası döndürmedi")


class SQLiVerifier(Verifier):
    name = "sqli"

    def handles(self, vtype: str) -> bool:
        return ("sql" in vtype or "sqli" in vtype) and "nosql" not in vtype

    @staticmethod
    def _errors(text: str) -> set:
        try:
            from websecure.core.response_analyzer import SQLErrorDetector
            return set(SQLErrorDetector.extract_fingerprints(text or ""))
        except Exception:  # noqa: BLE001
            return set()

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        return bool(self._errors(s.text) - self._errors(base.text if base else ""))

    @staticmethod
    def _norm(s: Sent, *injected: str) -> str:
        t = s.text or ""
        for v in injected:
            if v:
                t = t.replace(v, "").replace(urlencode({"": v})[1:], "")
        return f"{s.status}|{t[:6000]}"

    @staticmethod
    def _sim(a: str, b: str) -> float:
        return difflib.SequenceMatcher(None, a, b).ratio()

    def _error_toggle(self, point: InjectionPoint, base: Dict[str, Sent],
                      req: Requester) -> Optional[VerificationResult]:
        b = point.base_value
        for q in ("'", '"'):
            broken = _by_variant(req.send(point, b + q))
            fixed = _by_variant(req.send(point, b + q + q))
            for v, s in broken.items():
                errs = self._errors(s.text) - self._errors(base[v].text if v in base else "")
                if errs and not (self._errors(fixed[v].text) if v in fixed else set()):
                    return VerificationResult(
                        Verdict.CONFIRMED, "sqli:error_toggle",
                        f"'{b + q}' DB hatası ({sorted(errs)[0]}), '{b + q + q}' hatasız ({v})", s.poc)
        return None

    def _boolean(self, point: InjectionPoint, req: Requester) -> Optional[VerificationResult]:
        b = point.base_value
        n = random.randint(1000, 9999)
        contexts = [
            (f"{b} AND {n}={n}", f"{b} AND {n}={n + 1}"),
            (f"{b}' AND '{n}'='{n}", f"{b}' AND '{n}'='{n + 1}"),
            (f"{b}' AND {n}={n}-- -", f"{b}' AND {n}={n + 1}-- -"),
            (f"{b}' OR '{n}'='{n}", f"{b}' OR '{n}'='{n + 1}"),
        ]
        for t_pl, f_pl in contexts:
            t1, f1 = _by_variant(req.send(point, t_pl)), _by_variant(req.send(point, f_pl))
            for v in t1:
                if v not in f1:
                    continue
                tn, fn = self._norm(t1[v], t_pl), self._norm(f1[v], f_pl)
                if self._sim(tn, fn) > 0.95:
                    continue
                # Kararlılık: koşulları TEKRAR gönder — rastgele/dinamik sayfa FP'sini eler.
                t2, f2 = _by_variant(req.send(point, t_pl)), _by_variant(req.send(point, f_pl))
                if v not in t2 or v not in f2:
                    continue
                if (self._sim(tn, self._norm(t2[v], t_pl)) > 0.98
                        and self._sim(fn, self._norm(f2[v], f_pl)) > 0.98):
                    return VerificationResult(
                        Verdict.CONFIRMED, "sqli:boolean_differential",
                        f"doğru koşul ({t_pl}) ≠ yanlış koşul ({f_pl}), iki turda kararlı ({v}); "
                        f"benzerlik={self._sim(tn, fn):.2f}", t1[v].poc)
        return None

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        base = _by_variant(req.send(point, point.base_value))
        if not base:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        res = self._error_toggle(point, base, req) or self._boolean(point, req)
        if res:
            return res
        if _is_blind(finding):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      "zaman/kör tabanlı — hata ve boolean farkı gözlenmiyor")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "ne hata aç/kapa ne doğru/yanlış koşul farkı üretilebildi")


class XSSVerifier(Verifier):
    """Kanıt: (1) GET'te gerçek tarayıcıda çalışan JS (sayfa başlığı değişir),
    yoksa (2) text/html yanıtta kaçışsız benzersiz etiket. Kaçışlı/yok → REFUTED."""
    name = "xss"

    def __init__(self, browser: Optional["_BrowserProbe"] = None):
        self.browser = browser

    def handles(self, vtype: str) -> bool:
        return "xss" in vtype and "dom" not in vtype and "stored" not in vtype

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        pl = str(finding.get("payload") or "")
        return (len(pl) >= 4 and any(c in pl for c in "<>\"'") and pl in (s.text or "")
                and (base is None or pl not in (base.text or "")))

    @staticmethod
    def _attr_breakout(sent: List[Sent], tok: str) -> Optional[Sent]:
        """`<` kaçışlı olsa da tırnak kaçışsızsa öznitelikten çıkış = XSS (onfocus vb.)."""
        pat = re.compile(r"""["']\s*x%s=1""" % re.escape(tok))
        for s in sent:
            if pat.search(s.text or "") and "html" in s.headers.get("content-type", "html"):
                return s
        return None

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        tok = _token()
        tag = f"<wsv{tok}>"
        sent = req.send(point, f"wsv{tok}{tag}")
        if not sent:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        raw = [s for s in sent if tag in s.text and "html" in s.headers.get("content-type", "html")]
        if not raw:
            brk = self._attr_breakout(req.send(point, f"wsv{tok}\" x{tok}=1 '") , tok)
            if brk is not None:
                return VerificationResult(Verdict.CONFIRMED, "xss:attribute_breakout",
                                          f"tırnak kaçışsız — öznitelikten çıkılıp x{tok}=1 eklendi "
                                          f"({brk.variant})", brk.poc)
            seen = any(f"wsv{tok}" in s.text for s in sent)
            return VerificationResult(
                Verdict.REFUTED, self.name,
                "işaret kaçışlı yansıdı" if seen else "işaret yanıtta hiç görünmedi")
        if self.browser is not None and point.location == "query":
            js = f"\"'><img src=x onerror=\"document.title='wsv{tok}'\">"
            full = f"{point.url}?{urlencode({**point.params, point.param: js})}"
            if self.browser.title_after(full, req) == f"wsv{tok}":
                return VerificationResult(Verdict.CONFIRMED, "xss:browser_execution",
                                          "gerçek tarayıcıda JS çalıştı (document.title değişti)",
                                          f"curl -sk {shlex.quote(full)}")
        return VerificationResult(Verdict.CONFIRMED, "xss:unescaped_html_reflection",
                                  f"benzersiz etiket {tag} text/html yanıtta KAÇIŞSIZ ({raw[0].variant})",
                                  raw[0].poc)


class OpenRedirectVerifier(Verifier):
    name = "open_redirect"
    _META = re.compile(r"""(http-equiv=["']?refresh[^>]*url=|location(?:\.href)?\s*=\s*["'])\s*([^"'>\s]+)""", re.I)

    def handles(self, vtype: str) -> bool:
        return "redirect" in vtype

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        host = urlparse(str(finding.get("payload") or "")).hostname or ""
        loc = s.headers.get("location", "")
        return bool(host) and 300 <= s.status < 400 and host in loc

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        host = f"wsv{_token()}.example.com"
        for value in (f"https://{host}/", f"//{host}/", f"https:/\\{host}/"):
            for s in req.send(point, value, follow_redirects=False):
                loc = s.headers.get("location", "")
                if 300 <= s.status < 400 and (urlparse(loc if "//" in loc else "//" + loc).hostname or "") == host:
                    return VerificationResult(Verdict.CONFIRMED, "redirect:location_header",
                                              f"{s.status} Location: {loc}", s.poc)
                m = self._META.search(s.text or "")
                if m and host in m.group(2):
                    return VerificationResult(Verdict.CONFIRMED, "redirect:client_side",
                                              f"istemci tarafı yönlendirme → {m.group(2)}", s.poc)
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "dış host'a ne Location ne istemci yönlendirmesi üretildi")


# ---------------------------------------------------------------------------
# Tarayıcı (XSS yürütme kanıtı) — isteğe bağlı, tembel, tek örnek
# ---------------------------------------------------------------------------

class _BrowserProbe:
    def __init__(self) -> None:
        self._pw: Any = None
        self._browser: Any = None
        self._failed = False

    def title_after(self, url: str, req: Requester) -> str:
        if self._failed:
            return ""
        try:
            req._guard(url)
            if self._browser is None:
                from playwright.sync_api import sync_playwright
                self._pw = sync_playwright().start()
                self._browser = self._pw.chromium.launch(headless=True)
            page = self._browser.new_page()
            try:
                page.on("dialog", lambda d: d.dismiss())
                page.goto(url, timeout=10000, wait_until="load")
                page.wait_for_timeout(800)
                return str(page.title() or "")
            finally:
                page.close()
        except BudgetExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 — tarayıcı yoksa yansıma kanıtına düş
            _logger.debug("[ActiveVerify] browser probe unavailable: %r", exc)
            self._failed = True
            return ""

    def close(self) -> None:
        for obj, meth in ((self._browser, "close"), (self._pw, "stop")):
            try:
                if obj is not None:
                    getattr(obj, meth)()
            except Exception as exc:  # noqa: BLE001
                _logger.debug("[ActiveVerify] browser %s: %r", meth, exc)


# ---------------------------------------------------------------------------
# Motor
# ---------------------------------------------------------------------------

def _vtype(f: Dict[str, Any]) -> str:
    return " ".join(str(f.get(k) or "") for k in ("type", "vuln_type", "issue", "title")).lower()


class ActiveVerificationEngine:
    def __init__(self, session: Any, target: str, forms: Iterable[Dict[str, Any]],
                 budget_seconds: float = 180.0, max_findings: int = 40,
                 per_finding_requests: int = 40, use_browser: bool = True,
                 deadline: Optional[float] = None):
        now = time.monotonic()
        dl = now + max(5.0, budget_seconds)
        self.deadline = min(dl, deadline) if deadline else dl
        self.session = session
        self.scope_host = urlparse(target).hostname or ""
        self.resolver = InjectionPointResolver(forms)
        self.max_findings = max_findings
        self.per_finding_requests = per_finding_requests
        self._browser = _BrowserProbe() if use_browser else None
        self.verifiers: List[Verifier] = [
            SQLiVerifier(), XSSVerifier(self._browser), CommandInjectionVerifier(),
            SSTIVerifier(), LFIVerifier(), OpenRedirectVerifier(),
        ]

    def _pick(self, f: Dict[str, Any]) -> Optional[Verifier]:
        vt = _vtype(f)
        return next((v for v in self.verifiers if v.handles(vt)), None)

    def run(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        stats = {"confirmed": 0, "refuted": 0, "inconclusive": 0, "skipped": 0}
        cache: Dict[Tuple[str, Tuple[Any, ...], bool], Dict[str, Any]] = {}
        done = 0
        try:
            for f in findings:
                if not isinstance(f, dict) or str(f.get("verification_method", "")).startswith("oast"):
                    continue
                verifier = self._pick(f)
                point = self.resolver.resolve(f) if verifier else None
                if verifier is None or point is None:
                    continue
                ckey = (verifier.name, point.key(), _is_blind(f))
                if ckey not in cache:
                    if done >= self.max_findings or time.monotonic() > self.deadline:
                        stats["skipped"] += 1
                        continue
                    cache[ckey] = self._verify_one(verifier, point, f)
                    done += 1
                self._apply(f, cache[ckey])
        finally:
            if self._browser is not None:
                self._browser.close()
        # Benzersiz doğrulama başına say (aynı noktanın kopyaları sayıyı şişirmez).
        for av in cache.values():
            stats[av["verdict"]] += 1
        return stats

    def _verify_one(self, verifier: Verifier, point: InjectionPoint,
                    f: Dict[str, Any]) -> Dict[str, Any]:
        req = Requester(self.session, self.scope_host, self.deadline, self.per_finding_requests)
        try:
            res = verifier.verify(point, f, req)
            if res.verdict is Verdict.REFUTED:
                res = self._guard_refutation(verifier, point, f, req, res)
        except BudgetExceeded:
            res = VerificationResult(Verdict.INCONCLUSIVE, verifier.name, "bütçe/kapsam sınırı")
        except Exception as exc:  # noqa: BLE001 — doğrulayıcı hatası taramayı düşürmez
            _logger.debug("[ActiveVerify] %s crashed: %r", verifier.name, exc)
            res = VerificationResult(Verdict.INCONCLUSIVE, verifier.name, f"hata: {type(exc).__name__}")
        return res.to_dict(req.used)

    _REPLAY_ALLOWANCE = 4

    @classmethod
    def _guard_refutation(cls, verifier: Verifier, point: InjectionPoint, f: Dict[str, Any],
                          req: Requester, res: VerificationResult) -> VerificationResult:
        """'Bağımsız kanıtı üretemedim' ≠ 'açık yok'. Çürütme yalnız (a) uç tahmin
        değilse ve (b) tarayıcının kendi payload'ı da orijinal sinyali artık
        üretmiyorsa geçerlidir; aksi halde INCONCLUSIVE (şiddet korunur)."""
        if point.guessed:
            return VerificationResult(Verdict.INCONCLUSIVE, res.method,
                                      "uç kayıttan kurulamadı (tahmin) — çürütme yapılmaz; " + res.evidence)
        payload = str(f.get("payload") or "")
        if not payload:
            return res
        req.max_requests += cls._REPLAY_ALLOWANCE
        try:
            base = _by_variant(req.send(point, point.base_value))
            for s in req.send(point, payload):
                if verifier.replay_signal(f, base.get(s.variant), s):
                    return VerificationResult(
                        Verdict.INCONCLUSIVE, f"{verifier.name}:replay",
                        "tarayıcının payload'ı orijinal sinyali yeniden üretiyor ama bağımsız "
                        f"kanıt alınamadı (alışılmadık bağlam) — şiddet korunur; {res.evidence}",
                        s.poc)
        except BudgetExceeded:
            return VerificationResult(Verdict.INCONCLUSIVE, res.method,
                                      "çürütme için yeniden oynatma bütçesi yetmedi")
        return res

    @staticmethod
    def _apply(f: Dict[str, Any], av: Dict[str, Any]) -> None:
        f["active_verification"] = dict(av)
        verdict = av["verdict"]
        if verdict == Verdict.CONFIRMED.value:
            f["verified"] = True
            f["confidence"] = "high"
            f["verification_method"] = f"active:{av['method']}"
            if av.get("poc"):
                f["poc_curl"] = av["poc"]
            orig = f.pop("original_severity", None)   # kanıt standardı düşürmüşse geri al
            if orig is not None:
                f["severity"] = orig
            for k in ("severity_locked", "needs_manual_verification", "verification_note"):
                f.pop(k, None)
        elif verdict == Verdict.REFUTED.value:
            sev = str(f.get("severity") or "")
            if sev in _SEV_DOWN and not f.get("severity_locked"):
                f.setdefault("original_severity", sev)
                f["severity"] = _SEV_DOWN[sev]
                f["severity_locked"] = True
            f["verified"] = False
            f["confidence"] = "low"
            f["needs_manual_verification"] = True
            f["verification_note"] = ("Aktif yeniden doğrulama bulguyu üretemedi: "
                                      f"{av.get('evidence', '')} — manuel doğrulama gerekli.")


def run_active_verification(findings: List[Dict[str, Any]], session: Any, target: str,
                            forms: Iterable[Dict[str, Any]], cfg: Optional[Dict[str, Any]] = None,
                            deadline: Optional[float] = None) -> Dict[str, int]:
    """Faz giriş noktası. ``offensive.active_verification.*`` config'ini okur (faz
    bayrağıyla aynı anahtar); kapalıysa no-op."""
    ac = (((cfg or {}).get("offensive") or {}).get("active_verification") or {}) if isinstance(cfg, dict) else {}
    if ac.get("enabled", True) is False or session is None or not target:
        return {}
    engine = ActiveVerificationEngine(
        session, target, forms,
        budget_seconds=float(ac.get("budget_seconds", 180) or 180),
        max_findings=int(ac.get("max_findings", 40) or 40),
        per_finding_requests=int(ac.get("per_finding_requests", 40) or 40),
        use_browser=bool(ac.get("browser", True)),
        deadline=deadline,
    )
    return engine.run(findings)


__all__ = [
    "Verdict", "VerificationResult", "InjectionPoint", "InjectionPointResolver",
    "Requester", "Verifier", "SQLiVerifier", "XSSVerifier", "CommandInjectionVerifier",
    "SSTIVerifier", "LFIVerifier", "OpenRedirectVerifier", "ActiveVerificationEngine",
    "run_active_verification",
]
