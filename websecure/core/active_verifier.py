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
    (XSS), yönlendirme hedefi (open redirect), rastgele kötü kökenin ACAO'da
    yansıması (CORS), rastgele ADLI başlığın yanıtta ayrı başlık olması (CRLF),
    dosya/meta-veri imzası + olmayan kaynak kontrolü (SSRF bant-içi, XXE), JSON'da
    yürütülmüş sorgu sonucu (GraphQL), yüklenen dosyanın kaynak değil ÇIKTI sunması
    (dosya yükleme).

Bilerek doğrulanmayanlar: JWT (bulgu belirteci taşımaz — gizlilik), IDOR (iki ayrı
hesap gerekir), HTTP smuggling ve race (yeniden denemesi başka kullanıcıları ya da
veriyi etkileyebilir), OAST/kör türler (``oast`` doğrulaması kendi kanıtıdır).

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
import html
import json
import logging
import random
import re
import shlex
import string
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

_logger = logging.getLogger(__name__)

_SEV_DOWN = {"Critical": "High", "High": "Medium", "Medium": "Low"}
_SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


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
        fm = str(finding.get("method") or "").upper()
        if fm in ("POST", "PUT", "PATCH"):   # bulgu metodu kaydetmiş: gövde alanı (tahmin)
            return InjectionPoint(_strip_query(url), fm, "body", param, {}, _benign("", param),
                                  guessed=True)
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

    @staticmethod
    def _flatten(data: Dict[str, Any]) -> Dict[str, Any]:
        """Sözlük değerleri (NoSQL operatörü) form/query'de köşeli-parantez
        gösterimine açılır: ``{"u": {"$ne": "x"}}`` → ``u[$ne]=x`` (Express qs / PHP)."""
        out: Dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, dict):
                out.update({f"{k}[{op}]": ov for op, ov in v.items()})
            else:
                out[k] = v
        return out

    def fetch(self, url: str, follow_redirects: bool = False) -> Optional[Sent]:
        """Kaynağın kendisini (dosya/sayfa) parametresiz yeniden çek."""
        self._guard(url)
        r = self._call("GET", url, follow_redirects=follow_redirects)
        if r is None:
            return None
        return self._wrap("resource", r, f"curl -sk -D - {shlex.quote(url)}")

    def request(self, method: str, url: str, *, headers: Optional[Dict[str, str]] = None,
                data: Any = None, json_body: Any = None, follow_redirects: bool = False,
                variant: str = "raw", session: Any = None) -> Optional[Sent]:
        """Tek ham istek: özel başlık (Origin, Content-Type) ya da ham gövde (XML,
        GraphQL). Bütçe + kapsam koruması ``send``/``fetch`` ile aynı; ``session``
        verilirse (kimliksiz oturum) o kullanılır."""
        self._guard(url)
        kw: Dict[str, Any] = {}
        if headers:
            kw["headers"] = headers
        if data is not None:
            kw["data"] = data
        if json_body is not None:
            kw["json"] = json_body
        r = self._call(method, url, follow_redirects=follow_redirects, session=session, **kw)
        if r is None:
            return None
        return self._wrap(variant, r, _curl(method, url, headers, data, json_body))

    def send(self, point: InjectionPoint, value: Any,
             follow_redirects: bool = True) -> List[Sent]:
        data: Dict[str, Any] = dict(point.params)
        data[point.param] = value
        out: List[Sent] = []
        if point.location == "query":
            self._guard(point.url)
            full = f"{point.url}?{urlencode(self._flatten(data))}"
            r = self._call("GET", full, follow_redirects=follow_redirects)
            if r is not None:
                out.append(self._wrap("query", r, f"curl -sk {shlex.quote(full)}"))
            return out
        for variant in point.variants:
            self._guard(point.url)
            kw = {"data": self._flatten(data)} if variant == "form" else {"json": data}
            r = self._call(point.method, point.url, follow_redirects=follow_redirects, **kw)
            if r is None:
                continue
            body = urlencode(self._flatten(data)) if variant == "form" else _json_dumps(data)
            ctype = ("application/x-www-form-urlencoded" if variant == "form"
                     else "application/json")
            poc = (f"curl -sk -X {point.method} {shlex.quote(point.url)} "
                   f"-H {shlex.quote('Content-Type: ' + ctype)} --data {shlex.quote(body)}")
            out.append(self._wrap(variant, r, poc))
        return out

    def _call(self, method: str, url: str, follow_redirects: bool,
              session: Any = None, **kw: Any) -> Any:
        try:
            return (session or self.session).request(method, url, timeout=self.TIMEOUT,
                                                     allow_redirects=follow_redirects, **kw)
        except Exception as exc:  # noqa: BLE001 — ağ hatası doğrulamayı düşürmez
            _logger.debug("[ActiveVerify] %s %s failed: %r", method, url, exc)
            return None

    @staticmethod
    def _wrap(variant: str, r: Any, poc: str) -> Sent:
        try:
            text = r.text or ""
        except Exception as _swallowed:  # noqa: BLE001
            _logger.debug("%s yutuldu: %r", "core.active_verifier._wrap", _swallowed)
            text = ""
        try:
            headers = {str(k).lower(): str(v) for k, v in (r.headers or {}).items()}
        except Exception as _swallowed:  # noqa: BLE001
            _logger.debug("%s yutuldu: %r", "core.active_verifier._wrap", _swallowed)
            headers = {}
        return Sent(variant, int(getattr(r, "status_code", 0) or 0), text, headers, poc)


def _json_dumps(d: Any) -> str:
    return json.dumps(d, ensure_ascii=False)


def _curl(method: str, url: str, headers: Optional[Dict[str, str]] = None,
          data: Any = None, json_body: Any = None) -> str:
    """Ham isteğin elle tekrarlanabilir curl karşılığı (rapor PoC'si)."""
    parts = ["curl", "-sk", "-D", "-"]
    if method != "GET":
        parts += ["-X", method]
    parts.append(shlex.quote(url))
    hdrs = dict(headers or {})
    if json_body is not None:
        hdrs.setdefault("Content-Type", "application/json")
    parts += ["-H " + shlex.quote(f"{k}: {v}") for k, v in hdrs.items() if v is not None]
    if json_body is not None:
        body = _json_dumps(json_body)
    elif isinstance(data, bytes):
        body = data.decode("utf-8", "replace")
    elif isinstance(data, dict):
        body = urlencode(data)
    else:
        body = "" if data is None else str(data)
    if body:
        parts += ["--data-binary", shlex.quote(body)]
    return " ".join(parts)


def _token(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _by_variant(sent: List[Sent]) -> Dict[str, Sent]:
    return {s.variant: s for s in sent}


def _is_blind(finding: Dict[str, Any]) -> bool:
    blob = " ".join(str(finding.get(k) or "") for k in
                    ("type", "vuln_type", "technique", "detection_method", "evidence")).lower()
    return any(k in blob for k in ("time", "blind", "oob", "oast", "sleep", "delay", "callback"))


def _norm_resp(s: Sent, *injected: str) -> str:
    """Karşılaştırma için yanıt özü: durum + gövde, enjekte edilen metinler çıkarılmış
    (yansıma farkı doğru/yanlış farkı sanılmasın)."""
    t = s.text or ""
    for v in injected:
        if v:
            for form in (v, urlencode({"": v})[1:], html.escape(v, quote=True),
                         html.escape(v, quote=False)):
                t = t.replace(form, "")
    return f"{s.status}|{t[:6000]}"


def _similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio()


def _stable_differential(req: Requester, t_point: InjectionPoint, t_val: Any,
                         f_point: InjectionPoint, f_val: Any,
                         strip: Tuple[str, ...] = ()) -> Optional[Tuple[str, Sent, float]]:
    """Doğru ve yanlış ikiz farklı yanıt veriyor VE her ikisi iki turda kararlı mı?
    Kararlılık turu rastgele/dinamik sayfanın 'fark' sanılmasını eler.
    Döner: (varyant, doğru-ikiz yanıtı, benzerlik) ya da None."""
    st = tuple(x for x in ((t_val if isinstance(t_val, str) else ""), *strip) if x)
    sf = tuple(x for x in ((f_val if isinstance(f_val, str) else ""), *strip) if x)
    t1, f1 = _by_variant(req.send(t_point, t_val)), _by_variant(req.send(f_point, f_val))
    for v in t1:
        if v not in f1:
            continue
        tn, fn = _norm_resp(t1[v], *st), _norm_resp(f1[v], *sf)
        sim = _similarity(tn, fn)
        if sim > 0.95:
            continue
        t2, f2 = _by_variant(req.send(t_point, t_val)), _by_variant(req.send(f_point, f_val))
        if v not in t2 or v not in f2:
            continue
        if (_similarity(tn, _norm_resp(t2[v], *st)) > 0.98
                and _similarity(fn, _norm_resp(f2[v], *sf)) > 0.98):
            return v, t1[v], sim
    return None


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

    def locate(self, finding: Dict[str, Any], resolver: "InjectionPointResolver",
               target: str) -> Optional[InjectionPoint]:
        """Bulgunun yeniden oynatılacağı nokta. Enjeksiyon türleri parametre ister."""
        return resolver.resolve(finding)


class _ResourceVerifier(Verifier):
    """Parametresiz bulgular (dosya ifşası, başlık eksikliği): nokta = kaynağın
    kendisi. ``param`` alanı konuyu taşır (aynı URL'deki farklı başlıklar ayrı
    doğrulanır, önbellekte birbirinin hükmünü almaz)."""

    def _subject(self, finding: Dict[str, Any]) -> str:
        return self.name

    def locate(self, finding: Dict[str, Any], resolver: "InjectionPointResolver",
               target: str) -> Optional[InjectionPoint]:
        url = str(finding.get("url") or finding.get("endpoint") or target or "").split("#", 1)[0]
        if not url.startswith(("http://", "https://")):
            return None
        return InjectionPoint(url, "GET", "resource", self._subject(finding), variants=())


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


_FILE_SIGS = (re.compile(r"root:[x*!]?:0:0:"),
              re.compile(r"\[(fonts|extensions|mci extensions)\]", re.I))


def _file_sig(text: str) -> Optional[str]:
    """/etc/passwd ya da win.ini içerik imzası (LFI, SSRF file://, XXE ortak kanıtı)."""
    for sig in _FILE_SIGS:
        m = sig.search(text or "")
        if m:
            return m.group(0)
    return None


class LFIVerifier(Verifier):
    name = "lfi"

    def handles(self, vtype: str) -> bool:
        return any(k in vtype for k in ("lfi", "traversal", "file inclusion", "path traversal"))

    @staticmethod
    def _variants(target: str) -> List[str]:
        return ["../" * 8 + target, "/" + target, "....//" * 8 + target,
                "%2e%2e%2f" * 8 + target, "..%252f" * 8 + target]

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        return bool(self._hit(s.text)) and (base is None or not self._hit(base.text))

    @staticmethod
    def _hit(text: str) -> Optional[str]:
        return _file_sig(text)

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
        except Exception as _swallowed:  # noqa: BLE001
            _logger.debug("%s yutuldu: %r", "core.active_verifier._errors", _swallowed)
            return set()

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        return bool(self._errors(s.text) - self._errors(base.text if base else ""))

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
            hit = _stable_differential(req, point, t_pl, point, f_pl)
            if hit:
                v, sent, sim = hit
                return VerificationResult(
                    Verdict.CONFIRMED, "sqli:boolean_differential",
                    f"doğru koşul ({t_pl}) ≠ yanlış koşul ({f_pl}), iki turda kararlı ({v}); "
                    f"benzerlik={sim:.2f}", sent.poc)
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


_NOSQL_ERROR = re.compile(
    r"MongoServerError|MongoError|unknown (?:top level )?operator|BadValue|CastError|"
    r"\$where|BSON(?:Error|TypeError)|Cannot apply \$|mongo(?:ose|db)[^\n]{0,40}error", re.I)


class NoSQLiVerifier(Verifier):
    """Kanıt: operatör ikizleri. ``{"$ne": R}`` (her şeyle eşleşir) ile ``{"$eq": R}``
    (hiçbir şeyle) yalnız OPERATÖR ADIYLA ayrılır; uygulama değeri düz metin sayıyorsa
    ikisi aynı yanıtı verir. Farklı + iki turda kararlıysa operatör sorguya ulaşmıştır.
    Giriş formları için diğer alanlara da aynı operatör (kimlik doğrulama atlatma
    biçimi) denenir. JSON gövde ve köşeli-parantez (``u[$ne]=``) gösterimi."""
    name = "nosqli"

    def handles(self, vtype: str) -> bool:
        return "nosql" in vtype or "mongo" in vtype

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        if base is None:
            return False
        if base.status >= 300 and 200 <= s.status < 300:      # ör. 401 → 200 atlatma
            return True
        # Aynı durum: içerik belirgin değişmeli (yansıma silinmiş; taban değerin kendi
        # yansıması küçük sayfalarda farkı şişirmesin diye eşik düşük).
        pl = str(finding.get("payload") or "")
        return base.status == s.status and _similarity(
            _norm_resp(base), _norm_resp(s, pl)) < 0.75

    @staticmethod
    def _all_fields(point: InjectionPoint, op: Any) -> InjectionPoint:
        return replace(point, params={k: op for k in point.params})

    def _operator_error(self, point: InjectionPoint, base: Dict[str, Sent],
                        req: Requester) -> Optional[VerificationResult]:
        for s in req.send(point, {"$wsvbadop": 1}):
            m = _NOSQL_ERROR.search(s.text or "")
            b = base.get(s.variant)
            if m and (b is None or not _NOSQL_ERROR.search(b.text or "")):
                return VerificationResult(
                    Verdict.CONFIRMED, "nosqli:operator_error",
                    f"geçersiz operatör $wsvbadop sorgu motoru hatası üretti: '{m.group(0)}' "
                    f"({s.variant})", s.poc)
        return None

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        base = _by_variant(req.send(point, point.base_value))
        if not base:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        r = f"wsv{_token()}"
        pairs: List[Tuple[Any, Any, str]] = [
            ({"$ne": r}, {"$eq": r}, "$ne/$eq"),
            ({"$regex": ".*"}, {"$regex": f"^{r}$"}, "$regex"),
            ({"$gt": ""}, {"$lt": ""}, "$gt/$lt"),
        ]
        for t_op, f_op, label in pairs:
            shapes = [(point, point, "alan")]
            if point.params:
                shapes.append((self._all_fields(point, t_op), self._all_fields(point, f_op),
                               "tüm alanlar"))
            for t_pt, f_pt, scope in shapes:
                hit = _stable_differential(req, t_pt, t_op, f_pt, f_op, strip=(r,))
                if hit:
                    v, sent, sim = hit
                    return VerificationResult(
                        Verdict.CONFIRMED, "nosqli:operator_differential",
                        f"{label} operatör ikizleri farklı yanıt, iki turda kararlı "
                        f"({v}, {scope}); benzerlik={sim:.2f}", sent.poc)
        b = point.base_value
        hit = _stable_differential(req, point, f"{b}' || '1'=='1", point, f"{b}' || '1'=='2")
        if hit:
            v, sent, sim = hit
            return VerificationResult(Verdict.CONFIRMED, "nosqli:where_js_differential",
                                      f"$where JS doğru/yanlış koşul farkı ({v}); "
                                      f"benzerlik={sim:.2f}", sent.poc)
        res = self._operator_error(point, base, req)
        if res:
            return res
        if _is_blind(finding):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      "zaman/kör tabanlı — operatör farkı gözlenmiyor")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "operatör ikizleri (ne/eq, regex, gt/lt, $where) hiçbir "
                                  "gövde biçiminde fark üretmedi")


# --- Parametresiz bulgular: dosya ifşası, çerçeveleme, güvenlik başlıkları ----------

_SECRET_KEY_LINE = re.compile(
    r"""(?im)^\s*(?:export\s+)?["']?([A-Z0-9_.\-]*(?:SECRET|PASSW(?:OR)?D|PWD|TOKEN|API[_-]?KEY|"""
    r"""ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|CLIENT[_-]?SECRET)[A-Z0-9_.\-]*)["']?\s*[=:]\s*"""
    r"""["']?([^\s"'#,]{4,})""")
_PLACEHOLDER = {"changeme", "password", "secret", "xxx", "xxxx", "null", "none", "true",
                "false", "todo", "example", "your_key_here"}


def _secret_keys(text: str) -> List[str]:
    """Gövdedeki sır taşıyan anahtar ADLARI (değerler asla raporlanmaz)."""
    keys: List[str] = []
    for m in _SECRET_KEY_LINE.finditer(text or ""):
        val = m.group(2)
        if val.lower() in _PLACEHOLDER or val[0] in "$<{%":
            continue
        if m.group(1) not in keys:
            keys.append(m.group(1))
    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", text or ""):
        keys.append("PRIVATE KEY bloğu")
    return keys[:8]


def _control_path(url: str, tok: str) -> str:
    """Aynı dizinde, aynı uzantılı, OLMAYAN bir dosya (catch-all kontrolü)."""
    p = urlparse(url)
    head, _, name = p.path.rpartition("/")
    dot = name.rfind(".")
    ext = name[dot:] if dot > 0 else (name if name.startswith(".") else "")
    return urlunparse((p.scheme, p.netloc, f"{head}/wsv{tok}{ext}", "", "", ""))


class SensitiveFileVerifier(_ResourceVerifier):
    """Kanıt: dosya YENİDEN çekilir (yönlendirme izlenmez) + aynı uzantılı olmayan
    kardeş dosya kontrolü (catch-all/soft-404 aynı gövdeyi döndürür) + dosya türü
    içerik imzası + sır anahtarları (yalnız adlar)."""
    name = "sensitive_file"

    def handles(self, vtype: str) -> bool:
        return ("sensitive file" in vtype or "file exposure" in vtype
                or ("exposed" in vtype and "file" in vtype))

    @staticmethod
    def _checks() -> Tuple[Any, Any]:
        try:
            from websecure.scanners.passive_recon import (file_content_signature,
                                                          looks_like_html_shell)
            return file_content_signature, looks_like_html_shell
        except Exception as _swallowed:  # noqa: BLE001 — imza tablosu yoksa yalnız kontrol+sır kanıtı
            _logger.debug("%s yutuldu: %r", "core.active_verifier._checks", _swallowed)
            return (lambda f, c: None), (lambda c, ct: "<html" in (c or "")[:2048].lower())

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        s = req.fetch(point.url)
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        if s.status in (404, 410) or 300 <= s.status < 400:
            where = s.headers.get("location", "")
            return VerificationResult(Verdict.REFUTED, self.name,
                                      f"dosya artık sunulmuyor (HTTP {s.status}"
                                      + (f" → {where}" if where else "") + ")")
        if s.status != 200:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      f"HTTP {s.status} (engel/yetki/sunucu hatası)")
        body = s.text or ""
        if not body.strip():
            return VerificationResult(Verdict.REFUTED, self.name, "dosya boş döndü")
        ctl = req.fetch(_control_path(point.url, _token()))
        if (ctl is not None and ctl.status == 200
                and _similarity(body[:4000], (ctl.text or "")[:4000]) >= 0.90):
            return VerificationResult(Verdict.REFUTED, self.name,
                                      "olmayan kardeş dosya da aynı içeriği döndürüyor (catch-all/soft-404)")
        signature, html_shell = self._checks()
        fname = urlparse(point.url).path.lower()
        sig = signature(fname, body)
        if sig is False:
            return VerificationResult(Verdict.REFUTED, self.name,
                                      "içerik dosya türünün imzasına uymuyor")
        is_html_file = fname.endswith((".html", ".htm", ".php", ".asp", ".aspx", ".jsp"))
        if sig is None and not is_html_file and html_shell(body, s.headers.get("content-type", "")):
            return VerificationResult(Verdict.REFUTED, self.name,
                                      "dosya yerine HTML sayfası döndü (app-shell/soft-404)")
        keys = _secret_keys(body)
        secrets = f"; sır anahtarları: {', '.join(keys)}" if keys else ""
        if sig or keys:
            return VerificationResult(
                Verdict.CONFIRMED, "file:content_signature" if sig else "file:secret_content",
                f"HTTP 200, {len(body)} bayt, dosya türü imzası "
                f"{'tuttu' if sig else 'yok'}; olmayan kardeş dosya farklı{secrets}", s.poc)
        return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                  "dosya sunuluyor ve benzersiz, ama içerik türü imzalanamıyor "
                                  "ve sır anahtarı yok — hassasiyet elle değerlendirilmeli", s.poc)


def _frame_protection(headers: Dict[str, str]) -> str:
    """Çerçevelemeyi gerçekten engelleyen başlık (yoksa ""). CSP frame-ancestors
    varsa modern tarayıcılar XFO'yu yok sayar; ``*`` ya da yalnız şema kaynağı korumaz."""
    csp = headers.get("content-security-policy", "").lower()
    fa = [v.split() for v in re.findall(r"frame-ancestors\s+([^;,]*)", csp)]
    fa = [v for v in fa if v]
    if fa:
        for toks in fa:
            if "*" not in toks and not set(toks) <= {"http:", "https:", "data:", "blob:"}:
                return "CSP frame-ancestors " + " ".join(toks)
        return ""
    xfo = headers.get("x-frame-options", "").split(",")[0].strip().lower()
    return f"X-Frame-Options: {xfo.upper()}" if xfo in ("deny", "sameorigin") else ""


class ClickjackingVerifier(_ResourceVerifier):
    """Kanıt: sayfa yeniden çekilir; HTML ise ve geçerli koruma yoksa GERÇEK
    tarayıcıda iframe'e yüklenir (Chromium engelliyse çerçeve hata sayfasına düşer)."""
    name = "clickjacking"

    def __init__(self, browser: Optional["_BrowserProbe"] = None):
        self.browser = browser

    def handles(self, vtype: str) -> bool:
        return ("clickjacking" in vtype or "x-frame-options" in vtype or " xfo" in vtype
                or "frame-ancestors" in vtype)

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        s = req.fetch(point.url, follow_redirects=True)
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        if not 200 <= s.status < 300:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, f"sayfa HTTP {s.status}")
        ct = s.headers.get("content-type", "").lower()
        if ct and "html" not in ct:
            return VerificationResult(Verdict.REFUTED, self.name,
                                      f"yanıt HTML değil ({ct.split(';')[0]}) — çerçeveleme saldırısı anlamsız")
        prot = _frame_protection(s.headers)
        if prot:
            return VerificationResult(Verdict.REFUTED, self.name, f"çerçeveleme engelli: {prot}")
        framed = self.browser.framed(point.url, req) if self.browser is not None else None
        if framed is True:
            return VerificationResult(Verdict.CONFIRMED, "clickjacking:browser_framed",
                                      "gerçek tarayıcıda yabancı sayfanın iframe'ine yüklendi; "
                                      "XFO ve CSP frame-ancestors yok", s.poc)
        if framed is False:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      "başlıklar korumasız ama tarayıcı çerçeveyi yüklemedi "
                                      "(frame-buster/ağ) — elle doğrulanmalı", s.poc)
        return VerificationResult(Verdict.CONFIRMED, "clickjacking:header_analysis",
                                  "yeniden çekilen HTML yanıtta XFO (DENY/SAMEORIGIN) ve kısıtlayıcı "
                                  "CSP frame-ancestors yok", s.poc)


_HEADER_RULES: Tuple[Tuple[Tuple[str, ...], str, Any], ...] = (
    (("hsts", "strict-transport-security"), "strict-transport-security",
     lambda v: bool(re.search(r"max-age\s*=\s*\"?[1-9]", v, re.I))),
    (("x-content-type-options", "xxo", "nosniff"), "x-content-type-options",
     lambda v: v.strip().lower().startswith("nosniff")),
    (("referrer-policy",), "referrer-policy",
     lambda v: bool(v.strip()) and "unsafe-url" not in v.lower()),
    (("permissions-policy",), "permissions-policy", lambda v: bool(v.strip())),
    (("content-security-policy", "csp"), "content-security-policy", lambda v: bool(v.strip())),
)


class SecurityHeaderVerifier(_ResourceVerifier):
    """Eksik/zayıf güvenlik başlığı: sayfa yeniden çekilir, başlık gerçekten yok/zayıf
    mı bakılır (aynı URL'deki farklı başlıklar ayrı doğrulanır)."""
    name = "security_header"

    @staticmethod
    def _rule(vtype: str) -> Optional[Tuple[Tuple[str, ...], str, Any]]:
        if not any(k in vtype for k in ("missing", "eksik", "weak", "zayıf", "not set", "invalid")):
            return None
        return next((r for r in _HEADER_RULES if any(t in vtype for t in r[0])), None)

    def handles(self, vtype: str) -> bool:
        return self._rule(vtype) is not None

    def _subject(self, finding: Dict[str, Any]) -> str:
        rule = self._rule(_vtype(finding))
        return rule[1] if rule else self.name

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        rule = next((r for r in _HEADER_RULES if r[1] == point.param), None)
        if rule is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "başlık türü tanınmadı")
        header, valid = rule[1], rule[2]
        if header == "strict-transport-security" and not point.url.startswith("https://"):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      "HSTS yalnız HTTPS yanıtında anlamlı (uç HTTP)")
        s = req.fetch(point.url, follow_redirects=True)
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        if s.status >= 500:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, f"sayfa HTTP {s.status}")
        value = s.headers.get(header, "")
        if value and valid(value):
            return VerificationResult(Verdict.REFUTED, self.name,
                                      f"başlık mevcut ve geçerli: {header}: {value[:120]}")
        state = f"zayıf değer '{value[:120]}'" if value else "yok"
        return VerificationResult(Verdict.CONFIRMED, "header:refetch",
                                  f"yeniden çekilen yanıtta {header} {state} (HTTP {s.status})", s.poc)


# --- Başlık / protokol türleri: CORS, CRLF, SSRF, XXE, GraphQL, dosya yükleme -------

def _evidence_dict(finding: Dict[str, Any]) -> Dict[str, Any]:
    ev = finding.get("evidence")
    return ev if isinstance(ev, dict) else {}


# Engel/hız sınırı/sunucu hatası: yanıt açığın yokluğunu göstermez → çürütme yapılmaz.
_UNRELIABLE = frozenset({401, 403, 407, 429})


def _unreliable(s: Sent) -> bool:
    return s.status in _UNRELIABLE or s.status >= 500 or s.status == 0


class CORSVerifier(_ResourceVerifier):
    """Kanıt: uç, tarayıcının HİÇ kullanmadığı rastgele bir kötü köken (ya da ``null``
    / hedefin sahte alt alanı / sonek hilesi) ile yeniden istenir; ACAO o kökeni aynen
    geri veriyorsa açık gerçektir. Bulgu kimlikli okuma (credentials/ATO) iddia ediyorsa
    ``Access-Control-Allow-Credentials: true`` da aranır — yoksa iddia çürür."""
    name = "cors"
    _CREDS = re.compile(r"credential|\bato\b")

    def handles(self, vtype: str) -> bool:
        return "cors" in vtype and "chain" not in vtype and "xss" not in vtype

    def _subject(self, finding: Dict[str, Any]) -> str:
        vt = _vtype(finding)
        if "preflight" in vt:
            return "preflight"
        if "null" in vt:
            return "null"
        if "subdomain" in vt or "suffix" in vt:
            return "subdomain"
        return "wildcard" if "wildcard" in vt else "reflect"

    @staticmethod
    def _origins(mode: str, host: str, tok: str) -> List[str]:
        if mode == "null":
            return ["null"]
        if mode == "subdomain":       # sahte alt alan + saldırganın alabileceği sonek/önek
            return [f"https://wsv{tok}.{host}", f"https://{host}.wsv{tok}.example.com",
                    f"https://wsv{tok}{host}"]
        return [f"https://wsv{tok}.example.com"]

    @staticmethod
    def _acl(s: Sent) -> Tuple[str, bool]:
        acao = s.headers.get("access-control-allow-origin", "").strip()
        acac = s.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        return acao, acac

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        mode = point.param
        tok = _token()
        claims_creds = bool(self._CREDS.search(_vtype(finding)))
        if mode == "preflight":
            return self._preflight(point, req, tok)
        last: Optional[Sent] = None
        for origin in self._origins(mode, (urlparse(point.url).hostname or "").lower(), tok):
            s = req.request("GET", point.url, headers={"Origin": origin}, variant="cors")
            if s is None:
                continue
            last = s
            acao, acac = self._acl(s)
            if mode == "wildcard" and acao == "*":
                return VerificationResult(
                    Verdict.CONFIRMED, "cors:wildcard",
                    f"rastgele köken {origin} için ACAO: *"
                    + ("; ACAC: true (tarayıcı * ile kimlikli okumaya izin vermez)" if acac else ""),
                    s.poc)
            if acao.lower() != origin.lower():
                continue
            if claims_creds and not acac:
                return VerificationResult(
                    Verdict.REFUTED, self.name,
                    f"köken {origin} yansıyor ama Access-Control-Allow-Credentials: true yok — "
                    "kimlikli yanıt okunamaz, etki iddia edilenden düşük", s.poc)
            return VerificationResult(
                Verdict.CONFIRMED, f"cors:{mode}_reflected",
                f"Origin: {origin} → ACAO: {acao}" + ("; ACAC: true" if acac else "")
                + f" (HTTP {s.status})", s.poc)
        if last is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        if _unreliable(last):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      f"HTTP {last.status} (engel/yetki/sunucu hatası)")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "rastgele kötü köken(ler) ACAO başlığında kabul edilmedi "
                                  f"(ACAO: {self._acl(last)[0] or 'yok'})")

    def _preflight(self, point: InjectionPoint, req: Requester, tok: str) -> VerificationResult:
        origin = f"https://wsv{tok}.example.com"
        s = req.request("OPTIONS", point.url, variant="cors-preflight", headers={
            "Origin": origin, "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization"})
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        acao, acac = self._acl(s)
        acah = s.headers.get("access-control-allow-headers", "").lower()
        origin_ok = acao.lower() == origin or (acao == "*" and not acac)
        if origin_ok and ("authorization" in acah or acah.strip() == "*"):
            return VerificationResult(
                Verdict.CONFIRMED, "cors:preflight",
                f"ön-uçuş: Origin {origin} → ACAO: {acao}, ACAH: {acah[:80]}"
                + ("; ACAC: true" if acac else ""), s.poc)
        if _unreliable(s):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, f"ön-uçuş HTTP {s.status}")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "ön-uçuş rastgele kökene Authorization başlığıyla izin vermedi "
                                  f"(ACAO: {acao or 'yok'}, ACAH: {acah[:80] or 'yok'})")


class CRLFVerifier(Verifier):
    """Kanıt: RASTGELE adlı bir başlık (``X-Wsv-<tok>``) satır sonuyla enjekte edilir;
    yanıtta o AD ayrı bir başlık olarak belirirse yanıt gerçekten bölünmüştür. Değerin
    başka bir başlığın (Location) İÇİNDE yansıması kanıt sayılmaz."""
    name = "crlf"
    _SEQS = ("\r\n", "\n", "\r", "%0d%0a", "\u560d\u560a")

    def handles(self, vtype: str) -> bool:
        return (("crlf" in vtype or "response splitting" in vtype)
                and not any(k in vtype for k in ("smtp", "email", "log poisoning")))

    def locate(self, finding: Dict[str, Any], resolver: "InjectionPointResolver",
               target: str) -> Optional[InjectionPoint]:
        ev = _evidence_dict(finding)
        url = str(finding.get("url") or "")
        hdr = str(ev.get("injected_header") or ev.get("header") or "")
        if hdr and url.startswith(("http://", "https://")):
            return InjectionPoint(url, "GET", "header", hdr, variants=())
        param = str(ev.get("param") or "")
        if param and not (finding.get("param") or finding.get("parameter")):
            finding = dict(finding, param=param)
        return resolver.resolve(finding)

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        seen = str(_evidence_dict(finding).get("seq") or "")
        name, val = f"X-Wsv-{_token(6)}", _token(10)
        reached = False
        for seq in dict.fromkeys(([seen] if seen else []) + list(self._SEQS)):
            line = f"{seq}{name}: {val}"
            if point.location == "header":
                one = req.request("GET", point.url, headers={point.param: f"https://example.com/{line}"},
                                  variant="header")
                sent = [one] if one is not None else []
            else:
                sent = req.send(point, f"{point.base_value}{line}", follow_redirects=False)
            for s in sent:
                reached = True
                if name.lower() in s.headers:
                    return VerificationResult(
                        Verdict.CONFIRMED, "crlf:injected_header",
                        f"enjekte edilen '{name}: {val}' yanıtta AYRI başlık olarak döndü "
                        f"({s.variant}, HTTP {s.status}); dizi: {seq!r}", s.poc)
        if not reached:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  "hiçbir satır sonu dizisi yanıtta yeni bir başlık oluşturmadı")


_META_SIG = re.compile(r"\b(?:ami-id|instance-id|local-ipv4|security-credentials|droplet_id|"
                       r"instance-type)\b")


class SSRFVerifier(Verifier):
    """Kanıt (yalnız bant-içi): sunucu verilen adresi KENDİSİ çekip içeriği yanıta koyar —
    ``file://`` → /etc/passwd (win.ini) imzası, bulut meta-veri adresi → meta-veri
    anahtarları; olmayan kaynak kontrolü statik içeriği eler. Port/zaman/kör bulgular
    yanıtta içerik taşımadığından çürütülmez (INCONCLUSIVE)."""
    name = "ssrf"
    _FILE = ("file:///etc/passwd", "file:///c:/windows/win.ini")
    _META = ("http://169.254.169.254/latest/meta-data/", "http://169.254.169.254/metadata/v1/")

    def handles(self, vtype: str) -> bool:
        return "ssrf" in vtype and not any(
            k in vtype for k in ("oast", "callback", "dns", "redirect", "jwt", "oauth", "esi ",
                                 "→", "->", "risk", "ssrf/xxe"))

    @staticmethod
    def _hit(text: str) -> Optional[str]:
        sig = _file_sig(text)
        if sig:
            return sig
        m = _META_SIG.search(text or "")
        return m.group(0) if m else None

    def replay_signal(self, finding: Dict[str, Any], base: Optional[Sent], s: Sent) -> bool:
        return bool(self._hit(s.text)) and (base is None or not self._hit(base.text))

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        vt = _vtype(finding)
        base = _by_variant(req.send(point, point.base_value))
        if not base:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        if "metadata" in vt:
            payloads: Tuple[str, ...] = self._META
        elif "file" in vt or "scheme" in vt:
            payloads = self._FILE
        else:
            payloads = self._FILE + self._META
        tok = _token()
        for payload in payloads:
            for s in req.send(point, payload):
                sig = self._hit(s.text)
                b = base.get(s.variant)
                if not sig or (b is not None and self._hit(b.text)):
                    continue
                ctl = (f"file:///etc/wsnx_{tok}" if payload.startswith("file:")
                       else f"http://wsv{tok}.invalid/latest/meta-data/")
                if any(self._hit(c.text) for c in req.send(point, ctl) if c.variant == s.variant):
                    return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                              "imza olmayan kaynakta da görünüyor (statik içerik)")
                kind = "file_read" if payload.startswith("file:") else "cloud_metadata"
                return VerificationResult(
                    Verdict.CONFIRMED, f"ssrf:{kind}",
                    f"sunucu {payload} içeriğini yanıta koydu: imza '{sig}' ({s.variant}); "
                    "olmayan kaynak kontrolü temiz", s.poc)
        in_band = any(k in vt for k in ("metadata", "scheme", "file://"))
        if in_band and not _is_blind(finding):
            return VerificationResult(Verdict.REFUTED, self.name,
                                      "sunucu ne dosya ne bulut meta-veri içeriğini yanıta koydu")
        return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                  "port/zaman/kör tabanlı SSRF — yanıtta içerik yok, bant-içi "
                                  "kanıt alınamaz")


class XXEVerifier(_ResourceVerifier):
    """Kanıt: uca dış varlıklı XML gönderilir; yanıtta /etc/passwd (win.ini) imzası çıkar,
    düz XML'de ve OLMAYAN dosyaya işaret eden varlıkta çıkmazsa ayrıştırıcı dış varlığı
    çözmüştür. Uç başka kök eleman/şema bekleyebilir → kanıt alınamazsa çürütülmez.
    DoS (varlık patlaması), kör/OOB, SVG yükleme ve SAML türleri denenmez."""
    name = "xxe"
    _CTYPES = ("application/xml", "text/xml")

    def handles(self, vtype: str) -> bool:
        return "xxe" in vtype and not any(
            k in vtype for k in ("expansion", "dos risk", "oob", "callback", "blind", "svg", "saml"))

    @staticmethod
    def _doc(system_id: str) -> str:
        return ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY wsv SYSTEM '
                f'"{system_id}">]><root><data>&wsv;</data></root>')

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        tok = _token()

        def post(xml: str, ct: str) -> Optional[Sent]:
            return req.request("POST", point.url, headers={"Content-Type": ct},
                               data=xml.encode("utf-8"), variant=ct)

        reached = False
        for ct in self._CTYPES:
            base = post(f'<?xml version="1.0"?><root><data>wsv{tok}</data></root>', ct)
            if base is None:
                continue
            reached = True
            if _file_sig(base.text):
                continue                                  # imza zaten sayfada: kanıt olamaz
            for path in ("file:///etc/passwd", "file:///c:/windows/win.ini"):
                s = post(self._doc(path), ct)
                sig = _file_sig(s.text) if s is not None else None
                if s is None or not sig:
                    continue
                ctl = post(self._doc(f"file:///etc/wsnx_{tok}"), ct)
                if ctl is not None and _file_sig(ctl.text):
                    return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                              "imza olmayan dosyada da görünüyor (statik içerik)")
                return VerificationResult(
                    Verdict.CONFIRMED, "xxe:file_read",
                    f"dış varlık {path} çözüldü: imza '{sig}' ({ct}); düz XML ve olmayan "
                    "dosya kontrolü temiz", s.poc)
        if not reached:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                  "genel XML yapısıyla dosya içeriği yanıta yansımadı (uç farklı "
                                  "kök eleman/şema bekliyor olabilir) — çürütülmez")


_AUTH_HEADERS = frozenset({"authorization", "cookie", "x-api-key", "x-auth-token",
                           "x-access-token", "proxy-authorization"})


def anonymous_session(session: Any) -> Any:
    """Kimlik bilgisi taşımayan oturum ("kimliksiz erişim" iddiası kimlikle doğrulanmasın).
    Oturum zaten kimliksizse kendisi; değilse çıkış ayarları (proxy/TLS) aynı, kimlik
    başlıkları ve çerezleri OLMAYAN yeni bir requests oturumu. Paylaşılan oturum asla
    değiştirilmez (eşzamanlı fazların kimliği düşmez)."""
    headers = dict(getattr(session, "headers", None) or {})
    jar = getattr(session, "cookies", None)
    try:
        has_cookies = jar is not None and len(jar) > 0
    except TypeError:
        has_cookies = False
    if not (has_cookies or getattr(session, "auth", None) is not None
            or any(str(k).lower() in _AUTH_HEADERS for k in headers)):
        return session
    return fresh_session(session)


def fresh_session(session: Any) -> Any:
    """HER ZAMAN yeni, çerezsiz ve kimliksiz bir requests oturumu (çıkış ayarları —
    proxy/TLS/User-Agent — ``session``'dan). "İki bağımsız ziyaretçi" karşılaştırması
    (sabit CSRF token'ı) ve paylaşılan oturumu kirletmeyen denemeler için."""
    headers = dict(getattr(session, "headers", None) or {})
    import requests
    anon = requests.Session()
    anon.headers.update({k: v for k, v in headers.items() if str(k).lower() not in _AUTH_HEADERS})
    anon.proxies.update(dict(getattr(session, "proxies", None) or {}))
    anon.verify = getattr(session, "verify", True)
    return anon


def _gql_value(s: Optional[Sent], *path: str) -> str:
    """Yürütülmüş GraphQL sonucu: JSON ``data.<path>`` dize değeri ("" = yok). Gövdede
    ``"data"`` / ``__typename`` METNİNİN geçmesi (SPA, hata sayfası) sayılmaz."""
    if s is None or not 200 <= s.status < 300:
        return ""
    try:
        cur: Any = json.loads(s.text or "")
    except ValueError:
        return ""
    if isinstance(cur, list):
        cur = cur[0] if cur else {}
    for key in ("data", *path):
        cur = cur.get(key) if isinstance(cur, dict) else None
    return cur if isinstance(cur, str) else ""


class GraphQLVerifier(_ResourceVerifier):
    """Kanıt: yanıt JSON olarak ayrıştırılır, yürütülmüş sorgu sonucu aranır.
      * introspection (kimliksiz): kimlik taşımayan oturumla ``__schema`` sorgusu —
        yalnız ``__typename`` yanıtlanıyorsa introspection kapalıdır (iddia çürür);
      * CSRF: tarayıcının ön-uçuşsuz gönderebildiği form-encoded / text/plain gövdeyle
        sorgu yürütülüyor mu."""
    name = "graphql"
    _MODES = {"csrf_form": ("application/x-www-form-urlencoded", "query=%7B__typename%7D"),
              "csrf_text": ("text/plain", '{"query":"{ __typename }"}')}

    @staticmethod
    def _mode(vtype: str) -> Optional[str]:
        if "graphql" not in vtype:
            return None
        if "introspection" in vtype:
            return "introspection"
        if "csrf" in vtype:
            return "csrf_text" if "text/plain" in vtype else "csrf_form" if "form" in vtype else None
        return None

    def handles(self, vtype: str) -> bool:
        return self._mode(vtype) is not None

    def _subject(self, finding: Dict[str, Any]) -> str:
        return self._mode(_vtype(finding)) or self.name

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        if point.param == "introspection":
            return self._introspection(point, req)
        ctype, body = self._MODES[point.param]
        s = req.request("POST", point.url, headers={"Content-Type": ctype}, data=body,
                        variant=ctype)
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        name = _gql_value(s, "__typename")
        if name:
            return VerificationResult(
                Verdict.CONFIRMED, f"graphql:{point.param}",
                f"{ctype} gövdeli sorgu yürütüldü (data.__typename={name}) — tarayıcı bu "
                "isteği CORS ön-uçuşu olmadan başka siteden gönderebilir", s.poc)
        if _unreliable(s):
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, f"HTTP {s.status}")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  f"{ctype} gövdeli sorgu yürütülmedi (yanıtta data.__typename "
                                  f"yok, HTTP {s.status})")

    def _introspection(self, point: InjectionPoint, req: Requester) -> VerificationResult:
        anon = anonymous_session(req.session)
        try:
            s = req.request("POST", point.url, json_body={"query": "{ __schema { queryType { name } } }"},
                            variant="json", session=anon)
        finally:
            if anon is not req.session:
                anon.close()
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        name = _gql_value(s, "__schema", "queryType", "name")
        if name:
            return VerificationResult(
                Verdict.CONFIRMED, "graphql:introspection",
                f"kimlik bilgisi olmadan __schema sorgusu yürütüldü (queryType={name})", s.poc)
        if s.status == 429 or s.status >= 500 or s.status == 0:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, f"HTTP {s.status}")
        return VerificationResult(Verdict.REFUTED, self.name,
                                  f"kimliksiz __schema sorgusu yürütülmedi (HTTP {s.status}) — "
                                  "introspection kapalı ya da kimlik istiyor")


class FileUploadVerifier(_ResourceVerifier):
    """Kanıt: tarayıcının yüklediği dosyanın adresi YENİDEN çekilir (yeniden yükleme
    yapılmaz — hedefe yeni dosya bırakılmaz).
      * çalıştırma: işaret yanıtta VAR ve kaynak kod (``<?php`` / ``<%``) YOK → sunucu
        kodu çalıştırdı; kaynak düz metin geliyorsa kod çalışmıyor (iddia çürür);
      * xss: dosya satır-içi HTML/SVG olarak sunuluyor (attachment değil)."""
    name = "file_upload"
    _SOURCE = ("<?php", "<?=", "<%")

    def handles(self, vtype: str) -> bool:
        return "unrestricted file upload" in vtype

    def locate(self, finding: Dict[str, Any], resolver: "InjectionPointResolver",
               target: str) -> Optional[InjectionPoint]:
        ev = _evidence_dict(finding)
        url = str(ev.get("uploaded_url") or "")
        marker = str(ev.get("execution_marker") or "")
        if not url.startswith(("http://", "https://")) or not marker:
            return None
        return InjectionPoint(url, "GET", "resource", marker, variants=())

    def verify(self, point: InjectionPoint, finding: Dict[str, Any],
               req: Requester) -> VerificationResult:
        s = req.fetch(point.url)
        if s is None:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name, "hedefe ulaşılamadı")
        if s.status != 200:
            return VerificationResult(Verdict.INCONCLUSIVE, self.name,
                                      f"yüklenen dosya HTTP {s.status} (sunucu silmiş olabilir) — "
                                      "elle doğrulanmalı")
        body, marker = s.text or "", point.param
        is_xss = str(finding.get("check") or "") == "xss"
        if not is_xss and any(o in body.lower() for o in self._SOURCE):
            return VerificationResult(Verdict.REFUTED, self.name,
                                      "dosyanın kaynak kodu düz metin sunuluyor — sunucu kodu "
                                      "ÇALIŞTIRMIYOR")
        if marker not in body:
            return VerificationResult(Verdict.REFUTED, self.name,
                                      "adres artık yüklenen içeriği (işareti) sunmuyor")
        if is_xss:
            ct = s.headers.get("content-type", "").lower()
            attach = "attachment" in s.headers.get("content-disposition", "").lower()
            if ("html" in ct or "svg" in ct) and not attach:
                return VerificationResult(
                    Verdict.CONFIRMED, "upload:inline_active_content",
                    f"yüklenen dosya {ct.split(';')[0]} olarak satır-içi sunuluyor; betik "
                    f"işareti '{marker}' gövdede", s.poc)
            return VerificationResult(Verdict.REFUTED, self.name,
                                      f"dosya {ct.split(';')[0] or 'türsüz'}"
                                      + (" ek (attachment)" if attach else "")
                                      + " olarak sunuluyor — tarayıcıda betik çalışmaz")
        return VerificationResult(Verdict.CONFIRMED, "upload:code_executed",
                                  f"işaret '{marker}' yanıtta, kaynak kod yok — sunucu yüklenen "
                                  "kodu çalıştırdı", s.poc)


# ---------------------------------------------------------------------------
# Tarayıcı (XSS yürütme kanıtı) — isteğe bağlı, tembel, tek örnek
# ---------------------------------------------------------------------------

class _BrowserProbe:
    def __init__(self, session: Any = None) -> None:
        self._session = session          # çıkış proxy'si (Tor/stealth) buradan okunur
        self._pw: Any = None
        self._browser: Any = None
        self._failed = False

    def _with_page(self, url: str, req: Requester, action: Any) -> Any:
        """Bütçe/kapsam korumalı tek sayfa. Tarayıcı başlatılamazsa kalıcı olarak
        kapanır (None); sayfa düzeyi hata yalnız bu denemeyi düşürür (None)."""
        if self._failed:
            return None
        req._guard(url)
        if self._browser is None:
            try:
                from playwright.sync_api import sync_playwright
                self._pw = sync_playwright().start()
                from websecure.core.egress import browser_launch_options
                self._browser = self._pw.chromium.launch(
                    **browser_launch_options(session=self._session))
            except Exception as exc:  # noqa: BLE001 — tarayıcı yoksa başlık/yansıma kanıtına düş
                _logger.debug("[ActiveVerify] browser probe unavailable: %r", exc)
                self._failed = True
                return None
        try:
            page = self._browser.new_page()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("[ActiveVerify] browser new_page: %r", exc)
            self._failed = True
            return None
        try:
            page.on("dialog", lambda d: d.dismiss())
            return action(page)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("[ActiveVerify] browser page error on %s: %r", url, exc)
            return None
        finally:
            try:
                page.close()
            except Exception as exc:  # noqa: BLE001
                _logger.debug("[ActiveVerify] page.close: %r", exc)

    def title_after(self, url: str, req: Requester) -> str:
        def act(page: Any) -> str:
            page.goto(url, timeout=10000, wait_until="load")
            page.wait_for_timeout(800)
            return str(page.title() or "")
        return self._with_page(url, req, act) or ""

    def framed(self, url: str, req: Requester) -> Optional[bool]:
        """Sayfa yabancı (about:blank) bir sayfanın iframe'ine yükleniyor mu?
        True = yüklendi, False = tarayıcı engelledi, None = gözlenemedi."""
        host = (urlparse(url).hostname or "").lower()

        def act(page: Any) -> Optional[bool]:
            page.set_content(f'<iframe src="{html.escape(url, quote=True)}" width="900" '
                             f'height="700"></iframe>', timeout=10000, wait_until="load")
            page.wait_for_timeout(800)
            if page.url not in ("about:blank", ""):
                return None                      # frame-buster üst pencereyi taşıdı
            kids = [fr for fr in page.frames if fr is not page.main_frame]
            if not kids:
                return None
            child = kids[0].url or ""
            if child.startswith("chrome-error:") or child in ("", "about:blank"):
                return False
            return (urlparse(child).hostname or "").lower() == host
        return self._with_page(url, req, act)

    def screenshot(self, url: str, req: Requester, path: str) -> bool:
        """Doğrulanmış PoC URL'sinin tam sayfa görüntüsünü ``path``'e yazar (rapor kanıtı)."""
        def act(page: Any) -> bool:
            page.set_viewport_size({"width": 1280, "height": 900})
            page.goto(url, timeout=15000, wait_until="load")
            page.wait_for_timeout(800)
            page.screenshot(path=path, full_page=False, timeout=10000)
            return True
        return bool(self._with_page(url, req, act))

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

# Ekran görüntüsü yalnız görsel kanıt taşıyan, GET ile yeniden üretilen DOĞRULANMIŞ
# bulgularda alınır. open_redirect hariç (tarayıcı kapsam dışı hedefe gider),
# sensitive_file hariç (görüntü sır değerini maskesiz taşır; rapor sırları maskeler).
_SCREENSHOT_VERIFIERS = frozenset({"xss", "sqli", "cmdi", "ssti", "lfi"})


def _poc_get_url(poc: str) -> Optional[str]:
    """``curl -sk 'URL'`` biçimli (gövdesiz GET) PoC'den URL; aksi halde None."""
    try:
        parts = shlex.split(poc or "")
    except ValueError:
        return None
    if len(parts) == 3 and parts[:2] == ["curl", "-sk"] and parts[2].startswith(("http://", "https://")):
        return parts[2]
    return None


def _vtype(f: Dict[str, Any]) -> str:
    return " ".join(str(f.get(k) or "") for k in ("type", "vuln_type", "issue", "title")).lower()


class ActiveVerificationEngine:
    def __init__(self, session: Any, target: str, forms: Iterable[Dict[str, Any]],
                 budget_seconds: float = 180.0, max_findings: int = 40,
                 per_finding_requests: int = 40, use_browser: bool = True,
                 deadline: Optional[float] = None, screenshot_dir: Optional[str] = None,
                 max_screenshots: int = 10, screenshot_budget: float = 90.0):
        now = time.monotonic()
        dl = now + max(5.0, budget_seconds)
        self.deadline = min(dl, deadline) if deadline else dl
        self.session = session
        self.target = target
        self.scope_host = urlparse(target).hostname or ""
        self.resolver = InjectionPointResolver(forms)
        self.max_findings = max_findings
        self.per_finding_requests = per_finding_requests
        self._browser = _BrowserProbe(session) if use_browser else None
        # Kanıt ekran görüntüleri: rapor dizini altına (``<out>/evidence/screenshots``);
        # None → kapalı. Görüntü yolu rapora göreli yazılır (report.html aynı dizinde).
        self.screenshot_dir = screenshot_dir
        self.max_screenshots = max(0, int(max_screenshots))
        self.screenshot_budget = max(5.0, float(screenshot_budget))
        # Sıra önemli: özel olan genelden önce (NoSQL ⊄ SQL, clickjacking ⊄ başlık,
        # "SSRF … (LFI via file://)" LFI değil, "Response Splitting → XSS" XSS değil).
        self.verifiers: List[Verifier] = [
            SSRFVerifier(), XXEVerifier(), CRLFVerifier(), CORSVerifier(), GraphQLVerifier(),
            FileUploadVerifier(),
            NoSQLiVerifier(), SQLiVerifier(), XSSVerifier(self._browser),
            CommandInjectionVerifier(), SSTIVerifier(), LFIVerifier(), OpenRedirectVerifier(),
            SensitiveFileVerifier(), ClickjackingVerifier(self._browser), SecurityHeaderVerifier(),
        ]

    def _pick(self, f: Dict[str, Any]) -> Optional[Verifier]:
        vt = _vtype(f)
        return next((v for v in self.verifiers if v.handles(vt)), None)

    def run(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        stats = {"confirmed": 0, "refuted": 0, "inconclusive": 0, "skipped": 0}
        cache: Dict[Tuple[str, Tuple[Any, ...], bool], Dict[str, Any]] = {}
        members: Dict[Tuple[str, Tuple[Any, ...], bool], List[Dict[str, Any]]] = {}
        done = 0
        # Bütçe önce ağır bulgulara: başlık bulguları kritik enjeksiyonların yerini yemesin.
        ordered = sorted((f for f in findings if isinstance(f, dict)),
                         key=lambda f: _SEV_RANK.get(str(f.get("severity") or ""), len(_SEV_RANK)))
        try:
            for f in ordered:
                if str(f.get("verification_method", "")).startswith("oast"):
                    continue
                verifier = self._pick(f)
                point = verifier.locate(f, self.resolver, self.target) if verifier else None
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
                members.setdefault(ckey, []).append(f)
            shots = self._capture_evidence(cache, members)
            if shots:
                stats["screenshots"] = shots
        finally:
            if self._browser is not None:
                self._browser.close()
        # Benzersiz doğrulama başına say (aynı noktanın kopyaları sayıyı şişirmez).
        for av in cache.values():
            stats[av["verdict"]] += 1
        return stats

    def _capture_evidence(self, cache: Dict[Any, Dict[str, Any]],
                          members: Dict[Any, List[Dict[str, Any]]]) -> int:
        """Doğrulanmış (CONFIRMED) görsel bulguların PoC sayfasını headless tarayıcıyla
        görüntüler; yol bulgunun ``screenshot_path`` / ``evidence.screenshot_path`` /
        ``evidence_files`` alanlarına yazılır → HTML raporu görüntüyü gösterir.
        Kendi bütçesi vardır (doğrulama bütçesini tüketmez); kapsam dışı URL'ye gitmez."""
        if not self.screenshot_dir or self._browser is None or self.max_screenshots <= 0:
            return 0
        import hashlib
        import os
        jobs: List[Tuple[str, List[Dict[str, Any]]]] = []
        for ckey, av in cache.items():
            if av.get("verdict") != Verdict.CONFIRMED.value or ckey[0] not in _SCREENSHOT_VERIFIERS:
                continue
            url = _poc_get_url(str(av.get("poc") or ""))
            if url:
                jobs.append((url, members.get(ckey, [])))
        if not jobs:
            return 0
        shot_dir = os.path.join(self.screenshot_dir, "evidence", "screenshots")
        try:
            os.makedirs(shot_dir, exist_ok=True)
        except OSError as exc:
            _logger.debug("[ActiveVerify] screenshot dir: %r", exc)
            return 0
        req = Requester(self.session, self.scope_host,
                        time.monotonic() + self.screenshot_budget, self.max_screenshots)
        taken = 0
        for url, fs in jobs[: self.max_screenshots]:
            name = hashlib.sha1(url.encode("utf-8", "replace")).hexdigest()[:16] + ".png"
            try:
                ok = self._browser.screenshot(url, req, os.path.join(shot_dir, name))
            except BudgetExceeded:
                break
            if not ok:
                continue
            taken += 1
            rel = f"evidence/screenshots/{name}"
            for f in fs:
                f["screenshot_path"] = rel
                ev = f.get("evidence")
                if isinstance(ev, dict):
                    ev["screenshot_path"] = rel
                files = f.setdefault("evidence_files", [])
                if isinstance(files, list) and rel not in files:
                    files.append(rel)
        return taken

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
    from websecure.core.reporting._pipeline import report_output_dir
    engine = ActiveVerificationEngine(
        session, target, forms,
        budget_seconds=float(ac.get("budget_seconds", 180) or 180),
        max_findings=int(ac.get("max_findings", 40) or 40),
        per_finding_requests=int(ac.get("per_finding_requests", 40) or 40),
        use_browser=bool(ac.get("browser", True)),
        deadline=deadline,
        screenshot_dir=(report_output_dir(cfg) if ac.get("screenshots", True) else None),
        max_screenshots=int(ac.get("max_screenshots", 10) or 0),
        screenshot_budget=float(ac.get("screenshot_budget_seconds", 90) or 90),
    )
    return engine.run(findings)


__all__ = [
    "Verdict", "VerificationResult", "InjectionPoint", "InjectionPointResolver",
    "Requester", "Verifier", "SQLiVerifier", "XSSVerifier", "CommandInjectionVerifier",
    "SSTIVerifier", "LFIVerifier", "OpenRedirectVerifier", "NoSQLiVerifier",
    "SensitiveFileVerifier", "ClickjackingVerifier", "SecurityHeaderVerifier",
    "CORSVerifier", "CRLFVerifier", "SSRFVerifier", "XXEVerifier", "GraphQLVerifier",
    "FileUploadVerifier", "anonymous_session", "fresh_session",
    "ActiveVerificationEngine",
    "run_active_verification",
]
