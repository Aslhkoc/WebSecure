"""
websecure.scanners.server_injection
-----------------------------------
Sunucu tarafı enjeksiyon sınıfları (Madde 6 — eksik açık sınıfları):

  * XSLT Injection            — XSLT/XPath işlemcisine giden girdi (vendor/aritmetik kanıtı)
  * LDAP Injection            — dizin filtresini bozan girdi (LDAP hata imzası)
  * Expression Language Inj.  — Java EL / SpEL / OGNL değerlendirmesi (Java'ya özgü sonuç)
  * Insecure Deserialization  — istemci girdisindeki serileştirilmiş nesne + bozulmuş
                                nesneye deserializer hatası (format-özgü imza)
  * PHP Type Juggling         — giriş formunda gevşek karşılaştırma (dizi/boolean/0)
                                ile kimlik doğrulama atlama

Tasarım (SOLID):
  * ``InjectionProbe`` (ABC) — bir sınıfın yüklerini ve KARAR kuralını taşır. Yeni
    sınıf = yeni alt sınıf (Open/Closed); tarayıcı yalnız arayüzü bilir (DIP).
  * ``ServerInjectionScanner(BaseScanner)`` — hedef/parametre/form gezintisi, taban
    karşılaştırması, bütçe ve raporlama (tek sorumluluk: orkestrasyon).
  * ``DeserializationProbe`` ve ``TypeJugglingProber`` girdi biçimi farklı olduğundan
    (serileştirilmiş değer / giriş formu) ayrı akışlardır.

FP ilkeleri (benchmark tuzaklarıyla kilitli):
  * Kanıt yalnız payload YANSIMASI çıkarılmış yanıtta ve TABANDA OLMAYAN imzayla
    sayılır (``strip_reflections``) — yankılayan sayfa açık değildir.
  * Aritmetik kanıtlarda sonuç payload'ın alt-dizesi değildir (71000+923 → 71923).
  * Engel/kısıtlama yanıtları (403/423/429/503) kanıt değildir.
  * Type juggling: iki tutarlı başarısız taban + juggling yanıtında başarı sinyali +
    juggling sonrası yeniden başarısız kontrol (hesap kilidi/oran sınırı durum
    değişimi sahte "atlama" sayılmasın).
"""
from __future__ import annotations

import base64
import binascii
import logging
import re
import secrets
import threading
import time
from abc import ABC, abstractmethod
from concurrent.futures import as_completed
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Tuple
from urllib.parse import parse_qsl, urlparse

import requests as _requests

from .base import BaseScanner
from websecure.core.concurrency import ContextThreadPoolExecutor
from websecure.core.utils.helpers import strip_reflections

logger = logging.getLogger(__name__)

_BLOCKED = frozenset({403, 423, 429, 503})
_EVAL_RESULT = "71923"          # 71000+923 — payload'larda bu dize GEÇMEZ


def _rx(*parts: str) -> Pattern[str]:
    return re.compile("|".join(parts), re.IGNORECASE)


@dataclass(frozen=True)
class ProbePayload:
    value: str
    label: str


@dataclass
class Verdict:
    severity: str
    confidence: str            # high | medium
    evidence: str
    vuln_type: str
    extra: Dict[str, Any] = field(default_factory=dict)


def _clean_text(resp: Any, payload: str) -> str:
    return strip_reflections(str(getattr(resp, "text", "") or "")[:200_000], payload)


def _status(resp: Any) -> int:
    try:
        return int(getattr(resp, "status_code", 0) or 0)
    except (TypeError, ValueError):
        return 0


# ═════════════════════════════════════════════════════════════════════════════
# Yansıyan-değer enjeksiyonları (XSLT / LDAP / EL) — ortak karar şablonu
# ═════════════════════════════════════════════════════════════════════════════
class InjectionProbe(ABC):
    """Bir enjeksiyon sınıfının yükleri + kanıt kuralı.

    ``proof_re`` tabanda olmayıp yanıtta (yansıma dışı) görünürse kesin kanıttır;
    ``hint_re`` (ör. motor hata imzası) yalnız orta güvenli bulgu üretir.
    """

    family: str = ""
    vuln_type: str = ""
    proof_severity: str = "High"
    hint_severity: str = "Medium"
    proof_re: Optional[Pattern[str]] = None
    hint_re: Optional[Pattern[str]] = None

    @abstractmethod
    def payloads(self) -> Sequence[ProbePayload]:
        """Bu sınıfın sırayla denenecek yükleri."""

    def judge(self, base_text: str, resp: Any, payload: ProbePayload) -> Optional[Verdict]:
        if resp is None or _status(resp) in _BLOCKED or _status(resp) == 0:
            return None
        text = _clean_text(resp, payload.value)
        if self.proof_re is not None:
            m = self.proof_re.search(text)
            if m and not self.proof_re.search(base_text or ""):
                return Verdict(self.proof_severity, "high",
                               f"{self.family}: yanıtta değerlendirilmiş kanıt '{m.group(0)[:80]}' "
                               f"(tabanda yok, payload yansıması değil)", self.vuln_type)
        if self.hint_re is not None:
            m = self.hint_re.search(text)
            if m and not self.hint_re.search(base_text or ""):
                return Verdict(self.hint_severity, "medium",
                               f"{self.family}: girdi motor hatası tetikledi '{m.group(0)[:80]}' "
                               f"(tabanda yok)", self.vuln_type)
        return None


class XSLTInjectionProbe(InjectionProbe):
    family = "xslt"
    vuln_type = "XSLT Injection"
    proof_severity = "High"
    # vendor adı ya da XPath aritmetiği (71000+923) — yalnız işlemci üretir.
    proof_re = _rx(r"Apache Software Foundation", r"\blibxslt\b", r"\bSAXON\b", r"Saxonica",
                   r"Transformiix", r"\bXalan\b", rf"\b{_EVAL_RESULT}\b")
    hint_re = _rx(r"XSLTProcessor::", r"xsltApplyStylesheet", r"xsltParseStylesheet",
                  r"javax\.xml\.transform\.\w+", r"TransformerConfigurationException",
                  r"System\.Xml\.Xsl\.\w+", r"XslTransformException", r"net\.sf\.saxon\.\w+",
                  r"\bXTSE\d{4}\b", r"\bXPST\d{4}\b")

    def payloads(self) -> Sequence[ProbePayload]:
        return (
            ProbePayload('<xsl:value-of select="system-property(\'xsl:vendor\')"/>', "vendor"),
            ProbePayload('<xsl:value-of select="71000+923"/>', "xpath_arith"),
            ProbePayload('</xsl:template><xsl:template match="/"><xsl:value-of '
                         'select="system-property(\'xsl:vendor\')"/></xsl:template>', "template_break"),
            ProbePayload("<xsl:value-of select=\"document('ws')\"", "malformed"),
        )


class LDAPInjectionProbe(InjectionProbe):
    family = "ldap"
    vuln_type = "LDAP Injection"
    proof_severity = "High"
    # Dizin istemcisi hata imzaları: filtre girdiyle BOZULDU = filtre birleştirme.
    proof_re = _rx(r"javax\.naming\.(?:directory\.)?(?:InvalidSearchFilterException|"
                   r"InvalidNameException|NamingException)",
                   r"com\.sun\.jndi\.ldap\.\w+", r"\bLDAPException\b", r"Bad search filter",
                   r"ldap_(?:search|list|read|bind)(?:_ext)?\(\)", r"Invalid DN syntax",
                   r"supplied argument is not a valid ldap", r"IPWorksASP\.LDAP",
                   r"Module Products\.LDAPMultiPlugins", r"LdapErr: DSID-[0-9A-F]+",
                   r"System\.DirectoryServices\.(?:Protocols\.)?\w*Exception",
                   r"Novell\.Directory\.Ldap", r"org\.apache\.directory\.api\.ldap",
                   r"unbalanced parenthes[ie]s.{0,30}filter", r"invalid filter")

    def payloads(self) -> Sequence[ProbePayload]:
        return (
            ProbePayload("*)(objectClass=*", "filter_break"),
            ProbePayload(")(|(cn=*", "or_break"),
            ProbePayload("*)(|(&", "unbalanced"),
            ProbePayload("ws\\", "trailing_escape"),
            ProbePayload("*()|&'", "metachar"),
        )


class ELInjectionProbe(InjectionProbe):
    family = "el"
    vuln_type = "Expression Language Injection"
    proof_severity = "Critical"
    hint_severity = "Medium"
    # Java'ya özgü değerlendirme sonuçları: T()/@sınıf@ yalnız SpEL/OGNL'de,
    # getClass().getName() yalnız JVM'de "java.lang.String" döner.
    proof_re = _rx(rf"\b{_EVAL_RESULT}\b", r"java\.lang\.String\b")
    hint_re = _rx(r"javax\.el\.\w+Exception", r"jakarta\.el\.\w+Exception", r"org\.apache\.el\.\w+",
                  r"com\.sun\.el\.\w+", r"org\.springframework\.expression\.\w+",
                  r"Spel(?:Evaluation|Parse)Exception", r"\bEL10\d{2}E\b",
                  r"ognl\.(?:Ognl|NoSuchProperty|MethodFailed)Exception")

    def payloads(self) -> Sequence[ProbePayload]:
        return (
            ProbePayload("${T(java.lang.Math).addExact(71000,923)}", "spel"),
            ProbePayload("#{T(java.lang.Math).addExact(71000,923)}", "spel_template"),
            ProbePayload("*{T(java.lang.Math).addExact(71000,923)}", "thymeleaf_selection"),
            ProbePayload("__${T(java.lang.Math).addExact(71000,923)}__::.x", "thymeleaf_preprocess"),
            ProbePayload("${''.getClass().getName()}", "jsp_el"),
            ProbePayload("#{''.getClass().getName()}", "jsf_el"),
            ProbePayload("%{@java.lang.Math@addExact(71000,923)}", "ognl"),
        )


REFLECTED_PROBES: Tuple[InjectionProbe, ...] = (
    XSLTInjectionProbe(), LDAPInjectionProbe(), ELInjectionProbe(),
)


# ═════════════════════════════════════════════════════════════════════════════
# Insecure Deserialization — serileştirilmiş girdi tespiti + bozulmuş nesne yoklaması
# ═════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class SerialFormat:
    name: str
    detect: Pattern[str]                 # girdinin DEĞERİNDE bu biçim var mı
    corrupt_seed: str                    # biçimin başlığı + bozuk gövde (yıkıcı değil)
    error_re: Pattern[str]               # deserializer'ın kendi hata imzası


_SERIAL_FORMATS: Tuple[SerialFormat, ...] = (
    SerialFormat("Java", _rx(r"^rO0AB", r"^aced0005"),
                 "rO0ABXNyABF3cy5wcm9iZS5Ccm9rZW4AAAAAAAAAAQIAAHhw/w==",
                 _rx(r"java\.io\.(?:StreamCorruptedException|InvalidClassException|"
                     r"OptionalDataException|InvalidObjectException)",
                     r"java\.lang\.ClassNotFoundException", r"ObjectInputStream\.readObject",
                     r"invalid stream header", r"ws\.probe\.Broken")),
    SerialFormat("PHP", _rx(r'^[Oa]:\d+:[{"]', r"^(?:Tz|YT)o[0-9A-Za-z+/]"),
                 'O:9:"WsProbeXx":1:{s:1:"a";',
                 _rx(r"unserialize\(\):\s*Error at offset", r"__PHP_Incomplete_Class",
                     r"WsProbeXx")),
    SerialFormat("Python pickle", _rx(r"^gASV", r"^gAN[a-zA-Z0-9]", r"^gAJ[a-zA-Z0-9]"),
                 "gASVCwAAAAAAAACMB3dzcHJvYmWU",
                 _rx(r"(?:_pickle\.|pickle\.)?UnpicklingError", r"pickle data was truncated")),
    SerialFormat("Ruby Marshal", _rx(r"^BAh[0-9A-Za-z+/]"),
                 "BAhvOg1Xc1Byb2JlWHg=",
                 _rx(r"marshal data too short", r"incompatible marshal file format",
                     r"undefined class/module WsProbeXx")),
    SerialFormat(".NET BinaryFormatter", _rx(r"^AAEAAAD/////"),
                 "AAEAAAD/////AQAAAAAAAAAMAgAAAAd3c3Byb2Jl",
                 _rx(r"System\.Runtime\.Serialization\.SerializationException",
                     r"not a valid binary format", r"End of Stream encountered before parsing")),
)

# __VIEWSTATE/LosFormatter imzalı (MAC) gelir: tek başına bulgu değildir.
_SKIP_SERIAL_NAMES = re.compile(r"^__(?:VIEWSTATE|EVENTVALIDATION|VIEWSTATEGENERATOR)", re.I)


def classify_serialized(value: str) -> Optional[SerialFormat]:
    """Değer bilinen bir serileştirme biçiminde mi? (URL/çerez değeri olduğu gibi)."""
    v = (value or "").strip()
    if len(v) < 8:
        return None
    for fmt in _SERIAL_FORMATS:
        if fmt.detect.search(v):
            return fmt
    return None


class DeserializationProbe:
    """Girdi biçimini tespit eder ve aynı biçimde bozulmuş nesne üretir."""

    formats: Tuple[SerialFormat, ...] = _SERIAL_FORMATS

    @staticmethod
    def corrupt(fmt: SerialFormat, original: str) -> str:
        """Orijinal nesne base64 ise baytını bozarak; değilse biçimin tohum nesnesi."""
        if original:
            try:
                raw = base64.b64decode(original + "=" * (-len(original) % 4), validate=True)
                if len(raw) > 8:
                    mid = len(raw) // 2
                    broken = raw[:mid] + bytes([raw[mid] ^ 0xFF]) + b"\xff\xfe"
                    return base64.b64encode(broken).decode()
            except (binascii.Error, ValueError):
                pass
        return fmt.corrupt_seed

    @staticmethod
    def judge(fmt: SerialFormat, base_text: str, resp: Any, payload: str) -> Optional[Verdict]:
        if resp is None or _status(resp) in _BLOCKED or _status(resp) == 0:
            return None
        text = _clean_text(resp, payload)
        m = fmt.error_re.search(text)
        if m and not fmt.error_re.search(base_text or ""):
            return Verdict("High", "high",
                           f"{fmt.name} deserializer hatası '{m.group(0)[:80]}' — sunucu istemci "
                           f"girdisini serileştirilmiş nesne olarak çözüyor (tabanda yok)",
                           f"Insecure Deserialization — {fmt.name}", {"format": fmt.name})
        return None


# ═════════════════════════════════════════════════════════════════════════════
# PHP Type Juggling — giriş formunda gevşek karşılaştırma ile atlama
# ═════════════════════════════════════════════════════════════════════════════
_PASSWORD_NAME = re.compile(r"pass|pwd|secret|token|otp|code|pin", re.I)
_FAIL_WORDS = re.compile(r"invalid|incorrect|wrong|failed|denied|unauthori[sz]ed|"
                         r"hatal[ıi]|başarısız|yanlış|geçersiz", re.I)
_STRCMP_WARN = _rx(r"strcmp\(\) expects parameter \d+ to be string, array given",
                   r"strcmp\(\): Argument #\d+ \(\$string\d\) must be of type string, array given",
                   r"(?:md5|sha1|hash)\(\) expects parameter \d+ to be string, array given")
_SESSION_COOKIE = re.compile(r"sess|sid|auth|token|login|jwt", re.I)
_CSRF_COOKIE = re.compile(r"csrf|xsrf", re.I)


@dataclass
class _LoginShape:
    status: int
    length: int
    location: str
    fail_word: bool
    cookies: frozenset


class TypeJugglingProber:
    """Gevşek karşılaştırma vektörleri (dizi → strcmp NULL, true, 0, sihirli 0e hash)."""

    VARIANTS: Tuple[Tuple[str, str], ...] = (
        ("array", "form-array"),     # password[]=  → strcmp(array) == 0
        ("true", "json-true"),       # {"password": true}  == "x" → true
        ("zero", "json-zero"),       # {"password": 0}  (PHP<8: 0 == "abc")
        ("magic", "magic-0e"),       # 240610708 → md5 0e… == stored 0e… hash
    )

    @staticmethod
    def shape(resp: Any) -> _LoginShape:
        hdrs = getattr(resp, "headers", {}) or {}
        set_cookie = str(hdrs.get("Set-Cookie", "") or "")
        names = frozenset(n.strip().split("=", 1)[0].lower()
                          for n in re.split(r",(?=[^;,]+=)", set_cookie) if "=" in n)
        text = str(getattr(resp, "text", "") or "")
        return _LoginShape(_status(resp), len(text), str(hdrs.get("Location", "") or ""),
                           bool(_FAIL_WORDS.search(text[:50_000])), names)

    @staticmethod
    def consistent(a: _LoginShape, b: _LoginShape) -> bool:
        if a.status != b.status or a.location != b.location or a.fail_word != b.fail_word:
            return False
        hi = max(a.length, b.length, 1)
        return abs(a.length - b.length) / hi <= 0.05

    @staticmethod
    def bypass_signals(base: _LoginShape, hit: _LoginShape) -> List[str]:
        sig: List[str] = []
        if hit.status in _BLOCKED or hit.status >= 500 or hit.status == 0:
            return sig
        if base.status in (401, 403) and 200 <= hit.status < 400:
            sig.append(f"durum {base.status}→{hit.status}")
        if hit.status in (301, 302, 303, 307, 308) and hit.location and hit.location != base.location \
                and not re.search(r"log[-_]?in|sign[-_]?in|error|fail", hit.location, re.I):
            sig.append(f"yönlendirme → {hit.location[:80]}")
        new_sess = {c for c in hit.cookies - base.cookies
                    if _SESSION_COOKIE.search(c) and not _CSRF_COOKIE.search(c)}
        if new_sess:
            sig.append(f"yeni oturum çerezi: {', '.join(sorted(new_sess))[:80]}")
        if base.fail_word and not hit.fail_word and 200 <= hit.status < 400:
            sig.append("başarısız-giriş metni kayboldu")
        return sig


# ═════════════════════════════════════════════════════════════════════════════
# Tarayıcı
# ═════════════════════════════════════════════════════════════════════════════
_TEXTUAL_INPUT = frozenset({"", "text", "search", "email", "url", "tel", "hidden",
                            "textarea", "number"})


class ServerInjectionScanner(BaseScanner):
    """XSLT / LDAP / EL / Deserialization / PHP Type Juggling tarayıcısı."""

    name = "server_injection"

    MAX_TARGETS = 30
    MAX_PARAMS_PER_TARGET = 6
    MAX_FORMS = 12
    MAX_LOGIN_FORMS = 5

    def __init__(self, session=None, results: Optional[Dict] = None, debug: bool = False,
                 probes: Optional[Sequence[InjectionProbe]] = None,
                 timeout: float = 10.0, deadline: Optional[float] = None):
        super().__init__(session=session, results=results, debug=debug)
        self.probes: Tuple[InjectionProbe, ...] = tuple(probes or REFLECTED_PROBES)
        self.deser = DeserializationProbe()
        self.juggler = TypeJugglingProber()
        self.timeout = float(timeout)
        self.deadline = deadline
        self.requests_sent = 0
        self._count_lock = threading.Lock()
        self.findings: List[Dict[str, Any]] = []

    # ---- yardımcılar ---------------------------------------------------------
    def _time_left(self) -> bool:
        return self.deadline is None or time.monotonic() < self.deadline

    def _count(self) -> None:
        with self._count_lock:
            self.requests_sent += 1

    def _get(self, url: str, **kw) -> Optional[Any]:
        if not self._time_left():
            return None
        self._count()
        try:
            return self.session.get(url, timeout=self.timeout, allow_redirects=False, **kw)
        except _requests.exceptions.RequestException as exc:
            self.logger.debug(f"[{self.name}] GET {url[:120]} başarısız: {exc!r}")
            return None

    def _request(self, method: str, url: str, **kw) -> Optional[Any]:
        if not self._time_left():
            return None
        self._count()
        try:
            return self.session.request(method, url, timeout=self.timeout,
                                        allow_redirects=False, **kw)
        except _requests.exceptions.RequestException as exc:
            self.logger.debug(f"[{self.name}] {method} {url[:120]} başarısız: {exc!r}")
            return None

    def _login_request(self, action: str, **kw) -> Optional[Any]:
        """Giriş denemesi — yanıtın yazdığı çerezler paylaşılan oturumdan GERİ ALINIR.

        Başarılı bir atlama (ya da başarısız girişte oturum yenileme) sunucunun
        çerezini ortak jar'a yazar: kimlikli taramada kullanıcının oturumunu ezip
        sonraki tüm fazları başka kimlikle (ya da oturumsuz) koşturur. Ayrı oturum
        Tor/throttle/devre kesici adaptörlerini kaybettireceğinden yalnız bu
        yanıtın dokunduğu çerez adları istek öncesi hâline döndürülür.
        """
        jar = getattr(self.session, "cookies", None)
        try:
            before = {(c.domain, c.path, c.name): c for c in jar} if jar is not None else {}
        except Exception:
            before = {}
        resp = self._request("POST", action, **kw)
        if resp is None or jar is None:
            return resp
        try:
            touched = {c.name for c in getattr(resp, "cookies", None) or []}
            for c in [c for c in jar if c.name in touched]:
                jar.clear(c.domain, c.path, c.name)
            for key, c in before.items():
                if key[2] in touched:
                    jar.set_cookie(c)
        except Exception as exc:  # noqa: BLE001 — geri alma hatası taramayı düşürmesin
            self.logger.debug(f"[{self.name}] çerez geri alma: {exc!r}")
        return resp

    def _emit(self, verdict: Verdict, url: str, param: str, payload: str,
              location: str, resp: Any = None) -> None:
        extra = {"confidence": verdict.confidence, "injection_point": location,
                 "scanner": self.name, **verdict.extra}
        if resp is not None:
            extra["response_snippet"] = str(getattr(resp, "text", "") or "")[:600]
            extra["status_code"] = _status(resp)
        before = len(self._seen_findings)
        self.report_finding(vuln_type=verdict.vuln_type, url=url, param=param, payload=payload,
                            severity=verdict.severity, evidence=verdict.evidence, extra=extra)
        if len(self._seen_findings) > before:
            self.findings.append({"type": verdict.vuln_type, "url": url, "parameter": param,
                                  "severity": verdict.severity, "payload": payload})

    # ---- 1) query parametreleri ---------------------------------------------
    def _query_unit(self, url: str, param: str) -> None:
        # Taban, probe'larla AYNI yönlendirme davranışında (allow_redirects=False).
        base = self._get(url)
        if base is None or not self.path_exists(base) or _status(base) in _BLOCKED:
            return
        base_text = str(getattr(base, "text", "") or "")[:200_000]
        for probe in self.probes:
            for pl in probe.payloads():
                if not self._time_left():
                    return
                target = self.inject_param(url, param, pl.value)
                resp = self._get(target)
                verdict = probe.judge(base_text, resp, pl)
                if verdict:
                    self._emit(verdict, url, param, pl.value, f"query:{param}", resp)
                    break          # sınıf kanıtlandı → sonraki sınıf
        original = dict(parse_qsl(urlparse(url).query)).get(param, "")
        self._deser_value(url, param, original, base_text,
                          lambda v: self._get(self.inject_param(url, param, v)), f"query:{param}")

    # ---- 2) form alanları -----------------------------------------------------
    def _form_unit(self, form: Dict[str, Any]) -> None:
        action = str(form.get("action") or form.get("url") or "")
        if not action.startswith(("http://", "https://")):
            return
        method = str(form.get("method") or "GET").upper()
        inputs = [i for i in (form.get("inputs") or form.get("fields") or []) if isinstance(i, dict)]
        base_data = self.form_base_data(inputs)
        bases = self.submit_form_variants(action, dict(base_data), method,
                                          timeout=int(self.timeout), form=form)
        base_by_strat = {s: str(getattr(r, "text", "") or "")[:200_000] for s, r in bases}
        if not base_by_strat:
            return
        textual = [i for i in inputs if i.get("name")
                   and str(i.get("type") or "").lower() in _TEXTUAL_INPUT
                   and not _PASSWORD_NAME.search(str(i.get("name")))][: self.MAX_PARAMS_PER_TARGET]
        for inp in textual:
            name = str(inp["name"])
            for probe in self.probes:
                proven = False
                for pl in probe.payloads():
                    if not self._time_left():
                        return
                    self._count()
                    for strat, resp in self.submit_form_variants(
                            action, {**base_data, name: pl.value}, method,
                            timeout=int(self.timeout), form=form):
                        verdict = probe.judge(base_by_strat.get(strat, ""), resp, pl)
                        if verdict:
                            self._emit(verdict, action, name, pl.value, f"form-{strat}:{name}", resp)
                            proven = True
                            break
                    if proven:
                        break
            value = str(inp.get("value") or "")
            if classify_serialized(value):
                def _send(v: str, _n=name):
                    out = self.submit_form_variants(action, {**base_data, _n: v}, method,
                                                    timeout=int(self.timeout), form=form)
                    return out[0][1] if out else None
                self._deser_value(action, name, value, next(iter(base_by_strat.values())),
                                  _send, f"form:{name}")

    # ---- 3) deserialization ---------------------------------------------------
    def _deser_value(self, url: str, name: str, original: str, base_text: str,
                     send, location: str) -> None:
        """Serileştirilmiş değeri bilgi olarak kaydet; bozulmuş nesneyle hatayı yokla.

        Değer serileştirilmiş DEĞİLSE yalnız Java/PHP tohum nesneleri denenir
        (en yaygın sunucu deserializer'ları) — tabanda olmayan format-özgü hata şart.
        """
        if _SKIP_SERIAL_NAMES.search(name or ""):
            return
        fmt = classify_serialized(original)
        candidates: Iterable[SerialFormat]
        if fmt is not None:
            self.add("deserialization_surface", {
                "type": f"Serialized {fmt.name} object in client-controlled input",
                "severity": "Info", "url": url, "parameter": name, "injection_point": location,
                "evidence": f"değer {fmt.name} serileştirme imzası taşıyor: {original[:24]}…",
            })
            candidates = (fmt,)
        else:
            candidates = self.deser.formats[:2]
        for cand in candidates:
            if not self._time_left():
                return
            payload = self.deser.corrupt(cand, original if fmt is cand else "")
            resp = send(payload)
            verdict = self.deser.judge(cand, base_text, resp, payload)
            if verdict:
                self._emit(verdict, url, name, payload, location, resp)
                return

    def _cookie_unit(self, url: str) -> None:
        jar = getattr(self.session, "cookies", None)
        try:
            cookies = {c.name: c.value for c in jar} if jar is not None else {}
        except Exception:
            cookies = {}
        serial = {k: v for k, v in cookies.items()
                  if classify_serialized(v or "") and not _SKIP_SERIAL_NAMES.search(k)}
        if not serial:
            return
        base = self._get(url)
        base_text = str(getattr(base, "text", "") or "")[:200_000] if base is not None else ""
        for cname, cval in list(serial.items())[:4]:
            self._deser_value(url, cname, cval, base_text,
                              lambda v, _c=cname: self._get(url, cookies={_c: v}),
                              f"cookie:{cname}")

    # ---- 4) PHP type juggling -------------------------------------------------
    def _login_unit(self, form: Dict[str, Any]) -> None:
        action = str(form.get("action") or form.get("url") or "")
        method = str(form.get("method") or "POST").upper()
        if method != "POST" or not action.startswith(("http://", "https://")):
            return
        inputs = [i for i in (form.get("inputs") or form.get("fields") or []) if isinstance(i, dict)]
        secret = next((str(i["name"]) for i in inputs if i.get("name")
                       and (str(i.get("type") or "").lower() == "password"
                            or _PASSWORD_NAME.search(str(i["name"])))), None)
        if not secret:
            return
        data = self.form_base_data(inputs)

        def _wrong() -> Optional[Any]:
            return self._login_request(action, data={**data, secret: "ws" + secrets.token_hex(6)})

        b1, b2 = _wrong(), _wrong()
        if b1 is None or b2 is None:
            return
        s1, s2 = self.juggler.shape(b1), self.juggler.shape(b2)
        if s1.status in _BLOCKED or not self.juggler.consistent(s1, s2):
            return       # taban kararsız (CSRF tokenı, rastgele içerik) → karar verilemez
        json_base = {k: v for k, v in data.items() if k != secret}
        for kind, label in TypeJugglingProber.VARIANTS:
            if not self._time_left():
                return
            if kind == "array":
                body = {k: v for k, v in data.items() if k != secret}
                body[f"{secret}[]"] = ""
                resp = self._login_request(action, data=body)
                payload = f"{secret}[]="
            elif kind == "magic":
                resp = self._login_request(action, data={**data, secret: "240610708"})
                payload = f"{secret}=240610708"
            else:
                val: Any = True if kind == "true" else 0
                resp = self._login_request(action, json={**json_base, secret: val})
                payload = f'{{"{secret}": {"true" if val is True else "0"}}}'
            if resp is None:
                continue
            text = str(getattr(resp, "text", "") or "")
            warn = _STRCMP_WARN.search(text)
            hit = self.juggler.shape(resp)
            signals = self.juggler.bypass_signals(s1, hit)
            # Tek sinyal (ör. JSON'u reddeden form ucunda hata metni değişimi) zayıf:
            # en az iki bağımsız başarı sinyali + sonraki kontrol yine başarısız.
            if len(signals) >= 2:
                control = _wrong()          # durum değişmedi mi? (kilit/oran sınırı FP'si)
                if control is None or not self.juggler.consistent(s1, self.juggler.shape(control)):
                    continue
                self._emit(Verdict("Critical", "high",
                                   f"Gevşek karşılaştırma ({label}) ile kimlik doğrulama atlandı: "
                                   f"{'; '.join(signals)} — iki yanlış parola ve sonraki kontrol "
                                   f"girişi başarısız kaldı (auth bypass confirmed)",
                                   "PHP Type Juggling Authentication Bypass",
                                   {"technique": label}),
                           action, secret, payload, f"login:{secret}", resp)
                return
            if warn and not _STRCMP_WARN.search(str(getattr(b1, "text", "") or "")):
                self._emit(Verdict("Medium", "medium",
                                   f"Dizi girdisi karşılaştırma fonksiyonuna ulaştı: '{warn.group(0)}' "
                                   f"— strcmp/hash tip karışıklığı (atlama doğrulanmadı)",
                                   "PHP Type Juggling (Type Confusion)", {"technique": label}),
                           action, secret, payload, f"login:{secret}", resp)

    # ---- orkestrasyon ---------------------------------------------------------
    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        endpoints: List[str] = list(kwargs.get("endpoints") or [])
        forms: List[Dict[str, Any]] = [f for f in (kwargs.get("forms") or []) if isinstance(f, dict)]
        if target and target not in endpoints:
            endpoints.insert(0, target)

        units: List[Tuple[str, Any]] = []
        seen = set()
        for u in endpoints[: self.MAX_TARGETS]:
            for p, _v in parse_qsl(urlparse(u).query, keep_blank_values=True)[: self.MAX_PARAMS_PER_TARGET]:
                key = (u.split("?", 1)[0], p)
                if key in seen:
                    continue
                seen.add(key)
                units.append(("query", (u, p)))
        for f in forms[: self.MAX_FORMS]:
            units.append(("form", f))
        logins = [f for f in forms if any(
            isinstance(i, dict) and str(i.get("type") or "").lower() == "password"
            for i in (f.get("inputs") or f.get("fields") or []))]
        for f in logins[: self.MAX_LOGIN_FORMS]:
            units.append(("login", f))

        def _do(kind: str, arg: Any) -> None:
            if kind == "query":
                self._query_unit(*arg)
            elif kind == "form":
                self._form_unit(arg)
            else:
                self._login_unit(arg)

        # ContextThreadPoolExecutor: işçi ACTIVE_PHASE'i devralır (aksi halde POST engellenir).
        with ContextThreadPoolExecutor(max_workers=max(1, min(self._max_workers, 6))) as exe:
            futs = [exe.submit(_do, k, a) for k, a in units]
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception as exc:  # noqa: BLE001 — birim hatası taramayı düşürmesin
                    self.logger.debug(f"[{self.name}] birim hatası: {exc!r}")
        if target and self._time_left():
            self._cookie_unit(target)
        self.add("meta", {"stage": self.name, "units": len(units),
                          "requests": self.requests_sent, "findings": len(self.findings)})
        return self.findings


def run(url: str, session=None, results: Optional[Dict] = None, debug: bool = False,
        endpoints: Optional[List[str]] = None, forms: Optional[List[Dict]] = None,
        timeout: float = 10.0, budget_seconds: Optional[float] = None, **_) -> List[Dict]:
    """Modül giriş noktası (faz runner'ı + benchmark ``run(url, session=…)`` uyumlu)."""
    deadline = time.monotonic() + float(budget_seconds) if budget_seconds else None
    scanner = ServerInjectionScanner(session=session, results=results, debug=debug,
                                     timeout=timeout, deadline=deadline)
    return scanner.run(url, endpoints=endpoints or [], forms=forms or [])
