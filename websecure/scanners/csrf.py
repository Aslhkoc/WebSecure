"""
websecure.scanners.csrf
-----------------------
CSRF (Cross-Site Request Forgery) tarayıcısı.

Bir formun anti-CSRF token'ı taşımaması TEK BAŞINA sömürülebilir CSRF değildir:
saldırı, tarayıcının hedefe kimlik bilgisini (oturum cookie'si) siteler-arası
isteğe OTOMATİK eklemesine dayanır. Bu yüzden şiddet, gözlenen cookie'lerin
varlığına ve SameSite özniteliğine göre belirlenir:

  ===========================================  ===============  ===========
  Cookie durumu (hedef host)                   Hassas form      Login formu
  ===========================================  ===============  ===========
  SameSite=None / özniteliksiz cookie var      Medium           Low
  Yalnız Lax/Strict cookie (siteler-arası POST
  cookie'siz gider)                            Low              Info
  Hiç cookie yok (ortam yetkisi gözlenmedi)    Info             Info
  ===========================================  ===============  ===========

Token'ı OLAN formlar için iki güvenli aktif kontrol:
  * Sabit token: aynı sayfa iki bağımsız, çerezsiz ziyaretçiyle alınır; token değeri
    ikisinde ve tarayıcının oturumunda AYNIYSA oturuma bağlı değildir — saldırgan
    kendi ziyaretinde gördüğü değeri sahte forma koyar. (Yalnız GET.)
  * Token denetlenmiyor: YALNIZ giriş formunda, var olmayan rastgele bir hesapla
    (``wsv…@example.com``) üç gönderim — token sağlam / token yok / token bozuk. Sağlam
    gönderim CSRF hatası vermiyor ve üçü aynı yanıtı alıyorsa sunucu token'ı hiç
    kontrol etmiyordur. Giriş başarısız olacağından hiçbir durum değişmez.
Hassas formlar (şifre/e-posta değiştirme, silme, transfer) bilerek GÖNDERİLMEZ:
gerçek durum değiştirirler.
"""
from __future__ import annotations
import logging

import random
import re
import string
from difflib import SequenceMatcher
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from websecure.core.analysis import infer_form_method
from websecure.core.reporting import add_result
from .base import BaseScanner

# Durum değiştiren işlem ipuçları (action yolu veya alan adı)
SENSITIVE_ACTION_REGEX = re.compile(
    r"(password|passwd|pwd|email|mail|update|change|edit|delete|remove|transfer|withdraw"
    r"|send|add|create|setting|config|admin)",
    re.IGNORECASE,
)
# Anti-CSRF token alanı / meta etiketi adları
TOKEN_FIELD_REGEX = re.compile(
    r"(csrf|xsrf|token|nonce|authenticity_token|javax\.faces\.ViewState|__RequestVerificationToken)",
    re.IGNORECASE,
)
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_NON_VISIBLE_TYPES = frozenset({"hidden", "submit", "button", "image", "reset", "checkbox", "radio"})
_PASSWORD_NAMES = frozenset({"password", "passwd", "pwd", "pass"})
_SAMESITE_KEYS = ("SameSite", "samesite", "Samesite", "sameSite")
# Token olmayan durum alanları: ASP.NET/JSF ViewState oturumdan bağımsız olabilir ve
# CSRF token'ı değildir; sabit-token karşılaştırmasında gürültü üretirdi.
_NOT_CSRF_TOKEN_RE = re.compile(r"viewstate|eventvalidation|token_?type|recaptcha|captcha",
                                re.IGNORECASE)
# Sunucunun CSRF reddi (sağlam gönderim bunu içeriyorsa test geçersiz: oturum kurulamadı).
_CSRF_ERROR_RE = re.compile(
    r"csrf|xsrf|forgery|(?:token|session)[^<]{0,40}(?:invalid|missing|expired|mismatch)"
    r"|page expired|verification token", re.IGNORECASE)
# Altyapı / bot-koruma / analitik çerezleri kimlik taşımaz: siteler-arası
# gönderilmeleri CSRF'i sömürülebilir yapmaz (Vercel/Cloudflare/AWS LB/GA/FB …).
# circlecoffee 2026-12-11: kimliksiz taramada kavanozda yalnız WAF çerezleri
# (_vcrcs vb.) vardı → "ambient" sayılıp 2 sahte High CSRF üretildi.
_NON_AUTH_COOKIE_RE = re.compile(
    r"^(?:__cf_bm|cf_clearance|__cflb|__cfruid|_cfuvid|_vcrcs|__vercel\w*|_vercel\w*"
    r"|awsalb\w*|awselb\w*|incap_ses\w*|visid_incap\w*|nlbi_\w*|ak_bmsc|bm_\w+|_abck"
    r"|_ga\w*|_gid|_gat\w*|_gcl_\w+|_fbp|_fbc|_hj\w*|_clck|_clsk|ajs_\w+|mp_\w+"
    r"|NEXT_LOCALE|locale|lang|i18n\w*|cookie_?consent\w*|cookieyes\w*|OptanonConsent\w*)$",
    re.IGNORECASE,
)


def _domain_matches(host: str, cookie_domain: str) -> bool:
    d = (cookie_domain or "").lstrip(".").lower()
    return bool(host) and (not d or host == d or host.endswith("." + d))


def _samesite(cookie: Any) -> str:
    getter = getattr(cookie, "get_nonstandard_attr", None)
    if not callable(getter):
        return ""
    return next((str(v).lower() for k in _SAMESITE_KEYS if (v := getter(k))), "")


def auth_cookies(session: Any, host: str) -> List[Any]:
    """Oturumun ``host`` için kimlik taşıyabilecek çerezleri (altyapı/analitik hariç)."""
    host = (host or "").lower()
    jar = getattr(session, "cookies", None)
    try:
        return [c for c in (jar or [])
                if _domain_matches(host, getattr(c, "domain", ""))
                and not _NON_AUTH_COOKIE_RE.match(str(getattr(c, "name", "") or ""))]
    except TypeError:        # cookie jar'ı olmayan/özel oturum
        return []


def cookie_context(session: Any, host: str) -> str:
    """Siteler-arası istekte ortam kimliği: 'ambient' (SameSite=None/özniteliksiz
    kimlik çerezi var → gönderilir), 'samesite' (yalnız Lax/Strict → gönderilmez)
    ya da 'none' (kimlik çerezi gözlenmedi). CSRF ve CSWSH ortak kararı."""
    cookies = auth_cookies(session, host)
    if not cookies:
        return "none"
    return "samesite" if all(_samesite(c) in ("lax", "strict") for c in cookies) else "ambient"


class _FormParser(HTMLParser):
    """Formları (action/method/inputs) ve sayfa-düzeyi CSRF meta token'ını çıkarır.
    Öznitelik sırası/tırnak biçiminden bağımsızdır (regex ayrıştırmanın aksine)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict[str, Any]] = []
        self.meta_token = False          # <meta name="csrf-token"> → JS header ile token
        self._current: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current = {"action": a.get("action", ""), "method": a.get("method", ""), "inputs": []}
            self.forms.append(self._current)
        elif tag in ("input", "textarea", "select") and self._current is not None:
            self._current["inputs"].append({
                "name": a.get("name", ""),
                "type": (a.get("type") or ("text" if tag == "input" else tag)).lower(),
                "value": a.get("value", ""),
            })
        elif tag == "meta" and TOKEN_FIELD_REGEX.search(a.get("name", "")):
            self.meta_token = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def parse_forms(html: str) -> Tuple[List[Dict[str, Any]], bool]:
    """HTML'den (formlar, sayfada CSRF meta token'ı var mı) döndürür."""
    parser = _FormParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception as _swallowed:  # bozuk HTML: o ana kadar okunanlar geçerli
        logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.csrf.parse_forms", _swallowed)
    return parser.forms, parser.meta_token


class CSRFScanner(BaseScanner):
    """Token'sız durum-değiştiren formları cookie/SameSite bağlamıyla değerlendirir."""

    name = "csrf"
    BUCKET = "a05_csrf"

    # -- giriş noktası ---------------------------------------------------------

    def run(self, target: str, **kwargs) -> List[Dict[str, Any]]:
        try:
            page = self.session.get(target, timeout=10)
        except Exception as exc:
            self.logger.debug(f"[CSRF] {target} alınamadı: {exc!r}")
            add_result("meta", {"stage": "csrf", "status": "skipped:fetch-error",
                                "url": target, "reason": type(exc).__name__})
            return []

        forms = [f for f in self._collect_forms(target, getattr(page, "text", "") or "")
                 if f["method"] in _STATE_CHANGING]
        add_result("meta", {"stage": "csrf", "status": "scanned", "url": target,
                            "state_changing_forms": len(forms)})
        if not forms:
            return []

        cookie_ctx = self._cookie_context(target)
        candidates = [self._assess(form, cookie_ctx) for form in forms]
        token_forms = [f for f in forms if f["page"] == target and self._has_token(f)
                       and self._token_field(f)]
        if token_forms:
            candidates += self._active_token_checks(target, token_forms, cookie_ctx)
        findings: List[Dict[str, Any]] = []
        seen: set = set()
        for finding in candidates:
            if finding and (finding["type"], finding["url"]) not in seen:
                seen.add((finding["type"], finding["url"]))
                add_result(self.BUCKET, finding)
                findings.append(finding)
        return findings

    # -- form toplama ----------------------------------------------------------

    def _collect_forms(self, page_url: str, html: str) -> List[Dict[str, Any]]:
        """Hedef sayfadaki + crawler'ın bulduğu (forms_meta) formlar, normalize."""
        parsed, meta_token = parse_forms(html)
        raw: List[Tuple[str, Dict[str, Any], bool]] = [(page_url, f, meta_token) for f in parsed]
        raw += [(url, f, False) for url, f in self._discovered_forms()]

        forms = []
        for src_url, f, header_token in raw:
            inputs = [i for i in (f.get("inputs") or []) if isinstance(i, dict)]
            action = urljoin(src_url, str(f.get("action") or "")) or src_url
            forms.append({
                "action": action,
                "method": infer_form_method(action, inputs, str(f.get("method") or "GET")),
                "inputs": inputs,
                "header_token": header_token,
                "page": src_url,
            })
        return forms

    def _discovered_forms(self) -> Iterable[Tuple[str, Dict[str, Any]]]:
        """forms_meta'nın iki biçimini açar: sayfa sarmalayıcı {"url","forms":[...]}
        ve düz sentetik form {"url","action","method","inputs"}."""
        for entry in (self.results.get("forms_meta") or []):
            if not isinstance(entry, dict):
                continue
            page_url = str(entry.get("url") or "").split("#")[0]
            if isinstance(entry.get("forms"), list):
                yield from ((page_url, f) for f in entry["forms"] if isinstance(f, dict))
            elif "inputs" in entry:
                yield page_url, entry

    # -- değerlendirme ---------------------------------------------------------

    def _cookie_context(self, target: str) -> str:
        """Hedef host için gözlenen cookie'lerin CSRF açısından durumu (bkz. cookie_context)."""
        return cookie_context(self.session, urlparse(target).hostname or "")

    @staticmethod
    def _has_token(form: Dict[str, Any]) -> bool:
        return form["header_token"] or any(
            TOKEN_FIELD_REGEX.search(str(i.get("name") or "")) for i in form["inputs"])

    @staticmethod
    def _is_login_form(form: Dict[str, Any]) -> bool:
        """Tek parola alanı + en fazla bir başka görünür alan (kullanıcı adı/e-posta)."""
        def is_pw(i: Dict[str, Any]) -> bool:
            return str(i.get("type") or "").lower() == "password" or \
                str(i.get("name") or "").lower() in _PASSWORD_NAMES
        visible = [i for i in form["inputs"] if str(i.get("type") or "text").lower() not in _NON_VISIBLE_TYPES]
        return sum(map(is_pw, visible)) == 1 and len(visible) <= 2

    @staticmethod
    def _token_field(form: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Değeri dolu anti-CSRF alanı (ViewState/captcha hariç)."""
        return next((i for i in form["inputs"]
                     if TOKEN_FIELD_REGEX.search(str(i.get("name") or ""))
                     and not _NOT_CSRF_TOKEN_RE.search(str(i.get("name") or ""))
                     and len(str(i.get("value") or "")) >= 8), None)

    @staticmethod
    def _form_key(form: Dict[str, Any]) -> Tuple[str, str, Tuple[str, ...]]:
        return (form["action"], form["method"],
                tuple(sorted(str(i.get("name") or "") for i in form["inputs"])))

    def _active_token_checks(self, target: str, token_forms: List[Dict[str, Any]],
                             cookie_ctx: str) -> List[Dict[str, Any]]:
        from websecure.core.active_verifier import fresh_session
        out: List[Dict[str, Any]] = []
        visitors = []
        try:
            visitors = [fresh_session(self.session) for _ in range(2)]
            pages = []
            for v in visitors:
                r = v.get(target, timeout=10)
                pages.append({self._form_key(f): f for f in
                              self._collect_forms(target, getattr(r, "text", "") or "")
                              if f["page"] == target})
            for form in token_forms:
                tok = self._token_field(form)
                others = [p.get(self._form_key(form)) for p in pages]
                if tok is None or any(o is None for o in others):
                    continue
                vals = {str(tok.get("value"))} | {
                    str((self._token_field(o) or {}).get("value")) for o in others if o}
                if len(vals) == 1:
                    out.append(self._static_token_finding(form, tok, cookie_ctx))
                elif (self._is_login_form(form)
                      and urlparse(form["action"]).hostname == urlparse(target).hostname):
                    # Yalnız hedefin kendi alanına gönderilir (dış kimlik sağlayıcısı = kapsam dışı).
                    out.append(self._login_enforcement(visitors[0], others[0], cookie_ctx))
        except Exception as exc:  # noqa: BLE001 — ağ hatası yalnız aktif kontrolü düşürür
            self.logger.debug(f"[CSRF] aktif token kontrolü: {exc!r}")
        finally:
            for v in visitors:
                v.close()
        return [f for f in out if f]

    def _static_token_finding(self, form: Dict[str, Any], tok: Dict[str, Any],
                              cookie_ctx: str) -> Dict[str, Any]:
        login = self._is_login_form(form)
        severity = ({"ambient": "Low"} if login else
                    {"ambient": "Medium", "samesite": "Low"}).get(cookie_ctx, "Info")
        return self.create_finding(
            type="CSRF — Static Anti-CSRF Token", url=form["action"], severity=severity,
            details=(f"Anti-CSRF field '{tok.get('name')}' has the SAME value for two independent "
                     "cookie-less visitors and the scanner's session — it is not bound to the "
                     "user's session, so an attacker can copy it into a forged form."
                     + (" (login form)" if login else "")),
            evidence={"method": form["method"], "token_field": tok.get("name"),
                      "token_prefix": str(tok.get("value"))[:6] + "…",
                      "observations": 3, "cookie_context": cookie_ctx},
            # Orta güven: sunucunun bu değeri başka oturumdan KABUL ettiği gönderilmeden
            # (durum değişir) kanıtlanamaz; önbellekli sayfa da aynı değeri dağıtabilir.
            method=form["method"], location="Form", confidence="Medium",
            severity_locked=severity != "Medium",
        )

    @staticmethod
    def _login_payload(form: Dict[str, Any], tok_name: str, mode: str) -> Dict[str, str]:
        """Var olmayan rastgele hesap; mode: intact / missing / tampered token."""
        rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
        data: Dict[str, str] = {}
        for i in form["inputs"]:
            name, typ = str(i.get("name") or ""), str(i.get("type") or "text").lower()
            if not name or typ in ("submit", "button", "image", "reset"):
                continue
            if name == tok_name:
                if mode == "missing":
                    continue
                val = str(i.get("value") or "")
                data[name] = val if mode == "intact" else val[::-1] if len(set(val)) > 1 \
                    else "x" + val[1:]
            elif typ == "password" or name.lower() in _PASSWORD_NAMES:
                data[name] = "Wsv!" + rnd
            elif typ == "hidden":
                data[name] = str(i.get("value") or "")
            else:
                data[name] = f"wsv{rnd}@example.com"
        return data

    def _login_enforcement(self, visitor: Any, form: Dict[str, Any],
                           cookie_ctx: str) -> Optional[Dict[str, Any]]:
        tok = self._token_field(form)
        if tok is None:
            return None
        name = str(tok.get("name"))
        resp = {}
        for mode in ("intact", "missing", "tampered"):
            r = visitor.post(form["action"], data=self._login_payload(form, name, mode),
                             timeout=10, allow_redirects=False)
            resp[mode] = (r.status_code, getattr(r, "text", "") or "")
        st0, body0 = resp["intact"]
        if st0 in (403, 419) or _CSRF_ERROR_RE.search(body0):
            return None            # sağlam gönderim bile reddedildi → oturum kurulamadı
        for mode in ("missing", "tampered"):
            st, body = resp[mode]
            if st != st0 or _CSRF_ERROR_RE.search(body):
                return None
            if SequenceMatcher(None, body0[:4000], body[:4000]).ratio() < 0.90:
                return None
        severity = {"ambient": "Low"}.get(cookie_ctx, "Info")
        return self.create_finding(
            type="CSRF — Token Not Validated", url=form["action"], severity=severity,
            details=(f"Login form field '{name}' is not checked by the server: an invalid-login "
                     "request without the token, and one with a tampered token, got the same "
                     "response as with the real token. CSRF protection is likely disabled "
                     "application-wide — forms that look protected may not be."),
            evidence={"method": form["method"], "token_field": name, "status": st0,
                      "variants": ["intact", "missing", "tampered"],
                      "cookie_context": cookie_ctx},
            method=form["method"], location="Form", confidence="High", verified=True,
            severity_locked=True,
        )

    def _assess(self, form: Dict[str, Any], cookie_ctx: str) -> Optional[Dict[str, Any]]:
        if self._has_token(form):
            return None
        if self._is_login_form(form):
            type_, severity = "Login CSRF", {"ambient": "Low"}.get(cookie_ctx, "Info")
            reason = "Login form has no anti-CSRF token (attacker can log the victim into an attacker account)."
        elif SENSITIVE_ACTION_REGEX.search(urlparse(form["action"]).path) or any(
                SENSITIVE_ACTION_REGEX.search(str(i.get("name") or "")) for i in form["inputs"]):
            type_, severity = "CSRF", {"ambient": "Medium", "samesite": "Low"}.get(cookie_ctx, "Info")
            reason = "State-changing form has no anti-CSRF token."
        else:
            return None

        context_note = {
            "ambient": "Session cookies without SameSite=Lax/Strict are sent cross-site.",
            "samesite": "Only SameSite=Lax/Strict cookies observed — cross-site POST is sent without them (mitigated).",
            "none": "No cookie-based session observed for this host — not exploitable as observed.",
        }[cookie_ctx]
        return self.create_finding(
            type=type_, url=form["action"], severity=severity,
            details=f"{reason} {context_note}",
            evidence={"method": form["method"],
                      "fields": [str(i.get("name") or "") for i in form["inputs"]][:15],
                      "cookie_context": cookie_ctx},
            method=form["method"], location="Form", confidence="High",
            # Şiddet bağlama göre hesaplandı; CVSS tip-eşlemesi (CSRF → High) şişirmesin.
            severity_locked=severity != "Medium",
        )


def run_scan(url: str, session, results: Dict[str, Any], debug: bool = False, **_kwargs) -> List[Dict[str, Any]]:
    """Faz/CLI giriş noktası (geri uyumlu imza)."""
    return CSRFScanner(session=session, results=results, debug=debug).run(url)


run = run_scan
