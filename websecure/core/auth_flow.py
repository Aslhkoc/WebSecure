from __future__ import annotations
from websecure.core.http import auth_phase, hardened_session
from websecure.core.auth.providers import create_twofactor_provider, read_2fa_config
import logging
import re
import time
import json
import imaplib
from abc import ABC, abstractmethod
from importlib.util import find_spec
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Pattern
from urllib.parse import urljoin, urlparse
from datetime import datetime, timezone
from email.parser import BytesParser

import requests

__all__ = [
    "smart_login",
    "login",
    "ensure_session",
    "install_auth_retry_adapter",
    "run_auth_flow",
    "run_auto_signup",
    "run_device_code_flow",
    "playwright_login",
    "build_role_sessions",
    "_webdriver_login",
    "_sync_driver_cookies_to_session",
    "extract_csrf",
]

# -----------------------------------------------------------------------------
# Opsiyonel Selenium - varlık kontrolü
# -----------------------------------------------------------------------------

def _mod_available(mod: str) -> bool:
    try:
        return find_spec(mod) is not None
    except (ModuleNotFoundError, ValueError):
        return False

def _import_attr(mod: str, name: str) -> Optional[Any]:
    # MAINLINK v1: dual import (core.* -> fallback to top-level)
    candidates = [mod]
    if mod.startswith('core.'):
        candidates.append(mod.split('.', 1)[1])
    for m in candidates:
        if _mod_available(m):
            try:
                module = __import__(m, fromlist=[name])
                return getattr(module, name, None) if hasattr(module, name) else None
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "core.auth_flow._import_attr", _swallowed)
                continue
    return None

By = _import_attr("selenium.webdriver.common.by", "By")
WebDriverWait = _import_attr("selenium.webdriver.support.ui", "WebDriverWait")
EC = _import_attr("selenium.webdriver.support.expected_conditions", "presence_of_element_located")
# Not: EC içinden fonksiyonlar çok; burada presence_of_element_located’a erişim teyidi yeter.
_has_selenium = all(v is not None for v in (By, WebDriverWait, EC))

def _safe_get_cookies(driver) -> list:
    try:
        return driver.get_cookies() if hasattr(driver, "get_cookies") else []
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "core.auth_flow._safe_get_cookies", _swallowed)
        return []

# -----------------------------------------------------------------------------
# İç import yardımcıları (opsiyonel modüller)
# -----------------------------------------------------------------------------

def _import_optional(module: str, names: Iterable[str]) -> List[Optional[Any]]:
    # MAINLINK v1: dual import (core.* -> fallback to top-level) and merge hits
    candidates = [module]
    if module.startswith('core.'):
        candidates.append(module.split('.', 1)[1])
    out: List[Optional[Any]] = [None for _ in names]
    for modname in candidates:
        if not _mod_available(modname):
            continue
        mod = __import__(modname, fromlist=list(names))
        for i, n in enumerate(names):
            if out[i] is None and hasattr(mod, n):
                out[i] = getattr(mod, n)
    return out

# -----------------------------------------------------------------------------
# Yardımcılar
# -----------------------------------------------------------------------------

def _is_http_url(u: str) -> bool:
    if not u:
        return False
    p = urlparse(u)
    return p.scheme in ("http", "https") and bool(p.netloc)

_INPUT_TAG_RX = re.compile(r"<input\b[^>]*>", re.I)
_ATTR_QUOTED_RX = re.compile(r"""([\w:-]+)\s*=\s*(["'])(.*?)\2""", re.S)
_ATTR_BARE_RX = re.compile(r"""([\w:-]+)\s*=\s*([^\s"'>]+)""")
_USER_NAME_HINTS = ("user", "login", "email", "mail", "account", "kullanici", "eposta")


def _input_attrs(tag: str) -> Dict[str, str]:
    """Bir <input> etiketinin özniteliklerini SIRADAN BAĞIMSIZ çıkar."""
    attrs = {k.lower(): v for k, _q, v in _ATTR_QUOTED_RX.findall(tag)}
    for k, v in _ATTR_BARE_RX.findall(tag):
        attrs.setdefault(k.lower(), v)
    return attrs


def _infer_login_fields(html: str) -> tuple[Optional[str], Optional[str]]:
    """Login formundaki gerçek (kullanıcı, parola) alan ADLARINI çıkar.

    [Fix] Eski regex ``type``'ın ``name``'den ÖNCE yazılmasını şart koşuyordu;
    ``<input name="pwd" type="password">`` gibi yaygın sırayı hiç yakalamıyordu.
    Artık öznitelikler sıradan bağımsız ayrıştırılır.
    """
    if not html:
        return (None, None)
    inputs = [_input_attrs(t) for t in _INPUT_TAG_RX.findall(html)]
    pwd_name = next(
        (a["name"] for a in inputs
         if a.get("name") and (a.get("type") or "").lower() == "password"),
        None,
    )
    best: Optional[str] = None
    best_score = 0
    for a in inputs:
        name = a.get("name")
        typ = (a.get("type") or "text").lower()
        if not name or name == pwd_name or typ not in ("text", "email", "tel"):
            continue
        score = 1
        if typ == "email":
            score = 3
        elif any(h in name.lower() for h in _USER_NAME_HINTS):
            score = 2
        if score > best_score:
            best, best_score = name, score
    return (best, pwd_name)


def _profile_credentials(cfg: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """auth.profiles[0] → (kullanıcı, parola); yoksa auth.username/password."""
    auth = (cfg or {}).get("auth") or {}
    profs = auth.get("profiles") if isinstance(auth.get("profiles"), list) else []
    p0 = profs[0] if profs and isinstance(profs[0], dict) else {}
    user = p0.get("username") or auth.get("username")
    pwd = p0.get("password") or auth.get("password")
    return (str(user) if user else None, str(pwd) if pwd else None)


# Sihirbazın/konfigürasyonun doldurmadan bıraktığı yer-tutucu kimlik değerleri.
_AUTH_PLACEHOLDERS: frozenset = frozenset({
    "", "kullanici_adi", "kullanici", "sifre", "parola",
    "username", "password", "user", "pass",
})


def _is_placeholder_auth(user: str, pwd: str, login_url: str) -> bool:
    """Sihirbaz/konfig GERÇEK kimlik mi yoksa yer-tutucu mu girdi?"""
    return (
        not user or not pwd
        or user.strip().lower() in _AUTH_PLACEHOLDERS
        or pwd.strip().lower() in _AUTH_PLACEHOLDERS
        or "hedef-site" in (login_url or "").lower()
    )


def normalize_auth_config(cfg: Dict[str, Any]) -> bool:
    """``authenticated.auth_profiles[0]`` (sihirbaz + Playwright'in okuduğu tek yer)
    bilgilerini istek-tabanlı giriş stratejisinin okuduğu ``auth.login`` + ``auth.profiles``
    alanlarına köprüler. Böylece kimlikli tarama yalnız tarayıcıya bağlı kalmaz;
    oturum tarama sırasında düşerse (süre dolumu / /logout) requests ile sessizce
    yeniden giriş yapılır. Yer-tutucu profil (KULLANICI_ADI/SIFRE/hedef-site) atlanır.
    Döner: köprü kuruldu mu."""
    if not isinstance(cfg, dict):
        return False
    profiles = (((cfg.get("authenticated") or {}).get("auth_profiles"))
                or ((cfg.get("auth") or {}).get("auth_profiles")) or [])
    p0 = profiles[0] if profiles and isinstance(profiles[0], dict) else {}
    user = (p0.get("username") or "").strip()
    pwd = (p0.get("password") or "").strip()
    login_url = (p0.get("login_url") or "").strip()
    if _is_placeholder_auth(user, pwd, login_url):
        return False

    auth = cfg.setdefault("auth", {})
    # Mevcut elle yapılandırmayı EZME — yalnız boşsa doldur.
    login = auth.setdefault("login", {})
    bridged = False
    if not login.get("url") and login_url:
        login["url"] = login_url
        login.setdefault("method", p0.get("method") or "POST")
        if p0.get("username_field"):
            login["username_field"] = p0["username_field"]
        if p0.get("password_field"):
            login["password_field"] = p0["password_field"]
        bridged = True
    if not auth.get("profiles"):
        auth["profiles"] = [{"username": user, "password": pwd}]
        bridged = True
    # Başarı göstergesi varsa ipuçlarına ekle.
    _succ = (p0.get("success_indicator") or "").strip()
    if _succ and _succ not in (auth.get("success") or []):
        auth.setdefault("success", []).append(_succ)
    return bridged


def scan_credentials(cfg: Dict[str, Any]) -> Dict[str, str]:
    """Taramanın GERÇEK (yer-tutucu olmayan) giriş kimliğini tek biçimde döndürür:
    ``{"username", "password", "email", "login_url"}`` — hiçbiri yoksa boş dict.

    GEREKÇE (entegrasyon): Oturum tarayıcısı gibi, davranışı görmek için KENDİSİ
    giriş yapan tarayıcılar kimlik verilmezse ``test/test`` ile deniyordu →
    kullanıcının girdiği hesap hiç kullanılmıyor, canlı izlemede "testuser ile
    deneniyor, başarısız" görünüyordu. Bu yardımcı, kimlik bilgisini TEK yerden
    (önce ``authenticated.auth_profiles[0]``, sonra ``auth.login``/``auth.profiles``)
    çözüp o tarayıcılara geçirmek içindir. Yer-tutucu (KULLANICI_ADI/SIFRE/
    hedef-site) atlanır → o zaman tarayıcı eski güvenli ``test/test`` zayıf-kimlik
    denemesine döner (bu ayrı ve meşru bir test)."""
    if not isinstance(cfg, dict):
        return {}
    profiles = (((cfg.get("authenticated") or {}).get("auth_profiles"))
                or ((cfg.get("auth") or {}).get("auth_profiles")) or [])
    p0 = profiles[0] if profiles and isinstance(profiles[0], dict) else {}
    user = (p0.get("username") or "").strip()
    pwd = (p0.get("password") or "").strip()
    login_url = (p0.get("login_url") or "").strip()
    if _is_placeholder_auth(user, pwd, login_url):
        # auth.login / auth.profiles köprüsünden de dene (elle yapılandırma).
        auth = (cfg.get("auth") or {})
        prof = (auth.get("profiles") or [{}])
        prof0 = prof[0] if prof and isinstance(prof[0], dict) else {}
        user = (prof0.get("username") or auth.get("username") or "").strip()
        pwd = (prof0.get("password") or auth.get("password") or "").strip()
        login_url = ((auth.get("login") or {}).get("url") or "").strip()
        if _is_placeholder_auth(user, pwd, login_url):
            return {}
    out = {"username": user, "password": pwd}
    if "@" in user:
        out["email"] = user
    if login_url:
        out["login_url"] = login_url
    return out


def _has_password_key(data: Dict[str, Any]) -> bool:
    return any(("pass" in str(k).lower() or "pwd" in str(k).lower()) for k in (data or {}))

# -----------------------------------------------------------------------------
# Başarı göstergeleri
# -----------------------------------------------------------------------------

_DEFAULT_SUCCESS_HINTS: Tuple[Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:logout|log\s*out|sign[\s-]?out|çıkış)\b"),
    re.compile(r"(?i)\b(?:my\s*account|profile|dashboard|hesabım|profil)\b"),
)

# Açık login-BAŞARISIZLIK göstergeleri. Bir Set-Cookie session/auth cookie'si
# tek başına kimlik doğrulaması KANITI DEĞİLDİR — sunucular login sayfasında ve
# yanlış-kimlikli denemede de anonim session cookie verir. Yanıtta bu kalıplardan
# biri varsa, cookie'ye bakıp "authenticated" demeyiz (yanlış-pozitif auth fix).
_DEFAULT_FAILURE_HINTS: Tuple[Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:invalid|incorrect|wrong|bad)\b[^<>\n]{0,40}\b(?:password|user\s*name|username|credential|login|email|e-?mail)\b"),
    re.compile(r"(?i)\b(?:login|authentication|sign[\s-]?in)\b[^<>\n]{0,24}\b(?:failed|unsuccessful|denied|error|invalid)\b"),
    re.compile(r"(?i)(?:ge[çc]ersiz|hatal[ıi])\s+(?:kullan[ıi]c[ıi]|[şs]ifre|parola|giri[şs]|e-?posta)"),
    re.compile(r"(?i)kullan[ıi]c[ıi]\s*ad[ıi]\s*(?:veya|ya\s*da|/)\s*(?:[şs]ifre|parola)"),
    re.compile(r"(?i)\b(?:bad\s+credentials|access\s+denied|unauthor[iı]zed)\b"),
)


def _looks_login_failure(text: str) -> bool:
    """Yanıt gövdesi açık bir login-başarısızlık mesajı içeriyor mu?"""
    src = text or ""
    return any(rx.search(src) for rx in _DEFAULT_FAILURE_HINTS)

def _safe_compile_marker(s: str) -> Optional[Pattern[str]]:
    """İleri düzey regex içerenleri düz metin olarak işler; çökme yok, sessizlik yok."""
    if not isinstance(s, str) or not s.strip():
        return None
    # Basit: sadece harf/rakam/boşluk gibi durumlarda doğrudan escape ile derle
    simple = re.fullmatch(r"[A-Za-z0-9_\-\s\.:/]+", s) is not None
    return re.compile(re.escape(s), re.I) if not (s.startswith("(?") or not simple) else None

def _compile_success_hints(cfg: Optional[Dict[str, Any]]) -> Tuple[Pattern[str], ...]:
    hints: List[Pattern[str]] = list(_DEFAULT_SUCCESS_HINTS)
    markers = (((cfg or {}).get("auth") or {}).get("success_markers") or [])
    for m in markers:
        rx = _safe_compile_marker(m)
        if rx:
            hints.append(rx)
    # uniq
    uniq: List[Pattern[str]] = []
    seen = set()
    for rx in hints:
        if rx.pattern in seen:
            continue
        uniq.append(rx)
        seen.add(rx.pattern)
    return tuple(uniq)

def _looks_authenticated(text: str, resp: Optional[requests.Response] = None,
                         hints: Optional[Tuple[Pattern[str], ...]] = None) -> bool:
    src = text or ""
    # Güçlü pozitif: gövdedeki açık kimlik-doğrulanmış-durum işaretleri.
    for rx in (hints or _DEFAULT_SUCCESS_HINTS):
        if rx.search(src):
            return True
    # Zayıf sinyal: yeni atanmış session/auth cookie. TEK BAŞINA kanıt değil —
    # sunucu anonim/başarısız denemede de cookie verir. Yalnızca gövdede açık bir
    # login-başarısızlık mesajı YOKKEN kabul et (yanlış-kimlik + anonim-cookie →
    # sahte "authenticated" hatasını önler; gerçek girişte FN yaratmaz).
    if resp is not None and not _looks_login_failure(src):
        sc = resp.headers.get("Set-Cookie", "")
        if any(k for k in sc.split(",") if ("session" in k.lower() or "auth" in k.lower())):
            return True
    return False

# -----------------------------------------------------------------------------
# Cookie senkronizasyonu
# -----------------------------------------------------------------------------

def _sync_driver_cookies_to_session(driver, session: requests.Session, base_url: Optional[str] = None) -> None:
    if not driver:
        return
    cookies = driver.get_cookies() if hasattr(driver, "get_cookies") else []
    for c in cookies or []:
        name = c.get("name"); value = c.get("value")
        if not name:
            continue
        # Güvenli: domain/path set etmeden basit ekleme (driver alanları sorun çıkarabiliyor)
        session.cookies.set(str(name), str(value))


# -----------------------------------------------------------------------------
# CSRF çıkarımı (DOM-first; regex fallback)
# -----------------------------------------------------------------------------

_CSRF_NAMES = ("csrf", "_csrf", "csrf_token", "csrfmiddlewaretoken", "xsrf", "xsrf_token",
               "_xsrf", "authenticity_token", "__RequestVerificationToken")

def _extract_csrf_dom(html_text: str) -> Optional[str]:
    # selectolax
    if _mod_available("selectolax.parser"):
        HTMLParser = _import_attr("selectolax.parser", "HTMLParser")
        tree = HTMLParser(html_text or "")
        if tree:
            for n in _CSRF_NAMES:
                el = tree.css_first(f'input[name="{n}"], input[id="{n}"]')
                if el:
                    val = el.attributes.get("value")
                    if val:
                        return val
    # lxml
    if _mod_available("lxml.html") or _mod_available("lxml"):
        lxml_html = _import_attr("lxml", "html") or _import_attr("lxml.html", "fromstring")
        # lxml.html.fromstring erişimi:
        if hasattr(lxml_html, "fromstring"):
            root = lxml_html.fromstring(html_text or "")
            for n in _CSRF_NAMES:
                if hasattr(root, "cssselect"):
                    try:
                        els = root.cssselect(f'input[name="{n}"], input#{n}')
                    except ImportError:
                        # cssselect package not installed — fall through to regex
                        break
                    if els:
                        val = els[0].get("value")
                        if val:
                            return val
    return None

def _extract_csrf_regex(html_text: str) -> Optional[str]:
    # Tek kaynak: _CSRF_NAMES (DOM ekstraktörüyle aynı havuz). Hem name→value hem
    # value→name sırası, ayrıca <meta name="csrf*"> kapsanır (auth_manager parity:
    # tek CSRF çıkarımı bu fonksiyonda birleşti). value pozisyonu esnek ([^>]*) →
    # name/value arasında type="hidden" gibi attribute olsa da yakalar.
    html = html_text or ""
    _alt = "|".join(re.escape(n) for n in _CSRF_NAMES)
    # name-before-value (en yaygın)
    m = re.search(
        rf'(?is)(?:name|id)\s*=\s*["\'](?:{_alt})["\'][^>]*?\bvalue\s*=\s*["\']([^"\']+)["\']',
        html,
    )
    if m:
        return m.group(1)
    # value-before-name
    m = re.search(
        rf'(?is)\bvalue\s*=\s*["\']([^"\']+)["\'][^>]*?\bname\s*=\s*["\'](?:{_alt})["\']',
        html,
    )
    if m:
        return m.group(1)
    # meta etiketi (Rails/Laravel: <meta name="csrf-token" content="...">)
    m = re.search(
        r'(?is)<meta[^>]+name\s*=\s*["\']csrf[^"\']*["\'][^>]*\bcontent\s*=\s*["\']([^"\']+)["\']',
        html,
    )
    if m:
        return m.group(1)
    return None

def extract_csrf(html_text: str) -> Optional[str]:
    # Empty/whitespace input has no token — return early so the lxml-based DOM
    # parser is never handed an empty document (raises ParserError otherwise).
    if not html_text or not html_text.strip():
        return None
    ext, = _import_optional("websecure.core.analysis", ["extract_csrf"])
    if callable(ext):
        v = ext(html_text)  # type: ignore[misc]
        if v:
            return v
    return _extract_csrf_dom(html_text) or _extract_csrf_regex(html_text)

# -----------------------------------------------------------------------------
# Selenium yardımcıları
# -----------------------------------------------------------------------------

def _find_first(driver, selectors: List[Tuple[Any, str]], timeout: int = 8):
    if not (driver and _has_selenium):
        return None
    # İstisna atmayan yol: find_elements ile ilk eşleşeni döndür
    for by, sel in selectors:
        if hasattr(driver, "find_elements"):
            found = driver.find_elements(by, sel)  # type: ignore[arg-type]
            if found:
                return found[0]
    return None

def _click_safe(el) -> bool:
    if el is None:
        return False
    if hasattr(el, "click"):
        el.click()
        return True
    if hasattr(el, "submit"):
        el.submit()
        return True
    return False

def _type_safe(el, text: str) -> bool:
    if el is None:
        return False
    if hasattr(el, "clear"):
        el.clear()
    if hasattr(el, "send_keys"):
        el.send_keys(text)
        return True
    return False

def _flow_dsl_steps(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Login akış adımları: ``auth.flow_dsl`` (öncelikli) ya da ``settings.flow_dsl``."""
    cfg = config or {}
    steps = ((cfg.get("auth") or {}).get("flow_dsl")
             or (cfg.get("settings") or {}).get("flow_dsl") or [])
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _run_flow_dsl(driver, config: Dict[str, Any], debug: bool = False) -> int:
    """Config'teki çok-adımlı login akışını (navigate/type/click/wait) çalıştır.

    ``type`` değerlerinde ``{username}`` / ``{password}`` yer tutucuları profil
    kimlik bilgileriyle doldurulur (parolayı adımlara düz yazmak gerekmez).
    Çalıştırılan adım sayısını döndürür.
    """
    if not (driver and _has_selenium):
        return 0
    flow_steps = _flow_dsl_steps(config)
    p_user, p_pass = _profile_credentials(config)
    executed = 0
    for step in flow_steps:
        executed += 1
        if "type" in step and isinstance(step.get("type"), dict):
            raw_val = str(step["type"].get("value", ""))
            step = {"type": {**step["type"],
                             "value": raw_val.replace("{username}", p_user or "")
                                             .replace("{password}", p_pass or "")}}
        try:
            if "navigate" in step and hasattr(driver, "get"):
                url = step["navigate"]
                base = getattr(driver, "current_url", "")
                driver.get(url if _is_http_url(str(url)) else urljoin(str(base), str(url)))
                if debug:
                    logging.debug(f"[flow_dsl] Navigate -> {url}")
            elif "type" in step:
                selector = step["type"]["selector"]
                el = _find_first(driver, [(By.CSS_SELECTOR, selector)], timeout=6)  # type: ignore[arg-type]
                if _type_safe(el, step["type"]["value"]) and debug:
                    logging.debug(f"[flow_dsl] Type -> {selector}")
            elif "click" in step:
                selector = step["click"]["selector"]
                el = _find_first(driver, [(By.CSS_SELECTOR, selector)], timeout=6)  # type: ignore[arg-type]
                if _click_safe(el) and debug:
                    logging.debug(f"[flow_dsl] Click -> {selector}")
            elif "wait" in step:
                # İstisnasız bekleme: element görünüp görünmediğine hızlı bak ve geç
                selector = step["wait"]["selector"]
                _ = _find_first(driver, [(By.CSS_SELECTOR, selector)], timeout=int(step["wait"].get("timeout", 8)))  # type: ignore[arg-type]
                if debug:
                    logging.debug(f"[flow_dsl] Wait-ish -> {selector}")
        except Exception as exc:
            # Bozuk/eksik adım (selector yok, sayfa açılamadı...) tüm login'i
            # çökertmesin — uyar ve sıradaki adıma geç.
            logging.warning(f"[flow_dsl] Adım {executed} atlandı ({type(exc).__name__}): {step!r:.120}")
    return executed

# -----------------------------------------------------------------------------
# WebDriver ile sezgisel form login
# -----------------------------------------------------------------------------

def _merge_selectors(defaults: List[str], extra: Iterable[str]) -> List[str]:
    return list(dict.fromkeys([*defaults, *list(extra or [])]))

def _webdriver_login(
    driver,
    base_url: str,
    username: str,
    password: str,
    login_url: Optional[str] = None,
    debug: bool = False,
    selectors: Optional[Dict[str, Iterable[str]]] = None,
) -> bool:
    if not (driver and _has_selenium):
        return False

    target = login_url or urljoin((base_url or "").rstrip("/") + "/", "login")
    if not _is_http_url(target):
        return False
    if hasattr(driver, "get"):
        driver.get(target)

    user_sel = _merge_selectors(
        ["input[name='username']", "input[name='email']", "input#username", "input#email",
         "input[type='email']", "input[type='text']"],
        (selectors or {}).get("username", []))
    pass_sel = _merge_selectors(
        ["input[name='password']", "input#password", "input[type='password']"],
        (selectors or {}).get("password", []))
    submit_sel = _merge_selectors(
        ["button[type='submit']", "input[type='submit']", "button[class*='login']"],
        (selectors or {}).get("submit", []))

    def _q(sel_list: List[str]):
        if not _has_selenium:
            return None
        for s in sel_list:
            if hasattr(driver, "find_elements"):
                els = driver.find_elements(By.CSS_SELECTOR, s)  # type: ignore[arg-type]
                if els:
                    return els[0]
        return None

    uel = _q(user_sel)
    pel = _q(pass_sel)
    sel = _q(submit_sel)
    if not (uel and pel and sel):
        return False

    _ = _type_safe(uel, username)
    _ = _type_safe(pel, password)
    _ = _click_safe(sel)

    page = getattr(driver, "page_source", "") or ""
    return _looks_authenticated(page)

# -----------------------------------------------------------------------------
# Requests tabanlı login / session yardımcıları
# -----------------------------------------------------------------------------

def extract_csrf_legacy(html: str, *, field_names: Iterable[str] = ("csrf", "_csrf", "csrf_token")) -> Optional[str]:
    for name in field_names:
        m = re.search(rf'name=["\']{re.escape(name)}["\'][^>]*value=["\']([^"\']+)["\']', html, re.I)
        if m:
            return m.group(1)
    return None

def _apply_bearer(session: requests.Session, token: Optional[str]) -> None:
    if not token:
        return
    session.headers["Authorization"] = token if token.lower().startswith("bearer ") else f"Bearer {token}"

def login(session: requests.Session, config: Dict[str, Any]) -> Dict[str, Any]:
    auth = (config.get("auth") or {})
    login_url = (auth.get("login_url") or "").strip()
    user = (auth.get("username") or "").strip()
    pwd = (auth.get("password") or "").strip()
    if not (_is_http_url(login_url) and user and pwd):
        raise ValueError("auth.login_url/username/password zorunlu ve geçerli bir URL gerekli.")

    csrf = None
    csrf_get = (auth.get("csrf_get") or "").strip()
    if _is_http_url(csrf_get):
        r0 = session.get(csrf_get, timeout=20)
        csrf = extract_csrf(r0.text) or extract_csrf_legacy(r0.text)

    data = {auth.get("username_field", "username"): user,
            auth.get("password_field", "password"): pwd}
    if csrf:
        for k in _CSRF_NAMES:
            data.setdefault(k, csrf)

    method = (auth.get("method") or "POST").upper()
    if method == "GET":
        r = session.get(login_url, params=data, timeout=20, allow_redirects=True)
    else:
        r = session.post(login_url, data=data, timeout=20, allow_redirects=True)

    if r.status_code >= 400:
        raise RuntimeError(f"Giriş başarısız: {r.status_code}")

    token: Optional[str] = None
    auth_hdr = r.headers.get("Authorization")
    if auth_hdr:
        token = auth_hdr

    if not token:
        ctype = r.headers.get("Content-Type", "")
        if "application/json" in ctype.lower():
            j = r.json()
            for k in ("token", "access_token", "jwt", "id_token"):
                if isinstance(j.get(k), str) and j[k]:
                    token = j[k]
                    break

    if not token:
        m = re.search(r"eyJ[a-zA-Z0-9_\-]+?\.[a-zA-Z0-9_\-]+?\.[a-zA-Z0-9_\-]+", r.text or "")
        if m:
            token = m.group(0)

    _apply_bearer(session, token)

    if not getattr(session, "base_url", None):
        session.base_url = login_url.rsplit("/", 1)[0]  # type: ignore[attr-defined]
    if not getattr(session, "check_url", None):
        session.check_url = auth.get("auth_check_url") or getattr(session, "base_url", None)  # type: ignore[attr-defined]

    return {"user": user, "token": (session.headers.get("Authorization") if token else None)}


def ensure_session(session: requests.Session, config: Optional[Dict[str, Any]] = None) -> bool:
    cfg = (config or {}).get("auth", {}) if config is not None else {}
    check_url = cfg.get("auth_check_url") or getattr(session, "check_url", None) or "/profile"
    if not _is_http_url(str(check_url)):
        return False
    r = session.get(str(check_url), timeout=10, allow_redirects=False)
    if not (200 <= r.status_code < 300):
        return False
    marker = cfg.get("valid_marker")
    return (marker in (r.text or "")) if marker else True


# -----------------------------------------------------------------------------
# Token yenileme ve 401 retry
# -----------------------------------------------------------------------------

def _refresh_token(session: requests.Session, cfg: Dict[str, Any]) -> bool:
    auth = (cfg.get("auth") or {})
    refresh = (auth.get("refresh") or {})
    url = (refresh.get("url") or "").strip()
    if not _is_http_url(url):
        return False
    method = (refresh.get("method") or "POST").upper()
    data = refresh.get("data") or {}
    headers = refresh.get("headers") or {}

    r = session.request(
        method, url,
        data=None if method == "GET" else data,
        params=data if method == "GET" else None,
        headers=headers, timeout=20,
    )
    if r.status_code // 100 != 2:
        return False

    ctype = r.headers.get("Content-Type", "")
    j = r.json() if "application/json" in ctype.lower() else {}
    token = j.get(refresh.get("token_field") or "access_token")
    if token:
        _apply_bearer(session, token)
    return bool(token)

def _path_of(u: str) -> str:
    try:
        return (urlparse(str(u)).path or "/").rstrip("/") or "/"
    except Exception as _swallowed:
        logger.debug("%s yutuldu: %r", "core.auth_flow._path_of", _swallowed)
        return ""


_LOGOUT_PATH_RX = re.compile(r"(?i)/(?:log|sign)[-_]?(?:out|off)(?:[/._?]|$)|/(?:cikis|exit)(?:[/._?]|$)")


def _login_paths(cfg: Dict[str, Any]) -> Tuple[str, ...]:
    """Yapılandırmadaki giriş sayfası yolları (iki şema: auth.login_url | auth.login.url)."""
    auth = (cfg or {}).get("auth") or {}
    raw = [auth.get("login_url"), (auth.get("login") or {}).get("url")]
    raw += list(auth.get("login_paths") or [])
    return tuple(p for p in {_path_of(r) for r in raw if r} if p)


class SessionReauthGuard:
    """Kimlikli taramada oturum düşmesini yakalayıp yeniden giriş yapan istek sarmalayıcı.

    Oturum süresi dolunca ya da tarayıcı ``/logout``'a dokununca sonraki her istek
    giriş sayfasına yönlenir; korumasız taramada giriş arkasındaki tüm açıklar
    SESSİZCE kaçar. Koruyucu her yanıtta "oturum düştü" işaretlerine bakar:

      * giriş sayfasına yönlendirme (takip edilmiş ``history`` ya da ``Location``),
      * ``401``,
      * yapılandırılmış ``auth.logged_out_marker`` (regex) gövdede.

    İşaret görülünce (yanlış tetiği önlemek için) ``auth_check_url`` ile oturumun
    GERÇEKTEN düştüğü doğrulanır, sonra yeniden giriş yapılıp istek BİR KEZ
    tekrarlanır. Thread-güvenli (nesil sayacı: aynı düşüşe tek giriş), üst sınırlı
    (``auth.max_relogins``), giriş isteklerinin kendisi ve isteğe özel
    ``Authorization``/``Cookie`` başlığı taşıyan (bilerek kurcalayan) istekler muaf.
    """

    _CHECK_TTL = 2.0

    def __init__(self, session: requests.Session, cfg: Dict[str, Any], orig: Callable[..., Any]):
        import threading
        auth = (cfg or {}).get("auth") or {}
        self._session = session
        self._cfg = cfg
        self._orig = orig
        self._lock = threading.Lock()
        self._local = threading.local()
        self.relogin: Optional[Callable[[], bool]] = None
        self.check_url: Optional[str] = auth.get("auth_check_url") or None
        self.login_paths = _login_paths(cfg)
        self.logout_paths = tuple(_path_of(p) for p in (auth.get("logout_paths") or []) if p)
        marker = auth.get("logged_out_marker")
        self._marker = _safe_compile_marker(str(marker)) if marker else None
        self._max = int(auth.get("max_relogins", 100) or 0)
        self._generation = 0
        self._checked_at = 0.0
        self._checked_ok = False
        self.stats: Dict[str, Any] = {"relogins": 0, "relogin_failures": 0,
                                      "drops_detected": 0, "exhausted": False}

    # -- tespit ---------------------------------------------------------------
    def _is_login_path(self, u: str) -> bool:
        return bool(self.login_paths) and _path_of(u) in self.login_paths

    def _is_logout_request(self, u: str) -> bool:
        path = _path_of(u)
        return bool(_LOGOUT_PATH_RX.search(path + "/")) or path in self.logout_paths

    def _signals_logout(self, url: str, kwargs: Dict[str, Any], resp: Any) -> bool:
        if resp is None or self._is_login_path(url):
            return False
        if self._is_logout_request(url):
            # Çıkış isteğini TEKRARLAMAK oturumu yeniden öldürür. Oturum öldü; bir
            # sonraki istek düşüşü görüp yeniden girişi kendisi tetikler.
            return False
        hdrs = {str(k).lower() for k in (kwargs.get("headers") or {})}
        if hdrs & {"authorization", "cookie"}:
            return False  # tarayıcı kimliği bilerek kurcalıyor (JWT/oturum testleri)
        status = int(getattr(resp, "status_code", 0) or 0)
        if status == 401:
            return True
        if any(self._is_login_path(getattr(h, "url", "")) for h in (getattr(resp, "history", None) or [])) \
                or self._is_login_path(str(getattr(resp, "url", "") or "")):
            return True
        if 300 <= status < 400 and self._is_login_path(str(resp.headers.get("Location", "") or "")):
            return True
        if self._marker is not None:
            try:
                return bool(self._marker.search(resp.text or ""))
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "core.auth_flow._signals_logout", _swallowed)
                return False
        return False

    def _session_alive(self) -> bool:
        """auth_check_url hâlâ kimlikli görünüyor mu? (kısa süre önbellekli)"""
        if not self.check_url:
            return False  # doğrulama imkânı yok → işarete güven
        now = time.monotonic()
        if now - self._checked_at < self._CHECK_TTL:
            return self._checked_ok
        try:
            r = self._orig("GET", self.check_url, allow_redirects=True, timeout=15)
            ok = (200 <= int(r.status_code) < 300 and not self._is_login_path(str(r.url))
                  and not any(self._is_login_path(getattr(h, "url", "")) for h in r.history))
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "core.auth_flow._session_alive", _swallowed)
            ok = False
        self._checked_at, self._checked_ok = now, ok
        return ok

    # -- kurtarma -------------------------------------------------------------
    def _recover(self, gen_seen: int) -> bool:
        """Oturumu geri getir; True = isteği tekrarlamaya değer."""
        with self._lock:
            if self._generation != gen_seen:
                return True  # başka thread az önce yeniden giriş yaptı
            self.stats["drops_detected"] += 1
            self._local.busy = True  # yenileme isteği koruyucuya geri girmesin (kilit yeniden-girişsiz)
            try:
                with auth_phase():
                    refreshed = _refresh_token(self._session, self._cfg)
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "core.auth_flow._recover", _swallowed)
                refreshed = False
            finally:
                self._local.busy = False
            if refreshed:
                self._generation += 1
                return True
            if self.relogin is None:
                return False
            if self._session_alive():
                return False  # oturum yaşıyor: 401/yönlendirme yetkilendirme kaynaklı
            if self.stats["relogins"] >= self._max:
                if not self.stats["exhausted"]:
                    self.stats["exhausted"] = True
                    logging.getLogger(__name__).warning(
                        "[Auth] Oturum %d kez düştü — yeniden giriş üst sınırı doldu; "
                        "kalan istekler kimliksiz gidebilir (auth.max_relogins).", self._max)
                return False
            self._local.busy = True
            try:
                with auth_phase():
                    ok = bool(self.relogin())
            except Exception as exc:
                logging.getLogger(__name__).warning("[Auth] Yeniden giriş hatası: %r", exc)
                ok = False
            finally:
                self._local.busy = False
            self._checked_at = 0.0
            if ok:
                self._generation += 1
                self.stats["relogins"] += 1
                logging.getLogger(__name__).info("[Auth] Oturum düştü → yeniden giriş yapıldı (#%d)",
                                                 self.stats["relogins"])
            else:
                self.stats["relogin_failures"] += 1
            return ok

    def __call__(self, method, url, **kwargs):
        if getattr(self._local, "busy", False):
            return self._orig(method, url, **kwargs)  # yeniden girişin kendi istekleri
        gen = self._generation
        resp = self._orig(method, url, **kwargs)
        if self._signals_logout(url, kwargs, resp) and self._recover(gen):
            resp = self._orig(method, url, **kwargs)
        return resp


def _run_in_auth_phase(fn: Callable[[], bool]) -> bool:
    with auth_phase():
        return bool(fn())


def install_auth_retry_adapter(session: requests.Session, cfg: Dict[str, Any],
                               relogin: Optional[Callable[[], bool]] = None,
                               check_url: Optional[str] = None) -> Optional[SessionReauthGuard]:
    """Oturuma SessionReauthGuard tak (idempotent). Sonradan çağrı yalnız
    yeniden-giriş fonksiyonunu / doğrulama URL'sini günceller."""
    guard = getattr(session, "_auth_guard", None)
    if guard is None:
        orig = getattr(session, "request", None)
        if not callable(orig):
            return None
        guard = SessionReauthGuard(session, cfg, orig)
        session.request = guard  # type: ignore[assignment]
        session._auth_guard = guard  # type: ignore[attr-defined]
    if relogin is not None:
        guard.relogin = relogin
    if check_url and not guard.check_url:
        guard.check_url = check_url
    return guard

# -----------------------------------------------------------------------------
# İki adımlı doğrulama (2FA): auth.two_factor | settings.security.two_factor
# Parola adımından sonra hedef bir OTP formu gösterirse, yapılandırılmış sağlayıcı
# (TOTP / e-posta OTP — core.auth.providers) kodu üretir, aşağıdaki "challenge"
# nesnelerinin submit_2fa(code) metoduyla aynı oturumdan gönderilir.
# -----------------------------------------------------------------------------

_FORM_RX = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_OTP_NAME_HINTS = ("otp", "totp", "2fa", "mfa", "one_time", "onetime", "verification",
                   "verify", "passcode", "auth_code", "authcode", "code", "pin", "dogrulama")
_OTP_INPUT_TYPES = ("text", "number", "tel")
_OTP_MIN_SCORE = 3  # ad ipucu ya da autocomplete=one-time-code şart: arama kutusu OTP sayılmaz


def _otp_score(a: Dict[str, str]) -> int:
    name = (a.get("name") or "").lower()
    typ = (a.get("type") or "text").lower()
    if not name or typ not in _OTP_INPUT_TYPES or name in _CSRF_NAMES:
        return 0
    score = 0
    if (a.get("autocomplete") or "").lower() == "one-time-code":
        score += 5
    if any(h in name or h in (a.get("id") or "").lower() for h in _OTP_NAME_HINTS):
        score += 3
    if (a.get("inputmode") or "").lower() == "numeric":
        score += 1
    if (a.get("maxlength") or "").isdigit() and 4 <= int(a["maxlength"]) <= 8:
        score += 1
    return score


def _find_otp_form(html: str, field_hint: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Sayfadaki OTP formunu bul → {field, action, method, hidden}; yoksa None.

    Parola alanı içeren form login formudur (OTP değil) → atlanır. ``field_hint``
    (config) verilmişse yalnız o adı taşıyan form kabul edilir.
    """
    for form_attr_src, body in _FORM_RX.findall(html or ""):
        inputs = [_input_attrs(t) for t in _INPUT_TAG_RX.findall(body)]
        if any((a.get("type") or "").lower() == "password" for a in inputs):
            continue
        if field_hint:
            field = field_hint if any(a.get("name") == field_hint for a in inputs) else None
        else:
            scored = sorted(((_otp_score(a), a.get("name")) for a in inputs), reverse=True)
            field = scored[0][1] if scored and scored[0][0] >= _OTP_MIN_SCORE else None
        if not field:
            continue
        fa = _input_attrs("<form " + form_attr_src + ">")
        hidden = {a["name"]: a.get("value", "") for a in inputs
                  if a.get("name") and (a.get("type") or "").lower() == "hidden"}
        return {"field": field, "action": fa.get("action") or "",
                "method": (fa.get("method") or "POST").upper(), "hidden": hidden}
    return None


class _RequestsOtpChallenge:
    """requests oturumu üzerinden OTP formunu gönderen 2FA bağlamı."""

    def __init__(self, session: requests.Session, page_url: str, form: Dict[str, Any],
                 hints: Tuple[Pattern[str], ...], timeout: int):
        self.session = session
        self.action = urljoin(page_url, form["action"]) if form["action"] else page_url
        self.method = form["method"]
        self.field = form["field"]
        self.hidden = dict(form["hidden"])
        self.hints = hints
        self.timeout = timeout

    def submit_2fa(self, code: str) -> bool:
        data = {**self.hidden, self.field: code}
        get = self.method == "GET"
        r = self.session.request(
            self.method, self.action, data=None if get else data, params=data if get else None,
            timeout=self.timeout, allow_redirects=True, verify=getattr(self.session, "verify", True))
        return _looks_authenticated(getattr(r, "text", "") or "", r, self.hints)


class _DriverOtpChallenge:
    """Selenium sürücüsünde OTP alanını doldurup gönderen 2FA bağlamı."""

    def __init__(self, driver, field: str, hints: Tuple[Pattern[str], ...]):
        self.driver = driver
        self.field = field
        self.hints = hints

    def submit_2fa(self, code: str) -> bool:
        if not _has_selenium:
            return False
        css = getattr(By, "CSS_SELECTOR", "css selector")
        el = _find_first(self.driver, [(css, f"input[name='{self.field}']")])
        if not _type_safe(el, code):
            return False
        btn = _find_first(self.driver, [(css, "button[type='submit']"), (css, "input[type='submit']")])
        if not _click_safe(btn) and hasattr(el, "submit"):
            el.submit()
        return _looks_authenticated(getattr(self.driver, "page_source", "") or "", None, self.hints)


def _two_factor_provider(cfg: Dict[str, Any]):
    """Yapılandırılmış 2FA sağlayıcısı + ayarları; yapılandırılmamışsa (None, ayar)."""
    tfa = read_2fa_config(cfg)
    if (tfa.method or "none").lower() == "none":
        return None, tfa
    provider = create_twofactor_provider(tfa)
    return (provider if getattr(provider, "configured", False) else None), tfa


def _complete_two_factor(provider, challenge, method: str, emit: Callable[[str, Dict[str, Any]], None]) -> bool:
    try:
        ok = bool(provider.verify(challenge))
    except Exception as exc:  # IMAP/ağ hatası girişi çökertmesin
        logging.getLogger(__name__).warning("[2FA] doğrulama adımı hata verdi: %r", exc)
        ok = False
    emit("auth.two_factor", {"ok": ok, "method": method})
    return ok

# -----------------------------------------------------------------------------
# Strategy Pattern
# -----------------------------------------------------------------------------

class LoginStrategy(ABC):
    @abstractmethod
    def run(self) -> bool: ...

class RequestsLoginStrategy(LoginStrategy):
    def __init__(self, session: requests.Session, cfg: Dict[str, Any], base_url: Optional[str], hints: Tuple[Pattern[str], ...],
                 event_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None):
        self.session = session
        self.cfg = cfg
        self.base_url = base_url
        self.hints = hints
        self.event_cb = event_cb

    def _emit(self, evt: str, data: Dict[str, Any]) -> None:
        if self.event_cb:
            self.event_cb(evt, data)

    def run(self) -> bool:
        auth = (self.cfg.get("auth") or {})
        login_cfg = (auth.get("login") or {})
        base = self.base_url or (self.cfg.get("base_url") or self.cfg.get("target") or "")
        if not login_cfg.get("url"):
            return False

        def _abs(u: str) -> str:
            return u if _is_http_url(u) else urljoin(str(base).rstrip("/") + "/", (u or "").lstrip("/"))

        ln = _abs(str(login_cfg["url"]))
        if not _is_http_url(ln):
            return False

        r0 = self.session.get(ln, timeout=int(self.cfg.get("timeout", 12)), allow_redirects=True, verify=getattr(self.session, "verify", True))
        token = extract_csrf(getattr(r0, "text", "") or "") or extract_csrf_legacy(getattr(r0, "text", "") or "")
        data = dict(login_cfg.get("data") or {})
        # Profil kimlik bilgileri verilmiş ama login.data'da parola alanı yoksa:
        # login sayfasından GERÇEK alan adlarını çıkar ve doldur. (Eskiden profil
        # bilgisi bu stratejide hiç kullanılmıyordu → yalnız CSRF POST ediliyordu.)
        p_user, p_pass = _profile_credentials(self.cfg)
        if p_user and p_pass and not _has_password_key(data):
            uf = login_cfg.get("username_field")
            pf = login_cfg.get("password_field")
            if not (uf and pf):
                iu, ip = _infer_login_fields(getattr(r0, "text", "") or "")
                uf, pf = uf or iu, pf or ip
            if uf and pf:
                data.setdefault(uf, p_user)
                data[pf] = p_pass
                self._emit("auth.fields_inferred", {"username_field": uf, "password_field": pf})
        if token and not any(k in data for k in _CSRF_NAMES):
            data["_csrf"] = token
        method = (login_cfg.get("method") or "POST").upper()
        hdrs = dict(login_cfg.get("headers") or {})
        r1 = self.session.request(
            method, ln,
            data=None if method == "GET" else data,
            params=data if method == "GET" else None,
            headers=hdrs, timeout=int(self.cfg.get("timeout", 12)), allow_redirects=True, verify=getattr(self.session, "verify", True)
        )
        ok = _looks_authenticated(r1.text, r1, self.hints)
        if not ok:
            ok = self._two_factor_step(r1, _abs)
        self._emit("auth.requests_login", {"ok": bool(ok), "status": getattr(r1, "status_code", None)})
        return bool(ok)

    def _two_factor_step(self, r1, _abs: Callable[[str], str]) -> bool:
        """Parola sonrası OTP formu varsa yapılandırılmış 2FA sağlayıcısıyla tamamla."""
        provider, tfa = _two_factor_provider(self.cfg)
        if provider is None:
            return False
        timeout = int(self.cfg.get("timeout", 12))
        page_url = str(getattr(r1, "url", "") or "")
        html = getattr(r1, "text", "") or ""
        if tfa.url:  # OTP ayrı sayfadaysa (redirect ile gelmiyorsa) oradan al
            page_url = _abs(str(tfa.url))
            r2 = self.session.get(page_url, timeout=timeout, allow_redirects=True,
                                  verify=getattr(self.session, "verify", True))
            page_url, html = str(getattr(r2, "url", "") or page_url), getattr(r2, "text", "") or ""
        form = _find_otp_form(html, tfa.field)
        if form is None or not _is_http_url(page_url):
            self._emit("auth.two_factor", {"ok": False, "method": tfa.method, "reason": "otp-form-not-found"})
            return False
        challenge = _RequestsOtpChallenge(self.session, page_url, form, self.hints, timeout)
        return _complete_two_factor(provider, challenge, tfa.method, self._emit)

class WebDriverLoginStrategy(LoginStrategy):
    def __init__(self, session: requests.Session, cfg: Dict[str, Any], driver, base_url: Optional[str], hints: Tuple[Pattern[str], ...],
                 event_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None):
        self.session = session
        self.cfg = cfg
        self.driver = driver
        self.base_url = base_url
        self.hints = hints
        self.event_cb = event_cb

    def _emit(self, evt: str, data: Dict[str, Any]) -> None:
        if self.event_cb:
            self.event_cb(evt, data)

    def run(self) -> bool:
        if not self.driver:
            return False
        # Kullanıcı tanımlı çok-adımlı login akışı (auth.flow_dsl / settings.flow_dsl)
        # varsa önce onu çalıştır — SSO/2-adımlı/JS-ağırlıklı login'ler sezgisel
        # tek-form yaklaşımıyla açılamaz. Başarısızsa sezgisele düşülür.
        if _flow_dsl_steps(self.cfg):
            n = _run_flow_dsl(self.driver, self.cfg, debug=bool(self.cfg.get("debug")))
            page = getattr(self.driver, "page_source", "") or ""
            ok_dsl = _looks_authenticated(page, None, self.hints)
            self._emit("auth.flow_dsl_login", {"ok": bool(ok_dsl), "steps": n})
            if ok_dsl:
                base_dsl = self.base_url or (self.cfg.get("base_url") or self.cfg.get("target") or "")
                _sync_driver_cookies_to_session(self.driver, self.session, str(base_dsl) or None)
                return True
        auth = (self.cfg.get("auth") or {})
        login_cfg = (auth.get("login") or {})
        profs = ((auth.get("profiles") or []) if isinstance(auth.get("profiles"), list) else [])
        user = profs[0].get("username") if profs else None
        password = profs[0].get("password") if profs else None
        selectors = (profs[0].get("selectors") if profs and isinstance(profs[0].get("selectors"), dict) else None)
        base = self.base_url or (self.cfg.get("base_url") or self.cfg.get("target") or "")
        if not (user and password and base):
            return False

        target_login_url = None
        if login_cfg.get("url"):
            u = str(login_cfg["url"])
            target_login_url = u if _is_http_url(u) else urljoin(str(base).rstrip("/") + "/", u.lstrip("/"))

        ok = _webdriver_login(self.driver, str(base), str(user), str(password), login_url=target_login_url, debug=bool(self.cfg.get("debug")), selectors=selectors)
        if not ok:
            ok = self._two_factor_step()
        if ok:
            _sync_driver_cookies_to_session(self.driver, self.session, str(base))
            self._emit("auth.webdriver_login", {"ok": True})
            return True
        self._emit("auth.webdriver_login", {"ok": False})
        return False

    def _two_factor_step(self) -> bool:
        """Tarayıcıda parola sonrası OTP alanı göründüyse 2FA sağlayıcısıyla tamamla."""
        provider, tfa = _two_factor_provider(self.cfg)
        if provider is None:
            return False
        if tfa.url and hasattr(self.driver, "get"):
            base = self.base_url or (self.cfg.get("base_url") or self.cfg.get("target") or "")
            u = str(tfa.url)
            self.driver.get(u if _is_http_url(u) else urljoin(str(base).rstrip("/") + "/", u.lstrip("/")))
        form = _find_otp_form(getattr(self.driver, "page_source", "") or "", tfa.field)
        if form is None:
            self._emit("auth.two_factor", {"ok": False, "method": tfa.method, "reason": "otp-form-not-found"})
            return False
        return _complete_two_factor(provider, _DriverOtpChallenge(self.driver, form["field"], self.hints),
                                    tfa.method, self._emit)

# -----------------------------------------------------------------------------
# Akış: header/cookie/bearer uygula + strategylere denetim ver
# -----------------------------------------------------------------------------

def run_auth_flow(
    session: requests.Session,
    cfg: Dict[str, Any],
    driver=None,
    base_url: Optional[str] = None,
    debug: bool = False,
    event_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None,
) -> bool:
    def emit(evt: str, data: Dict[str, Any]) -> None:
        if event_cb:
            event_cb(evt, data)

    authenticated = False
    # Sihirbaz/konfig profilini (authenticated.auth_profiles) istek-tabanlı
    # giriş + otomatik yeniden-giriş alanlarına köprüle (yoksa yalnız Playwright
    # kullanır, oturum düşünce requests ile yeniden giriş yapılamazdı).
    try:
        normalize_auth_config(cfg)
    except Exception as _na_exc:
        logging.getLogger(__name__).debug("[Auth] normalize_auth_config atlandı: %r", _na_exc)
    auth = (cfg.get("auth") or {})

    bearer = auth.get("bearer") or auth.get("bearer_token") or auth.get("token")
    if bearer:
        _apply_bearer(session, bearer)
        authenticated = True
        emit("auth.apply_bearer", {"has_bearer": True})

    if auth.get("api_key_header") and auth.get("api_key"):
        session.headers[str(auth["api_key_header"])] = str(auth["api_key"])
        authenticated = True
        emit("auth.apply_api_key", {"header": str(auth["api_key_header"])})

    if auth.get("headers"):
        for k, v in (auth.get("headers") or {}).items():
            session.headers[str(k)] = str(v)
        authenticated = True
        emit("auth.apply_headers", {"count": len(auth.get("headers") or {})})

    if auth.get("cookie"):
        for k, v in (auth.get("cookie") or {}).items():
            session.cookies.set(str(k), str(v))
        authenticated = True
        emit("auth.apply_cookies", {"count": len(auth.get("cookie") or {})})

    hints = _compile_success_hints(cfg)

    reqs = RequestsLoginStrategy(session, cfg, base_url, hints, event_cb=event_cb)
    with auth_phase():
        reqs_ok = reqs.run()
    if reqs_ok:
        authenticated = True
        # Oturum tarama sırasında düşerse (süre dolumu / /logout) aynı stratejiyle
        # sessizce yeniden giriş — giriş arkası kapsam kaybolmasın.
        install_auth_retry_adapter(
            session, cfg,
            relogin=lambda: RequestsLoginStrategy(session, cfg, base_url, hints).run())

    wds = WebDriverLoginStrategy(session, cfg, driver, base_url, hints, event_cb=event_cb)
    if not authenticated and _run_in_auth_phase(wds.run):
        authenticated = True

    add_result = _import_attr("websecure.core.reporting", "add_result")
    if callable(add_result):
        # [WS3] Record Session Data for Report
        session_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": (cfg.get("auth") or {}).get("username") or "unknown",
            "authenticated": bool(authenticated),
            "cookies": session.cookies.get_dict(),
            "headers": dict(session.headers),
            "driver_cookies": _safe_get_cookies(driver) if (driver and _has_selenium) else []
        }
        add_result("sessions", session_data)
        add_result("meta", {"stage": "auth", "authenticated": bool(authenticated)})

    emit("auth.final", {"authenticated": bool(authenticated)})
    return bool(authenticated)

# -----------------------------------------------------------------------------
# Rol oturumları (YENİ ŞEMA): cfg.auth.roles
# -----------------------------------------------------------------------------

SUCCESS_CODES = {200, 201, 202, 204, 302, 303}

def _login_with_form(session: requests.Session, login_cfg: Dict[str, Any],
                     username: str, password: str, debug: bool = False) -> Dict[str, Any]:
    url = (login_cfg.get("url") or "").strip()
    if not _is_http_url(url):
        return {"ok": False, "code": 0, "text": ""}

    method = (login_cfg.get("method") or "POST").upper()
    uf = login_cfg.get("username_field")
    pf = login_cfg.get("password_field")
    extra = dict(login_cfg.get("extra", {}) or {})
    # Alan adları açıkça verilmediyse login sayfasından çıkar (+ CSRF).
    # Eskiden körlemesine "username"/"password" varsayılıyordu → farklı adlı
    # formlarda (user_email, pwd...) rol oturumu sessizce açılmıyordu.
    if not (uf and pf) or not any(k in extra for k in _CSRF_NAMES):
        try:
            r0 = session.get(url, allow_redirects=True, timeout=30)
            page = getattr(r0, "text", "") or ""
            if not (uf and pf):
                iu, ip = _infer_login_fields(page)
                uf, pf = uf or iu, pf or ip
            tok = extract_csrf(page)
            if tok and not any(k in extra for k in _CSRF_NAMES):
                extra["_csrf"] = tok
        except Exception as exc:
            logging.debug(f"[auth_flow] login sayfası alınamadı ({exc!r}) — varsayılan alan adları")
    uf = uf or "username"
    pf = pf or "password"
    data = {uf: username, pf: password, **extra}

    r = session.post(url, data=data, allow_redirects=True, timeout=30) if method == "POST" else \
        session.get(url, params=data, allow_redirects=True, timeout=30)

    ok = (r.status_code in SUCCESS_CODES) and (len(session.cookies) > 0 or "logout" in (r.text or "").lower())
    if debug:
        logging.debug(f"[auth_flow] code={r.status_code} cookies={len(session.cookies)} ok={ok}")

    auth_hdr = r.headers.get("Authorization")
    if auth_hdr:
        _apply_bearer(session, auth_hdr)

    ctype = r.headers.get("Content-Type", "")
    if "application/json" in (ctype or "").lower():
        j = r.json()
        for k in ("token", "access_token", "jwt", "id_token"):
            if isinstance(j.get(k), str) and j[k]:
                _apply_bearer(session, j[k])
                break

    return {"ok": ok, "code": r.status_code, "text": r.text or ""}

def build_role_sessions(base_session: requests.Session, cfg: Dict[str, Any], debug: bool = False) -> Dict[str, requests.Session]:
    s_base = base_session or hardened_session({})
    sessions: Dict[str, requests.Session] = {"anon": s_base}
    roles = ((cfg.get("auth") or {}).get("roles") or [])

    for rcfg in roles:
        name = (rcfg.get("name") or "role").lower()
        s = hardened_session({})
        s.headers.update(s_base.headers)
        for c in s_base.cookies:
            s.cookies.set_cookie(c)

        if rcfg.get("bearer"):
            _apply_bearer(s, rcfg.get("bearer"))
        for k, v in (rcfg.get("headers") or {}).items():
            s.headers[str(k)] = str(v)
        for k, v in (rcfg.get("cookie") or {}).items():
            s.cookies.set(str(k), str(v))

        login_cfg = rcfg.get("login") or {}
        if login_cfg.get("url") and (rcfg.get("username") and rcfg.get("password")):
            res = _login_with_form(s, login_cfg, str(rcfg["username"]), str(rcfg["password"]), debug=debug)
            if not res["ok"] and debug:
                logging.debug(f"[auth_flow] {name} login başarısız olabilir -> code={res['code']}")

        sessions[name] = s

    return sessions

# -----------------------------------------------------------------------------
# Meta yardımcı ve smart_login
# -----------------------------------------------------------------------------


def smart_login(session: requests.Session,
                cfg: Dict[str, Any],
                driver=None,
                base_url: Optional[str] = None,
                debug: bool = False,
                event_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None) -> bool:
    try:
        ok = run_auth_flow(session, cfg, driver=driver, base_url=base_url, debug=debug, event_cb=event_cb)
    except Exception as exc:
        logging.getLogger(__name__).warning("[Auth] smart_login hata yakalandı: %s", exc)
        ok = False
    roles = ((cfg.get("auth") or {}).get("roles") or [])
    if roles:
        with auth_phase():
            role_sessions = build_role_sessions(session, cfg, debug=debug)
        # Oturuma iliştir: faz runner'ları (IDOR / AuthMatrix) _role_sessions_of(ctx)
        # ile buradan okur. Eskiden session._role_sessions yazılıp ctx.role_sessions
        # okunuyordu → rol oturumları kurulup (her rol için login) hiç kullanılmıyordu.
        session.role_sessions = role_sessions
    return bool(ok)

# -----------------------------------------------------------------------------
# Playwright otomatik login
# -----------------------------------------------------------------------------

def playwright_login(cfg: Dict[str, Any], session_path: str = "session.json") -> Optional[Dict[str, Any]]:
    """
    config'deki auth.auth_profiles[0] bilgilerini kullanarak Playwright ile otomatik giriş yapar.
    - login_url sayfasına gider
    - username ve password alanlarını doldurur, formu submit eder
    - Başarılı girişi session_path'e kaydeder (BrowserCrawler için storage_state)
    - Cookies dict olarak döndürür (requests Session'a aktarmak için)

    Dönüş: {"cookies": {...}, "storage_state_path": "session.json"} veya None
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        logging.getLogger(__name__).warning("[Auth] Playwright kurulu değil. playwright_login atlandı.")
        return None

    auth_profiles = ((cfg.get("auth") or {}).get("auth_profiles") or
                     (cfg.get("authenticated") or {}).get("auth_profiles") or [])
    if not auth_profiles:
        # Eski stil: auth.login_url + auth.creds
        auth_cfg = cfg.get("auth") or {}
        login_url = auth_cfg.get("login_url", "").strip()
        creds = auth_cfg.get("creds") or {}
        username = creds.get("username") or auth_cfg.get("username", "")
        password = creds.get("password") or auth_cfg.get("password", "")
        username_field = auth_cfg.get("username_field", "username")
        password_field = auth_cfg.get("password_field", "password")
        success_indicator = auth_cfg.get("success_indicator", "")
    else:
        profile = auth_profiles[0]
        login_url = profile.get("login_url", "").strip()
        username = profile.get("username", "").strip()
        password = profile.get("password", "").strip()
        username_field = profile.get("username_field", "username")
        password_field = profile.get("password_field", "password")
        success_indicator = profile.get("success_indicator", "")

    if not login_url or not username or not password:
        logging.getLogger(__name__).warning(
            "[Auth] playwright_login: login_url / username / password eksik. "
            "config.json > authenticated.auth_profiles[0] doldurun."
        )
        return None

    # Ensure URL has a protocol prefix — Playwright rejects bare hostnames
    if login_url and not login_url.startswith(("http://", "https://")):
        login_url = "https://" + login_url
        logging.getLogger(__name__).info(
            f"[Auth] playwright_login: URL'ye protokol eklendi → {login_url}"
        )

    logger = logging.getLogger(__name__)
    logger.info(f"[Auth] Playwright ile otomatik giriş: {login_url}")

    try:
        with sync_playwright() as pw:
            from websecure.core.egress import browser_launch_options
            from websecure.core.utils import effective_proxy
            # Giriş tarayıcısı da taramanın çıkışından (Tor/proxy) gitsin — gerçek IP sızmasın.
            browser = pw.chromium.launch(**browser_launch_options(effective_proxy(cfg)))
            context = browser.new_context()
            page = context.new_page()

            page.goto(login_url, timeout=20000, wait_until="domcontentloaded")
            page.wait_for_timeout(1000)

            # Kullanıcı adı alanını bul ve doldur
            user_selectors = [
                f'input[name="{username_field}"]',
                'input[type="email"]',
                'input[type="text"][name*="user"]',
                'input[type="text"][name*="email"]',
                'input[type="text"]',
            ]
            for sel in user_selectors:
                try:
                    if page.locator(sel).count() > 0:
                        page.fill(sel, username)
                        break
                except Exception as _swallowed:
                    logger.debug("%s yutuldu: %r", "core.auth_flow.playwright_login", _swallowed)
                    continue

            # Şifre alanını doldur
            pwd_selectors = [
                f'input[name="{password_field}"]',
                'input[type="password"]',
            ]
            for sel in pwd_selectors:
                try:
                    if page.locator(sel).count() > 0:
                        page.fill(sel, password)
                        break
                except Exception as _swallowed:
                    logger.debug("%s yutuldu: %r", "core.auth_flow.playwright_login", _swallowed)
                    continue

            # Formu submit et
            try:
                page.locator('button[type="submit"]').first.click()
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "core.auth_flow.playwright_login", _swallowed)
                try:
                    page.locator('input[type="submit"]').first.click()
                except Exception as _swallowed:
                    logger.debug("%s yutuldu: %r", "core.auth_flow.playwright_login", _swallowed)
                    page.keyboard.press("Enter")

            page.wait_for_timeout(2000)

            # Başarı kontrolü
            current_url = page.url
            page_text = page.content()
            success = (
                (success_indicator and success_indicator in page_text)
                or login_url not in current_url  # login sayfasından çıktıysak başarılı
                or any(kw in page_text.lower() for kw in ("logout", "sign out", "dashboard", "hesabım"))
            )

            if not success:
                logger.warning(f"[Auth] Giriş başarısız olabilir. Mevcut URL: {current_url}")
            else:
                logger.info(f"[Auth] Giriş başarılı. URL: {current_url}")

            # Session'ı kaydet
            context.storage_state(path=session_path)
            logger.info(f"[Auth] Oturum {session_path} dosyasına kaydedildi.")

            # Cookies'i al (requests Session için)
            raw_cookies = context.cookies()
            cookies_dict = {c["name"]: c["value"] for c in raw_cookies}

            browser.close()

            return {
                "cookies": cookies_dict,
                "storage_state_path": session_path,
                "login_successful": success,
            }

    except Exception as exc:
        logging.getLogger(__name__).error(f"[Auth] playwright_login hatası: {exc!r}")
        return None


# -----------------------------------------------------------------------------
# [WS3-ANCHOR] Auto-Signup & Device Code helpers
# -----------------------------------------------------------------------------

class MailboxAdapter:
    """Basit MailHog veya IMAP arayüzü. Doğrulama linkini almak için kullanılır."""
    def __init__(self, cfg: Dict[str, Any]):
        mcfg = ((cfg or {}).get("auth") or {}).get("auto_signup") or {}
        self.kind = (((mcfg.get("mailbox") or {}).get("type") or "mailhog").lower())
        self.base_url = ((mcfg.get("mailbox") or {}).get("base_url") or "")
        self.imap = (mcfg.get("mailbox") or {}).get("imap") or {}

    def fetch_last_verification_link(self, to_hint: Optional[str] = None) -> Optional[str]:
        if self.kind == "mailhog":
            if not _is_http_url(f"{self.base_url}/api/v2/messages"):
                return None
            r = requests.get(f"{self.base_url}/api/v2/messages", timeout=10)
            if r.status_code // 100 != 2:
                return None
            payload = r.json()
            msgs = (payload or {}).get("items") or []
            for m in reversed(msgs):
                blob = json.dumps(m)
                if to_hint and to_hint not in blob:
                    continue
                body = self._extract_body_mailhog(m)
                link = self._extract_link(body)
                if link:
                    return link
            return None

        # IMAP
        host = self.imap.get("host"); user = self.imap.get("user"); pwd = self.imap.get("password")
        port = int(self.imap.get("port", 993)); use_ssl = bool(self.imap.get("ssl", True))
        try:
            M = imaplib.IMAP4_SSL(host, port) if use_ssl else imaplib.IMAP4(host, port)
            M.login(user, pwd)
            M.select('INBOX')
            typ, data = M.search(None, 'ALL')
            for num in reversed(data[0].split()):
                typ, msg_data = M.fetch(num, '(RFC822)')
                msg = BytesParser().parsebytes(msg_data[0][1])
                body = (msg.get_payload(decode=True) or b'').decode(errors='ignore')
                link = self._extract_link(body)
                if link:
                    return link
            return None
        except Exception as _imap_exc:
            logging.getLogger(__name__).warning(
                "[MailboxAdapter] IMAP error (host=%s user=%s): %s", host, user, _imap_exc
            )
            return None

    @staticmethod
    def _extract_body_mailhog(m: Dict[str, Any]) -> str:
        return (m.get("Content") or {}).get("Body") or ""

    @staticmethod
    def _extract_link(body: str) -> Optional[str]:
        m = re.search(r"https?://[^\s'\"]+", body or "")
        return m.group(0) if m else None

def run_auto_signup(session, cfg: Dict[str, Any]) -> bool:
    acfg = (((cfg or {}).get("auth") or {}).get("auto_signup") or {})
    if not acfg.get("enabled"):
        return False
    signup_url = (acfg.get("signup_url") or "").strip()
    if not _is_http_url(signup_url):
        return False
    fields = (acfg.get("form_fields") or {})
    email_field = fields.get("email", "email")
    pass_field = fields.get("password", "password")
    pass2_field = fields.get("password2", pass_field)

    email_addr = f"test{int(time.time())}@example.invalid"
    pwd = "P@ssw0rd!234"
    resp = session.post(signup_url, data={email_field: email_addr, pass_field: pwd, pass2_field: pwd})
    if getattr(resp, "status_code", 500) >= 400:
        return False

    adapter = MailboxAdapter(cfg)
    vlink = adapter.fetch_last_verification_link(to_hint=email_addr)
    if not vlink:
        return False
    vresp = session.get(vlink)
    return getattr(vresp, "status_code", 500) < 400

def run_device_code_flow(session, cfg: Dict[str, Any]) -> bool:
    """Delegates to DeviceCodeAuth from websecure.core.auth.flows."""
    assisted = ((cfg or {}).get("auth") or {}).get("assisted") or {}
    if not assisted.get("enabled"):
        return False
    dcfg = assisted.get("device_code") or {}
    device_url = (dcfg.get("device_url") or "").strip()
    token_url = (dcfg.get("token_url") or "").strip()
    client_id = dcfg.get("client_id")
    scope = dcfg.get("scope") or "openid profile email"
    client_secret = dcfg.get("client_secret")
    if not (_is_http_url(device_url) and _is_http_url(token_url) and client_id):
        return False

    from websecure.core.auth.flows import DeviceCodeAuth

    auth = DeviceCodeAuth(
        client_id=client_id,
        device_auth_url=device_url,
        token_url=token_url,
        scope=scope,
        client_secret=client_secret,
    )
    result = auth.authenticate()
    if result and result.get("access_token"):
        session.headers.update({"Authorization": f"Bearer {result['access_token']}"})
        return True
    return False

# ===========================================================================
# MERGED FROM: websecure/core/login_auditor.py
# Login form bruteforce auditor
# ===========================================================================

logger = logging.getLogger("websec")

class LoginAuditor:
    def __init__(self, session, target_url, wordlist_path):
        self.session = session
        self.target = target_url
        self.wordlist_path = wordlist_path
        self.found_forms = []
        self.max_attempts = 1000 # Safety cap
        self.concurrency = 10

    def discover_forms(self, html_content, page_url):
        # Heuristic detection of login forms
        # Look for <form> with input type=password
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html_content, 'html.parser')
            forms = soup.find_all('form')
            
            for f in forms:
                inputs = f.find_all('input')
                has_pass = any(i.get('type') == 'password' for i in inputs)
                if has_pass:
                    action = f.get('action') or ''
                    full_action = urljoin(page_url, action)
                    method = (f.get('method') or 'POST').upper()
                    
                    # Extract input names
                    user_field = None
                    pass_field = None
                    csrf_token = {}
                    
                    for i in inputs:
                        name = i.get('name')
                        if not name: continue
                        itype = i.get('type')
                        val = i.get('value')
                        
                        if itype == 'password':
                            pass_field = name
                        elif itype in ['text', 'email'] and not user_field:
                             # Guess user field
                             if any(x in name.lower() for x in ['user', 'mail', 'login', 'id']):
                                 user_field = name
                        elif itype == 'hidden':
                             csrf_token[name] = val
                    
                    # Fallback user field guess
                    if not user_field:
                         # Pick first text input that isn't password
                         for i in inputs:
                             if i.get('type') in ['text', 'email'] and i.get('name'):
                                 user_field = i.get('name')
                                 break

                    if user_field and pass_field:
                        logger.info(f"[Login-Auditor] Login Form Detected at {page_url}")
                        self.found_forms.append({
                            "url": full_action,
                            "method": method,
                            "user_field": user_field,
                            "pass_field": pass_field,
                            "extra": csrf_token,
                            "referer": page_url
                        })
        except Exception as e:
            logger.error(f"[Login-Auditor] Detection error: {e}")

    def run_audit(self):
        if not self.found_forms:
            return []

        if not self.wordlist_path:
             logger.warning("[Login-Auditor] No password list provided.")
             return []

        passwords = []
        try:
            with open(self.wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                passwords = [l.strip() for l in f if l.strip()]
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "core.auth_flow.run_audit", _swallowed)
            passwords = ["admin", "123456", "password", "admin123"] # Fallback
            
        # Limit
        passwords = passwords[:self.max_attempts]
        
        results = []
        
        for form in self.found_forms:
            logger.info(f"[Login-Auditor] Auditing form at {form['url']} with {len(passwords)} passwords.")
            
            # Brute force 'admin' only — keeps attack volume low (anti-spam).
            # Wider username list was never wired; admin is the deliberate single target.
            target_users = ["admin"]
            
            for user in target_users:
                found = self._brute_user(form, user, passwords)
                if found:
                    results.append(found)
                    break # Stop if we cracked one user on this form
                    
        return results

    def _brute_user(self, form, user, passwords):
        # Threaded brute force
        # Success criteria: 
        # - Status 302/303 Redirect
        # - Content length change significantly? (hard to detect in batch)
        # - Body contains "Welcome", "Dashboard", "Logout"
        
        # Baseline request
        base_resp = self._attempt(form, "dummy_invalid_user", "dummy_invalid_pass")
        fail_code = base_resp.status_code
        
        for pwd in passwords:
            resp = self._attempt(form, user, pwd)
            
            # Analysis
            is_success = False
            reason = ""
            
            # 1. Status Code Difference (e.g. 302 vs 200)
            if resp.status_code != fail_code and resp.status_code in [302, 303]:
                 is_success = True
                 reason = f"Status changed ({fail_code} -> {resp.status_code})"
                 
            # 2. Keyword detection
            block = resp.text.lower()
            if "logout" in block or "sign out" in block or "dashboard" in block:
                 # Check if baseline had it (false positive check)
                 if "logout" not in base_resp.text.lower():
                      is_success = True
                      reason = "Logout keyword found"
            
            # 3. Invalid credentials message missing?
            error_msgs = ["invalid password", "wrong user", "hata", "giriş başarısız"]
            if any(e in base_resp.text.lower() for e in error_msgs):
                 if not any(e in block for e in error_msgs):
                      is_success = True
                      reason = "Error message disappeared"

            if is_success:
                logger.critical(f"[Login-Auditor] CRACKED! User: {user} | Pass: {pwd} | Reason: {reason}")
                
                # [WS3] Register Session
                try:
                    from websecure.core.reporting import add_session
                    cookies = resp.cookies.get_dict()
                    add_session(user, cookies, origin_url=form['url'])
                except Exception as e:
                    logger.error(f"Failed to register session: {e}")

                return {
                    "type": "Weak Credentials",
                    "severity": "Critical",
                    "url": form['url'],
                    "param": f"{form['user_field']}={user}",
                    "payload": pwd,
                    "evidence": {
                        "username": user,
                        "password": pwd,
                        "reason": reason,
                        "mechanism": "Brute-Force"
                    }
                }
            
            # Be polite
            time.sleep(0.05) 
            
        return None

    def _attempt(self, form, u, p):
        data = form['extra'].copy()
        data[form['user_field']] = u
        data[form['pass_field']] = p
        
        headers = {
            "User-Agent": "Mozilla/5.0",
            "Referer": form['referer']
        }
        
        try:
            if form['method'] == 'POST':
                return self.session.post(form['url'], data=data, headers=headers, allow_redirects=False)
            else:
                return self.session.get(form['url'], params=data, headers=headers, allow_redirects=False)
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "core.auth_flow._attempt", _swallowed)
            # dummy obj
            class Dummy:
                status_code = 999
                text = ""
            return Dummy()
