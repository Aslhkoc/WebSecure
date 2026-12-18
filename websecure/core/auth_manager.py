"""
websecure.core.auth_manager
-----------------------------
Authenticated scan orchestrator.

Config (config.json → "auth" key):
    {
        "type": "form" | "basic" | "bearer" | "cookie" | "api_key" | "jwt",
        "username": "...",
        "password": "...",
        "token": "...",           # bearer / jwt / api_key value
        "login_url": "...",       # form login endpoint
        "success_indicator": "dashboard",  # text expected in response after login
        "cookie": {"name": "value"},       # for type=cookie
        "api_key_header": "X-API-Key",     # for type=api_key (default X-API-Key)
        "jwt_refresh_url": "...",          # optional JWT refresh endpoint
        "username_field": "email",         # type=jwt: JSON giriş gövdesindeki kullanıcı alanı (vars. username)
        "password_field": "password",      # type=jwt: parola alanı (vars. password)
        "token_cookie": "token",           # type=jwt: jeton ayrıca bu adla çereze yazılır (opsiyonel)
        "auth_check_url": "...",           # oturum canlı mı? (yoksa giriş sonrası sayfa)
        "logged_out_marker": "...",        # gövdede görünürse oturum düşmüş say (düz metin)
        "max_relogins": 100,               # tarama başına yeniden giriş üst sınırı
    }
Form girişinde oturum düşerse (süre dolumu, /logout) SessionReauthGuard yeniden
giriş yapıp isteği tekrarlar; sayaçlar ctx.results["auth_meta"]["reauth"].

Usage in phases/__init__.py:
    from websecure.core.auth_manager import AuthManager
    AuthManager.authenticate(ctx)
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlparse

from requests import Session

from websecure.core.auth_flow import _looks_authenticated as _flow_looks_authenticated
from websecure.core.auth_flow import extract_csrf as _extract_csrf
from websecure.core.auth_flow import install_auth_retry_adapter as _install_reauth
from websecure.core.http import auth_phase as _auth_phase
from websecure.core.http import hardened_session as _hardened_session

_logger = logging.getLogger(__name__)

_VERIFY_PATHS = ("/dashboard", "/profile", "/account", "/me", "/home", "/panel")

_TOKEN_KEYS = ("token", "access_token", "accessToken", "jwt", "id_token", "idToken")


def _find_token(data: Any, depth: int = 0) -> Optional[str]:
    """Giriş yanıtında JWT/erişim jetonunu arar (iç içe: {"authentication":{"token":…}}).

    Önce bilinen anahtarlar bu seviyede, sonra iç sözlükler (en çok 3 seviye) —
    eskiden yalnız kök ve "data" bakılıyordu.
    """
    if not isinstance(data, dict) or depth > 3:
        return None
    for key in _TOKEN_KEYS:
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for val in data.values():
        found = _find_token(val, depth + 1)
        if found:
            return found
    return None


def _detect_form_fields(html: str) -> Dict[str, str]:
    """Extract all input fields from the first form."""
    fields: Dict[str, str] = {}
    for m in re.finditer(
        r'<input([^>]*)>', html, re.I | re.S
    ):
        attrs_str = m.group(1)
        name_m = re.search(r'name=["\']([^"\']+)["\']', attrs_str, re.I)
        value_m = re.search(r'value=["\']([^"\']*)["\']', attrs_str, re.I)
        type_m = re.search(r'type=["\']([^"\']+)["\']', attrs_str, re.I)
        if not name_m:
            continue
        field_type = (type_m.group(1) if type_m else "text").lower()
        if field_type in ("submit", "button", "image", "reset"):
            continue
        fields[name_m.group(1)] = value_m.group(1) if value_m else ""
    return fields


_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)


def _login_form(html: str):
    """(form iç HTML'i, action) — parola alanı taşıyan ilk form; yoksa tüm sayfa."""
    for m in _FORM_RE.finditer(html or ""):
        if re.search(r'type=["\']?password', m.group(2), re.I):
            am = re.search(r'action=["\']([^"\']*)["\']', m.group(1), re.I)
            return m.group(2), (am.group(1).strip() if am else "")
    return html or "", ""


def _looks_authenticated(text: str, indicator: Optional[str] = None) -> bool:
    """Kullanıcı tanımlı başarı göstergesi varsa önce o; yoksa tek kaynak
    auth_flow._looks_authenticated (ortak başarı ipuçları)."""
    if indicator and indicator.lower() in (text or "").lower():
        return True
    return _flow_looks_authenticated(text or "")


class AuthManager:
    # Profil doğrulayıcısının TEK kaynağı (profiles.ProfileValidator). Eskiden doğrulayıcı
    # ayrı bir liste tutuyordu: "jwt" reddediliyor, desteklenmeyen "oauth2" kabul ediliyordu.
    SUPPORTED_TYPES = frozenset({"none", "form", "form_login", "basic", "bearer", "token",
                                 "cookie", "api_key", "apikey", "jwt"})
    """
    Single-responsibility auth orchestrator.
    Call AuthManager.authenticate(ctx) at scan start.
    Injects auth into ctx.session and stores metadata in ctx.results["auth_meta"].
    """

    def __init__(self, cfg: Dict[str, Any], session: Session, base_url: str):
        # Sırlar config'e düz metin yazılmak zorunda değil: WS_PASSWORD / WS_TOKEN
        # ortam değişkenleri boş alanları doldurur (kurulum sihirbazı bunu önerir).
        cfg = dict(cfg)
        if not (cfg.get("password") or cfg.get("pass")) and os.environ.get("WS_PASSWORD"):
            cfg["password"] = os.environ["WS_PASSWORD"]
        if not (cfg.get("token") or cfg.get("bearer")) and os.environ.get("WS_TOKEN"):
            cfg["token"] = os.environ["WS_TOKEN"]
        self._cfg = cfg
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._auth_type = (cfg.get("type") or "none").lower().strip()
        self._landing_url: Optional[str] = None  # giriş sonrası kimlikli sayfa

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @classmethod
    def authenticate(cls, ctx) -> bool:
        """
        Read auth config from ctx.config["auth"], authenticate, inject session.
        Returns True if authentication succeeded (or no auth configured).
        """
        cfg = (getattr(ctx, "config", None) or {})
        auth_cfg = cfg.get("auth") or {}

        if not auth_cfg or auth_cfg.get("type", "none").lower() in ("none", ""):
            _logger.debug("[AuthManager] No auth config — unauthenticated scan.")
            return True

        session = getattr(ctx, "session", None)
        if session is None:
            session = _hardened_session({})
            ctx.session = session

        base_url = getattr(ctx, "url", "") or ""
        mgr = cls(auth_cfg, session, base_url)
        with _auth_phase():  # giriş POST'u keşif politikasına takılmasın
            ok = mgr._run()

        if not hasattr(ctx, "results") or ctx.results is None:
            ctx.results = {}
        ctx.results.setdefault("auth_meta", {})
        ctx.results["auth_meta"]["type"] = mgr._auth_type
        ctx.results["auth_meta"]["success"] = ok
        ctx.results["auth_meta"]["authenticated"] = ok

        if ok and mgr._auth_type in ("form", "form_login"):
            guard = _install_reauth(session, {"auth": auth_cfg}, relogin=mgr._run,
                                    check_url=mgr._landing_url)
            if guard is not None:
                ctx.results["auth_meta"]["reauth"] = guard.stats  # canlı sayaçlar

        if ok:
            _logger.info(f"[AuthManager] Authentication succeeded (type={mgr._auth_type})")
        else:
            _logger.warning(f"[AuthManager] Authentication FAILED (type={mgr._auth_type})")

        return ok


    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------

    def _run(self) -> bool:
        dispatch = {
            "form": self._form_login,
            "form_login": self._form_login,
            "basic": self._basic_auth,
            "bearer": self._bearer_token,
            "token": self._bearer_token,
            "cookie": self._cookie_inject,
            "api_key": self._api_key,
            "apikey": self._api_key,
            "jwt": self._jwt_auth,
        }
        handler = dispatch.get(self._auth_type)
        if handler is None:
            _logger.warning(f"[AuthManager] Unknown auth type: {self._auth_type!r}")
            return False
        try:
            return handler()
        except Exception as e:
            _logger.error(f"[AuthManager] Auth error ({self._auth_type}): {e}", exc_info=True)
            return False

    # ------------------------------------------------------------------
    # Form login
    # ------------------------------------------------------------------

    def _form_login(self) -> bool:
        login_url = self._cfg.get("login_url") or ""
        if not login_url:
            login_url = self._base_url + "/login"
        if not login_url.startswith("http"):
            login_url = urljoin(self._base_url + "/", login_url.lstrip("/"))

        username = self._cfg.get("username") or self._cfg.get("user") or ""
        password = self._cfg.get("password") or self._cfg.get("pass") or ""
        indicator = self._cfg.get("success_indicator") or ""

        # Step 1: GET login page — discover form fields + CSRF
        try:
            resp = self._session.get(login_url, timeout=15, allow_redirects=True)
            html = resp.text or ""
        except Exception as e:
            _logger.warning(f"[AuthManager] GET {login_url} failed: {e}")
            return False

        form_html, action = _login_form(html)
        fields = _detect_form_fields(form_html)
        csrf_token = _extract_csrf(html)
        # Form başka bir adrese gönderiyorsa (sayfa ≠ action) oraya POST et.
        post_url = urljoin(str(getattr(resp, "url", "") or login_url), action) if action else login_url

        # Fill credentials into detected fields
        user_key = self._detect_field_key(fields, ("username", "user", "email", "login", "name"))
        pass_key = self._detect_field_key(fields, ("password", "pass", "passwd", "pwd"))

        if user_key:
            fields[user_key] = username
        else:
            fields["username"] = username

        if pass_key:
            fields[pass_key] = password
        else:
            fields["password"] = password

        if csrf_token:
            csrf_key = self._find_csrf_key(fields) or "csrf_token"
            fields[csrf_key] = csrf_token

        # Step 2: POST login
        try:
            post_resp = self._session.post(
                post_url, data=fields,
                headers={"Referer": login_url},
                timeout=15, allow_redirects=True,
            )
        except Exception as e:
            _logger.warning(f"[AuthManager] POST {login_url} failed: {e}")
            return False

        body = post_resp.text or ""

        # Step 3: Verify authentication
        if _looks_authenticated(body, indicator):
            self._landing_url = self._landing(post_resp, login_url)
            return True

        # Follow redirect and check again
        final_url = post_resp.url
        if final_url and final_url != login_url:
            try:
                verify_resp = self._session.get(final_url, timeout=10)
                if _looks_authenticated(verify_resp.text or "", indicator):
                    self._landing_url = self._landing(verify_resp, login_url)
                    return True
            except Exception as _e:
                _logger.debug(f"[AuthManager] Auth verify request failed: {_e!r}")

        # Try common success paths
        for path in _VERIFY_PATHS:
            try:
                vr = self._session.get(
                    self._base_url + path, timeout=8, allow_redirects=True,
                )
                if vr.status_code == 200 and _looks_authenticated(vr.text or "", indicator):
                    self._landing_url = self._landing(vr, login_url)
                    return True
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.auth_manager._form_login", _swallowed)
                continue

        _logger.warning("[AuthManager] Form login: no success indicator found.")
        return False

    @staticmethod
    def _landing(resp: Any, login_url: str) -> Optional[str]:
        """Giriş sonrası kimlikli sayfa (oturum-canlılık kontrolü için); giriş sayfasıysa yok."""
        u = str(getattr(resp, "url", "") or "")
        if not u or urlparse(u).path.rstrip("/") == urlparse(login_url).path.rstrip("/"):
            return None
        return u

    @staticmethod
    def _detect_field_key(fields: Dict[str, str], candidates) -> Optional[str]:
        for key in fields:
            kl = key.lower()
            for c in candidates:
                if c in kl:
                    return key
        return None

    @staticmethod
    def _find_csrf_key(fields: Dict[str, str]) -> Optional[str]:
        for key in fields:
            kl = key.lower()
            if any(c in kl for c in ("csrf", "xsrf", "token", "authenticity")):
                return key
        return None

    # ------------------------------------------------------------------
    # Basic auth
    # ------------------------------------------------------------------

    def _basic_auth(self) -> bool:
        username = self._cfg.get("username") or ""
        password = self._cfg.get("password") or ""
        self._session.auth = (username, password)
        return self._verify_auth()

    # ------------------------------------------------------------------
    # Bearer token
    # ------------------------------------------------------------------

    def _bearer_token(self) -> bool:
        token = self._cfg.get("token") or self._cfg.get("bearer") or ""
        if not token:
            _logger.warning("[AuthManager] Bearer token missing in config.")
            return False
        self._session.headers["Authorization"] = f"Bearer {token}"
        return self._verify_auth()

    # ------------------------------------------------------------------
    # Cookie injection
    # ------------------------------------------------------------------

    def _cookie_inject(self) -> bool:
        cookies = self._cfg.get("cookie") or self._cfg.get("cookies") or {}
        if isinstance(cookies, str):
            # "name=value; name2=value2" format
            for part in cookies.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    self._session.cookies.set(k.strip(), v.strip())
        elif isinstance(cookies, dict):
            for k, v in cookies.items():
                self._session.cookies.set(str(k), str(v))
        return self._verify_auth()

    # ------------------------------------------------------------------
    # API Key
    # ------------------------------------------------------------------

    def _api_key(self) -> bool:
        token = self._cfg.get("token") or self._cfg.get("api_key") or ""
        header = self._cfg.get("api_key_header") or "X-API-Key"
        if not token:
            _logger.warning("[AuthManager] API key token missing in config.")
            return False
        self._session.headers[header] = token
        # Also try common alternatives
        for alt in ("X-Auth-Token", "X-Access-Token"):
            if alt != header:
                self._session.headers.setdefault(alt, token)
        return self._verify_auth()

    # ------------------------------------------------------------------
    # JWT auth
    # ------------------------------------------------------------------

    def _jwt_auth(self) -> bool:
        token = self._cfg.get("token") or self._cfg.get("jwt_token") or ""
        username = self._cfg.get("username") or ""
        password = self._cfg.get("password") or ""
        login_url = self._cfg.get("login_url") or ""
        refresh_url = self._cfg.get("jwt_refresh_url") or ""

        if not token and login_url:
            # Obtain token via login endpoint. Alan adları yapılandırılabilir
            # (username_field / password_field): SPA API'leri çoğu kez "email" ister
            # (O7b kimlikli Juice: {"email","password"} → eskiden sabit "username").
            user_field = self._cfg.get("username_field") or "username"
            pass_field = self._cfg.get("password_field") or "password"
            try:
                resp = self._session.post(
                    login_url if login_url.startswith("http") else urljoin(self._base_url + "/", login_url.lstrip("/")),
                    json={user_field: username, pass_field: password},
                    timeout=15,
                )
                data = resp.json() if "json" in resp.headers.get("content-type", "") else {}
                token = _find_token(data) or ""
            except Exception as e:
                _logger.warning(f"[AuthManager] JWT login failed: {e}")

        if not token:
            _logger.warning("[AuthManager] JWT token could not be obtained.")
            return False

        self._session.headers["Authorization"] = f"Bearer {token}"
        # SPA'lar jetonu çoğu kez çereze de yazar ve bazı uçlar yalnız çerezi okur
        # (Juice /rest/user/whoami: req.cookies.token). token_cookie verilirse aynı
        # jeton hedef host için çereze de konur.
        cookie_name = self._cfg.get("token_cookie") or ""
        if cookie_name:
            host = urlparse(self._base_url).hostname or ""
            self._session.cookies.set(str(cookie_name), token, domain=host or None, path="/")

        # Optional refresh
        if refresh_url:
            try:
                r_url = refresh_url if refresh_url.startswith("http") else urljoin(self._base_url + "/", refresh_url.lstrip("/"))
                rr = self._session.post(r_url, json={"token": token}, timeout=10)
                rdata = rr.json() if rr.ok else {}
                for key in ("token", "access_token", "accessToken"):
                    if key in rdata:
                        new_token = rdata[key]
                        self._session.headers["Authorization"] = f"Bearer {new_token}"
                        break
            except Exception as _fix_e:
                _logger.debug(f"[core.auth_manager] {type(_fix_e).__name__}: {_fix_e!r}")

        return self._verify_auth()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _verify_auth(self) -> bool:
        """Verify that current session is authenticated by hitting base URL."""
        indicator = self._cfg.get("success_indicator") or ""
        # Açık oturum-kontrol ucu verilmişse KESİN karar ondan: 2xx + (varsa) gösterge
        # metni. Aksi halde aşağıdaki gevşek sezgi (herhangi bir 200 = giriş) sahte
        # "kimlikli" taramaya yol açabiliyordu.
        check_url = self._cfg.get("auth_check_url") or ""
        if check_url:
            url = check_url if check_url.startswith("http") else urljoin(self._base_url + "/", check_url.lstrip("/"))
            try:
                resp = self._session.get(url, timeout=10, allow_redirects=False)
            except Exception as exc:
                _logger.warning(f"[AuthManager] auth_check_url failed: {exc!r}")
                return False
            body = resp.text or ""
            return 200 <= resp.status_code < 300 and (not indicator or indicator in body)
        for path in ["", "/dashboard", "/profile", "/me", "/api/me", "/api/user"]:
            try:
                url = self._base_url + path if path else self._base_url
                resp = self._session.get(url, timeout=10, allow_redirects=True)
                if resp.status_code in (200, 201) and _looks_authenticated(resp.text or "", indicator):
                    return True
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.auth_manager._verify_auth", _swallowed)
                continue
        # Accept if any 200 received (non-form auth cannot easily detect auth success from body)
        try:
            resp = self._session.get(self._base_url, timeout=10)
            if resp.status_code not in (401, 403):
                return True
        except Exception as _fix_e:
            _logger.debug(f"[core.auth_manager] {type(_fix_e).__name__}: {_fix_e!r}")
        return False


# ---------------------------------------------------------------------------
# Module-level convenience
# ---------------------------------------------------------------------------

def authenticate(ctx) -> bool:
    """Shorthand: AuthManager.authenticate(ctx)."""
    return AuthManager.authenticate(ctx)


__all__ = ["AuthManager", "authenticate"]
