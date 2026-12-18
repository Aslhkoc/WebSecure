"""
websecure.core.session_manager
-------------------------------
Session ve Cookie güvenlik analiz yardımcıları.

Adim 12 — Siniflar:
  CookieAuditResult      — cookie analizi dataclass
  CookieSecurityAnalyzer — HttpOnly/Secure/SameSite eksiklik + etki analizi
  SessionEntropyAnalyzer — session ID tahmin edilebilirlik (Shannon entropy) skoru
  SessionLifecycleProber — logout sonrası geçerlilik + concurrent session limit testi
"""
from __future__ import annotations

import logging
import math
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from websecure.core.http import hardened_session

_logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# CookieAuditResult
# ---------------------------------------------------------------------------

@dataclass
class CookieAuditResult:
    """Holds the security audit findings for a single cookie."""
    name: str
    value_snippet: str = ""
    # Flag state
    http_only: bool = False
    secure: bool = False
    same_site: Optional[str] = None          # "Strict" | "Lax" | "None" | None
    domain: Optional[str] = None
    path: str = "/"
    max_age: Optional[int] = None
    expires: Optional[str] = None
    # Findings
    missing_http_only: bool = False
    missing_secure: bool = False
    missing_same_site: bool = False
    same_site_none_without_secure: bool = False
    overly_broad_domain: bool = False
    session_cookie_no_expiry: bool = False
    # Impact
    issues: List[str] = field(default_factory=list)
    severity: str = "Info"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "http_only": self.http_only,
            "secure": self.secure,
            "same_site": self.same_site,
            "domain": self.domain,
            "path": self.path,
            "issues": self.issues,
            "severity": self.severity,
        }


# ---------------------------------------------------------------------------
# CookieSecurityAnalyzer
# ---------------------------------------------------------------------------

# Cookies that are security-sensitive (session tokens, auth tokens)
_SENSITIVE_COOKIE_NAMES = re.compile(
    r"(sess|token|auth|jwt|sid|csrftoken|xsrf|remember|login|uid|user|account)",
    re.I,
)


class CookieSecurityAnalyzer:
    """
    Analyzes Set-Cookie headers for missing security flags and their impact.

    Checks:
    - HttpOnly missing -> XSS cookie theft risk
    - Secure missing   -> MITM session hijack risk
    - SameSite missing -> CSRF risk
    - SameSite=None without Secure -> cross-site leak
    - Overly broad Domain -> subdomain cookie theft
    - No expiry on session cookie -> session persistence

    SOLID/SRP: Only cookie security flag analysis.
    """

    def parse_set_cookie(self, header_value: str) -> CookieAuditResult:
        """Parse a single Set-Cookie header value into CookieAuditResult."""
        parts = [p.strip() for p in header_value.split(";")]
        if not parts:
            return CookieAuditResult(name="unknown")

        # First part: name=value
        first = parts[0]
        if "=" in first:
            name, _, val = first.partition("=")
        else:
            name, val = first, ""

        result = CookieAuditResult(
            name=name.strip(),
            value_snippet=val[:32],
        )

        for part in parts[1:]:
            pl = part.lower().strip()
            if pl == "httponly":
                result.http_only = True
            elif pl == "secure":
                result.secure = True
            elif pl.startswith("samesite="):
                result.same_site = part.split("=", 1)[1].strip()
            elif pl.startswith("domain="):
                result.domain = part.split("=", 1)[1].strip()
            elif pl.startswith("path="):
                result.path = part.split("=", 1)[1].strip()
            elif pl.startswith("max-age="):
                try:
                    result.max_age = int(part.split("=", 1)[1])
                except ValueError as _fix_e:
                    _logger.debug(f"[core.session_manager] {type(_fix_e).__name__}: {_fix_e!r}")
            elif pl.startswith("expires="):
                result.expires = part.split("=", 1)[1].strip()

        self._audit(result)
        return result

    def _audit(self, r: CookieAuditResult) -> None:
        """Apply security audit rules and populate issues + severity."""
        is_sensitive = bool(_SENSITIVE_COOKIE_NAMES.search(r.name))

        if not r.http_only:
            r.missing_http_only = True
            r.issues.append(
                f"HttpOnly eksik — JavaScript cookie erişimi mümkün "
                f"({'kritik: oturum çalınabilir' if is_sensitive else 'risk: izleme cookie'})"
            )

        if not r.secure:
            r.missing_secure = True
            r.issues.append(
                "Secure flag eksik — HTTP üzerinden iletilir, MITM saldırısıyla çalınabilir"
            )

        if r.same_site is None:
            r.missing_same_site = True
            r.issues.append(
                "SameSite eksik — CSRF saldırısına karşı savunmasız"
            )
        elif r.same_site.lower() == "none" and not r.secure:
            r.same_site_none_without_secure = True
            r.issues.append(
                "SameSite=None ama Secure flag yok — tarayıcı reddeder, güvensiz yapılandırma"
            )

        if r.domain and r.domain.startswith("."):
            r.overly_broad_domain = True
            r.issues.append(
                f"Geniş domain (.{r.domain}) — tüm subdomainler bu cookie'yi okuyabilir"
            )

        if is_sensitive and not r.max_age and not r.expires:
            r.session_cookie_no_expiry = True
            r.issues.append(
                "Session cookie'sinde Max-Age/Expires yok — tarayıcı kapanınca silinir "
                "ama session backend'de geçerli kalabilir"
            )

        # Severity
        if any(x in (r.missing_http_only, r.missing_secure) for x in [True]) and is_sensitive:
            r.severity = "High"
        elif r.issues:
            r.severity = "Medium"
        else:
            r.severity = "Informational"

    def analyze_response(self, response) -> List[CookieAuditResult]:
        """Analyze all Set-Cookie headers from a requests.Response."""
        results: List[CookieAuditResult] = []
        set_cookie_headers = response.headers.getlist("Set-Cookie") if hasattr(
            response.headers, "getlist"
        ) else [
            v for k, v in response.headers.items() if k.lower() == "set-cookie"
        ]
        for hval in set_cookie_headers:
            results.append(self.parse_set_cookie(hval))
        return results


# ---------------------------------------------------------------------------
# SessionEntropyAnalyzer
# ---------------------------------------------------------------------------

class SessionEntropyAnalyzer:
    """
    Collects N session tokens from the target and calculates Shannon entropy
    to estimate session ID predictability.

    Low entropy -> session IDs are guessable / brute-forceable.

    Scoring:
    - < 32 bits: CRITICAL (trivially guessable)
    - 32–64 bits: HIGH (brute-forceable)
    - 64–96 bits: MEDIUM (marginally acceptable)
    - > 96 bits: OK (cryptographically strong)

    SOLID/SRP: Only session entropy analysis.
    """

    _SENSITIVE_NAMES = re.compile(
        r"(sess|token|jsess|phpsess|asp\.net_sessionid|laravel_session|cf_clearance)",
        re.I,
    )

    def __init__(self, timeout: int = 8, sample_count: int = 10, session=None):
        self.timeout = timeout
        self.sample_count = sample_count
        self._session = session  # parent SmartSession reference (for circuit breaker/rate-limit)

    def collect_tokens(self, url: str, cookie_name: Optional[str] = None) -> List[str]:
        """Make sample_count fresh requests and collect distinct session tokens.

        Each request uses a fresh hardened_session() so cookies are NOT shared
        between samples (intentional for entropy testing), while still routing
        through SmartSession circuit-breaker and rate-limiter.
        """
        tokens: List[str] = []
        for _ in range(self.sample_count):
            try:
                # Fresh session per sample — intentional (entropy test requires
                # distinct cookie jars). hardened_session() ensures circuit breaker.
                _sess = hardened_session({})
                _sess.headers["User-Agent"] = f"EntropyProbe/{uuid.uuid4().hex[:6]}"
                r = _sess.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
                jar = dict(r.cookies)
                if cookie_name and cookie_name in jar:
                    tokens.append(jar[cookie_name])
                else:
                    # Pick most likely session token
                    for cname, cval in jar.items():
                        if self._SENSITIVE_NAMES.search(cname) and cval:
                            tokens.append(cval)
                            break
                    else:
                        # First cookie value
                        if jar:
                            tokens.append(next(iter(jar.values())))
            except Exception as e:
                _logger.debug(f"[Entropy] Token collect failed: {e}")
        return [t for t in tokens if t]

    @staticmethod
    def shannon_entropy(token: str) -> float:
        """Compute per-character Shannon entropy in bits."""
        if not token:
            return 0.0
        counts = Counter(token)
        length = len(token)
        entropy = -sum(
            (c / length) * math.log2(c / length) for c in counts.values()
        )
        return entropy

    def effective_entropy_bits(self, token: str) -> float:
        """Effective entropy = per-char entropy × token length."""
        return self.shannon_entropy(token) * len(token)

    def analyze(self, url: str, cookie_name: Optional[str] = None) -> Dict[str, Any]:
        """Collect tokens and compute entropy statistics."""
        tokens = self.collect_tokens(url, cookie_name)
        if not tokens:
            return {"error": "No tokens collected", "samples": 0}

        entropies = [self.effective_entropy_bits(t) for t in tokens]
        avg_entropy = sum(entropies) / len(entropies)
        min_entropy = min(entropies)

        if min_entropy < 32:
            verdict = "KRİTİK — tahmin edilebilir (brute-force riski yüksek)"
            severity = "Critical"
        elif min_entropy < 64:
            verdict = "YÜKSEK — düşük entropi, gelişmiş brute-force mümkün"
            severity = "High"
        elif min_entropy < 96:
            verdict = "ORTA — sınırda kabul edilebilir entropi"
            severity = "Medium"
        else:
            verdict = "GÜVENLİ — kriptografik güçte entropi"
            severity = "Informational"

        # Check uniqueness (sequential tokens?)
        unique_ratio = len(set(tokens)) / len(tokens)

        return {
            "samples": len(tokens),
            "avg_entropy_bits": round(avg_entropy, 1),
            "min_entropy_bits": round(min_entropy, 1),
            "unique_ratio": round(unique_ratio, 2),
            "verdict": verdict,
            "severity": severity,
            "token_samples": [t[:16] + "..." for t in tokens[:3]],
        }


# ---------------------------------------------------------------------------
# SessionLifecycleProber
# ---------------------------------------------------------------------------

class SessionLifecycleProber:
    """
    Tests session validity across lifecycle events:
    - Post-logout validity (session still accepted after logout)
    - Concurrent session limit (multiple sessions from different clients)
    - Session persistence after password change

    SOLID/SRP: Only session lifecycle testing.
    """

    def __init__(self, timeout: int = 10, session=None):
        self.timeout = timeout
        self._session = session  # optional parent SmartSession reference

    @staticmethod
    def _authed_view(resp, anon_body: str, marker: Optional[str]) -> bool:
        """Yanıt OTURUMLU görünümü mü? ``marker`` (auth.valid_marker) verildiyse
        kesin ölçüt odur; yoksa 2xx + login/logout'a yönlenmemiş + anonim
        görünümden belirgin FARKLI gövde (oran < 0.9)."""
        if resp is None or not (200 <= resp.status_code < 300):
            return False
        body = resp.text or ""
        if marker:
            return marker in body
        final = (getattr(resp, "url", "") or "").lower()
        if any(k in final for k in ("login", "logout", "signin", "sign-in")):
            return False
        import difflib
        return difflib.SequenceMatcher(None, anon_body[:20000], body[:20000]).quick_ratio() < 0.9

    def test_post_logout_validity(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Logout sunucu tarafında oturumu geçersiz kılıyor mu (OWASP WSTG-SESS-06)?

        Yalnız kullanıcı tanımlı ``auth`` ile koşar (login_url, username, password,
        logout_url, auth_check_url; ops. valid_marker) — URL TAHMİN EDİLMEZ: yanlış
        logout URL'i "logout hiç olmadı"yı "oturum geçersizleşmedi" gibi gösterir.

        Kanıt zinciri — biri tutmazsa ``tested=False`` (bulgu YOK):
          1. anonim istek korumalı sayfayı GÖREMEZ, login sonrası GÖRÜR
             (login gerçekten çalıştı + sayfa gerçekten korumalı);
          2. logout yapan oturumun KENDİSİ artık göremez (logout gerçekten oldu);
          3. logout ÖNCESİ cookie/Authorization yeni bir istemciden yeniden
             gönderilince sayfa hâlâ GÖRÜNÜYORSA → sunucu oturumu öldürmemiş.
        """
        auth = (config or {}).get("auth") or {}
        logout_url = (auth.get("logout_url") or "").strip()
        protected_url = (auth.get("auth_check_url") or "").strip()
        marker = auth.get("valid_marker") or None
        if not (auth.get("login_url") and auth.get("username") and auth.get("password")
                and logout_url.startswith(("http://", "https://"))
                and protected_url.startswith(("http://", "https://"))):
            return {"tested": False, "reason": "auth.login_url/username/password/logout_url/auth_check_url gerekli"}

        def _fresh():
            s = hardened_session({})
            s.verify = False
            return s

        try:
            from websecure.core.auth_flow import login as _login
            anon_resp = _fresh().get(protected_url, timeout=self.timeout, allow_redirects=True)
            anon_body = anon_resp.text or ""

            s = _fresh()
            _login(s, config)
            pre_cookies = dict(s.cookies)
            pre_authz = s.headers.get("Authorization")
            r_auth = s.get(protected_url, timeout=self.timeout, allow_redirects=True)
            if self._authed_view(anon_resp, anon_body, marker) or not self._authed_view(r_auth, anon_body, marker):
                return {"tested": False, "reason": "login doğrulanamadı ya da sayfa korumalı değil"}
            if not (pre_cookies or pre_authz):
                return {"tested": False, "reason": "login sonrası cookie/token yok"}

            s.get(logout_url, timeout=self.timeout, allow_redirects=True)
            r_self = s.get(protected_url, timeout=self.timeout, allow_redirects=True)
            # Logout eden oturumun kendisi hâlâ görebiliyorsa "logout olmadı" (yanlış
            # URL) ile "sunucu geçersiz kılmadı" AYIRT EDİLEMEZ → belirsiz, bulgu yok.
            # (Yalnız Authorization header'lı durumsuz token'lar bu yüzden test dışı:
            # istemci header'ı tutmaya devam eder.)
            if self._authed_view(r_self, anon_body, marker):
                return {"tested": False, "reason": "logout doğrulanamadı (logout_url yanlış ya da yalnız bearer token)"}

            replay = _fresh()
            replay.cookies.update(pre_cookies)
            if pre_authz:
                replay.headers["Authorization"] = pre_authz
            r_replay = replay.get(protected_url, timeout=self.timeout, allow_redirects=True)
            still_valid = self._authed_view(r_replay, anon_body, marker)
            return {
                "tested": True,
                "post_logout_valid": still_valid,
                "protected_url": protected_url,
                "logout_url": logout_url,
                "replay_status": r_replay.status_code,
                "replayed": sorted(pre_cookies) + (["Authorization"] if pre_authz else []),
                "severity": "High" if still_valid else "Informational",
                "description": (
                    "Logout sonrası eski oturum kimliği hâlâ geçerli — sunucu tarafı "
                    "session invalidation eksik (çalınan cookie/token logout'tan sonra da kullanılabilir)"
                    if still_valid
                    else "Oturum logout sonrası sunucu tarafında geçersiz kılınmış (doğru davranış)"
                ),
            }
        except Exception as e:
            _logger.debug("%s yutuldu: %r", "core.session_manager.test_post_logout_validity", e)
            return {"error": str(e), "tested": False}

    def test_concurrent_sessions(
        self,
        login_url: str,
        protected_url: str,
        credentials: Dict[str, str],
        n_sessions: int = 3,
    ) -> Dict[str, Any]:
        """
        Create N concurrent sessions from different clients.
        Check if earlier sessions are invalidated when new ones are created.
        """
        sessions: List[Dict[str, Any]] = []
        for i in range(n_sessions):
            s = hardened_session({})
            s.verify = False
            s.headers["User-Agent"] = f"ConcurrentTest/{i}/{uuid.uuid4().hex[:8]}"
            try:
                s.post(login_url, data=credentials, timeout=self.timeout, allow_redirects=True)
                cookies = dict(s.cookies)
                if cookies:
                    sessions.append({"session": s, "cookies": cookies, "index": i})
            except Exception as e:
                _logger.debug(f"[SessionLife] concurrent login {i} failed: {e}")

        if len(sessions) < 2:
            return {"error": "Could not create multiple sessions", "tested": False}

        # Check if first session is still valid after N logins
        first = sessions[0]
        first_replay = hardened_session({})
        first_replay.verify = False
        first_replay.cookies.update(first["cookies"])
        try:
            r = first_replay.get(protected_url, timeout=self.timeout, allow_redirects=True)
            first_still_valid = r.status_code == 200 and "login" not in r.url.lower()
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.session_manager.test_concurrent_sessions", _swallowed)
            first_still_valid = False

        return {
            "tested": True,
            "sessions_created": len(sessions),
            "first_session_still_valid": first_still_valid,
            "concurrent_session_limit": not first_still_valid,
            "severity": "Medium" if first_still_valid else "Informational",
            "description": (
                "Concurrent session limiti yok — aynı hesaba N oturum açılabilir"
                if first_still_valid
                else "Eski oturum yeni oturum açılınca geçersiz kılınmış (doğru davranış)"
            ),
        }


__all__ = [
    'CookieAuditResult',
    'CookieSecurityAnalyzer',
    'SessionEntropyAnalyzer',
    'SessionLifecycleProber',
]
