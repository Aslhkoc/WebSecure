"""curl_cffi tarayıcı TLS/JA3 taklidi: profil haritası, CffiResponse, CurlCffiDriver, make_cffi_driver.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import time
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import Optional
from websecure.core.waf_bypass._headers import (
    _logger,
    logger,
)


# ===========================================================================
# MERGED FROM: websecure/core/tls_driver.py
# curl_cffi tabanlı JA3/JA4 TLS parmak izi taklidi
# ===========================================================================

# ---------------------------------------------------------------------------
# Opsiyonel import — curl_cffi kurulu değilse sessizce degrade edilir
# ---------------------------------------------------------------------------
try:
    from curl_cffi.requests import Session as _CffiSession
    _CURL_CFFI_AVAILABLE = True
    _logger.debug("[TLSDriver] curl_cffi mevcut — tarayıcı TLS taklidi aktif.")
except ImportError:
    _CffiSession = None    # type: ignore
    _CURL_CFFI_AVAILABLE = False
    _logger.debug("[TLSDriver] curl_cffi bulunamadı — subprocess curl fallback kullanılacak.")


# ---------------------------------------------------------------------------
# Profil Haritası  (websecure profil adı -> curl_cffi impersonate değeri)
# ---------------------------------------------------------------------------
# TEK KAYNAK: core.identity_profiles — profil adı/takma adı güncel curl_cffi
# impersonate değerine eşler. Eski elle-yazılı harita kaldırıldı (chrome124'te
# tıkanmış, kurulu curl_cffi'nin desteklediği chrome146/firefox147/safari260/tor145
# gibi güncel profilleri kaçırıyordu + UA katmanıyla tutarsızdı).
from websecure.core.identity_profiles import CFFI_PROFILE_MAP as _CFFI_PROFILE_MAP
from websecure.core.identity_profiles import DEFAULT_CFFI_PROFILE as _DEFAULT_CFFI_PROFILE
from websecure.core.identity_profiles import cffi_profile_for as _resolve_profile

# waf_bypass/__init__ bu iki adı buradan re-export eder — tek kaynağa köprü.
CFFI_PROFILE_MAP = _CFFI_PROFILE_MAP
DEFAULT_PROFILE = _DEFAULT_CFFI_PROFILE


# ---------------------------------------------------------------------------
# Çalışma-zamanı destek doğrulaması
# ---------------------------------------------------------------------------
# curl_cffi'nin Python literal listesi derlenmiş ikilinin GERÇEK desteğinden
# fazla olabilir: `impersonate=chrome146` literal'da var ama bu platformdaki
# derlenmiş libcurl-impersonate onu tanımıyorsa curl_cffi çalışma anında
# "Impersonating chrome146 is not supported" fırlatır ve TÜM faz çöker. Hedef
# desteklenmezse güvenli, geniş-derlenmiş profillere düş; kazananı önbellekle.
_IMPERSONATE_FALLBACKS = ("chrome124", "chrome120", "chrome110", "chrome99", "chrome")
_IMPERSONATE_CACHE: Dict[str, str] = {}


def _is_unsupported_impersonate_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "not supported" in msg and ("impersonat" in msg or "chrome" in msg
                                       or "firefox" in msg or "safari" in msg or "edge" in msg)


def _supported_impersonate(target: str) -> str:
    """Hedefi doğrula; derlenmiş ikili desteklemiyorsa fallback zincirine düş."""
    if not _CURL_CFFI_AVAILABLE:
        return target
    if target in _IMPERSONATE_CACHE:
        return _IMPERSONATE_CACHE[target]
    candidates = [target] + [c for c in _IMPERSONATE_FALLBACKS if c != target]
    for cand in candidates:
        try:
            _probe = _CffiSession(impersonate=cand)
            try:
                _probe.close()
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.waf_bypass._cffi._supported_impersonate", _swallowed)
            if cand != target:
                _logger.warning(
                    "[TLSDriver] impersonate=%s bu derlemede desteklenmiyor → %s kullanılacak",
                    target, cand,
                )
            _IMPERSONATE_CACHE[target] = cand
            return cand
        except Exception as exc:
            _logger.debug("%s yutuldu: %r", "core.waf_bypass._cffi._supported_impersonate", exc)
            if _is_unsupported_impersonate_error(exc):
                continue
            # Desteklenmeme dışı bir hata (ör. ağ yok) — hedefi olduğu gibi kullan.
            _IMPERSONATE_CACHE[target] = target
            return target
    _IMPERSONATE_CACHE[target] = target
    return target


# ---------------------------------------------------------------------------
# Hafif yanıt sarmalayıcısı — requests.Response ile aynı arayüz
# ---------------------------------------------------------------------------
class CffiResponse:
    """curl_cffi yanıtını websecure UnifiedResponse ile uyumlu hale getirir."""

    def __init__(self, raw) -> None:
        self._raw = raw

    @property
    def status_code(self) -> int:
        return getattr(self._raw, "status_code", 0)

    @property
    def headers(self) -> Dict[str, str]:
        h = getattr(self._raw, "headers", {})
        return dict(h) if h else {}

    @property
    def text(self) -> str:
        try:
            return self._raw.text
        except (AttributeError, UnicodeDecodeError) as exc:
            logger.debug(f"[WAFBypass] CffiResponse.text decode failed: {exc!r}")
            return ""

    @property
    def content(self) -> bytes:
        return getattr(self._raw, "content", b"")

    @property
    def url(self) -> str:
        return str(getattr(self._raw, "url", ""))

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    @property
    def reason(self) -> str:
        return getattr(self._raw, "reason", "")

    def json(self, **kwargs):
        return self._raw.json(**kwargs)

    def raise_for_status(self):
        return self._raw.raise_for_status()


# ---------------------------------------------------------------------------
# Ana sürücü sınıfı
# ---------------------------------------------------------------------------
@dataclass
class CurlCffiDriver:
    """
    curl_cffi tabanlı HTTP sürücüsü.

    Gerçek tarayıcı JA3/JA4 TLS parmak izi + HTTP/2 başlık sıralaması
    ile istek gönderir. requests.Session ile birebir uyumlu arayüz sunar.

    Kullanım::

        driver = CurlCffiDriver(profile="chrome_124")
        resp = driver.request_once("GET", "https://hedef.com/")
    """

    profile: str = "chrome_124"
    proxy_url: Optional[str] = None
    verify: bool = True
    timeout_pair: tuple[float, float] = (10.0, 30.0)
    extra_headers: Dict[str, str] = field(default_factory=dict)

    # Dahili oturum — yeniden kullanılır
    _session: Any = field(init=False, default=None, repr=False)

    def __post_init__(self) -> None:
        if not _CURL_CFFI_AVAILABLE:
            raise RuntimeError(
                "curl_cffi kurulu değil. "
                "Kurulum: pip install 'websecure-scanner[bypass]' veya pip install curl-cffi"
            )
        impersonate = _supported_impersonate(_resolve_profile(self.profile))
        self._impersonate = impersonate
        proxies = {"https": self.proxy_url, "http": self.proxy_url} if self.proxy_url else None

        self._session = _CffiSession(
            impersonate=impersonate,
            verify=self.verify,
            proxies=proxies,
        )
        if self.extra_headers:
            self._session.headers.update(self.extra_headers)
        _logger.debug(f"[TLSDriver] Oturum oluşturuldu: impersonate={impersonate}, proxy={self.proxy_url}")

    # ------------------------------------------------------------------
    def update_proxy(self, proxy_url: Optional[str]) -> None:
        """Proxy URL'yi çalışma zamanında değiştirir."""
        self.proxy_url = proxy_url
        if self._session is not None:
            proxies = {"https": proxy_url, "http": proxy_url} if proxy_url else {}
            self._session.proxies = proxies


    # ------------------------------------------------------------------
    def request_once(self, method: str, url: str, **kw) -> CffiResponse:
        """
        Tek bir HTTP isteği gönderir.

        kw parametreleri requests.Session.request ile aynıdır:
        headers, params, data, json, files, cookies, allow_redirects, timeout
        """
        if self._session is None:
            raise RuntimeError("CurlCffiDriver başlatılmamış.")

        # Zaman aşımı
        kw.setdefault("timeout", int(self.timeout_pair[1]))

        # Doğrulama — curl_cffi verify parametresini kabul eder
        kw.setdefault("verify", self.verify)

        # Başlıkları birleştir
        headers = dict(kw.pop("headers", {}) or {})
        for k, v in self.extra_headers.items():
            headers.setdefault(k, v)
        if headers:
            kw["headers"] = headers

        t0 = time.monotonic()
        try:
            raw = self._session.request(method.upper(), url, **kw)
            elapsed = time.monotonic() - t0
            _logger.debug(
                f"[TLSDriver] {method.upper()} {url} -> {raw.status_code} ({elapsed*1000:.0f}ms)"
            )
            return CffiResponse(raw)
        except Exception as exc:
            # The compiled libcurl-impersonate may reject a profile only at request
            # time (session creation passed). Rebuild once with a supported profile
            # and retry so the whole phase doesn't die with "… not supported".
            if _is_unsupported_impersonate_error(exc) and self._rebuild_with_fallback():
                _logger.warning(
                    "[TLSDriver] impersonate=%s istek anında reddedildi → %s ile yeniden denendi",
                    getattr(self, "_impersonate", "?"), self._impersonate,
                )
                raw = self._session.request(method.upper(), url, **kw)
                return CffiResponse(raw)
            _logger.warning(f"[TLSDriver] İstek hatası: {exc}")
            raise

    def _rebuild_with_fallback(self) -> bool:
        """Mevcut impersonate profilini bir sonraki fallback'e düşürüp oturumu yeniden kurar."""
        current = getattr(self, "_impersonate", None)
        chain = [c for c in _IMPERSONATE_FALLBACKS if c != current]
        for cand in chain:
            try:
                new_sess = _CffiSession(
                    impersonate=cand,
                    verify=self.verify,
                    proxies=({"https": self.proxy_url, "http": self.proxy_url}
                             if self.proxy_url else None),
                )
                if self.extra_headers:
                    new_sess.headers.update(self.extra_headers)
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.waf_bypass._cffi._rebuild_with_fallback", _swallowed)
                continue
            try:
                self.close()
            except Exception as _swallowed:
                _logger.debug("%s yutuldu: %r", "core.waf_bypass._cffi._rebuild_with_fallback", _swallowed)
            self._session = new_sess
            self._impersonate = cand
            # Bu hedefe gelen tüm gelecekteki istekler de doğrudan bu fallback'i alsın.
            if current:
                _IMPERSONATE_CACHE[current] = cand
            return True
        return False

    # ------------------------------------------------------------------
    def close(self) -> None:
        if self._session is not None:
            try:
                self._session.close()
            except Exception as exc:
                _logger.debug(f"[TLSDriver] Session close failed: {exc!r}")
            self._session = None


# ---------------------------------------------------------------------------
# Yardımcı fabrika fonksiyonu
# ---------------------------------------------------------------------------
def make_cffi_driver(
    profile: str = "chrome_124",
    proxy_url: Optional[str] = None,
    verify: bool = True,
    timeout_connect: float = 10.0,
    timeout_read: float = 30.0,
    headers: Optional[Dict[str, str]] = None,
) -> Optional["CurlCffiDriver"]:
    """
    curl_cffi mevcut değilse None döner; mevcut ise yeni bir CurlCffiDriver örneği döner.
    """
    if not _CURL_CFFI_AVAILABLE:
        return None
    return CurlCffiDriver(
        profile=profile,
        proxy_url=proxy_url,
        verify=verify,
        timeout_pair=(timeout_connect, timeout_read),
        extra_headers=headers or {},
    )
