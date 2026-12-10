"""
websecure.core.exceptions
~~~~~~~~~~~~~~~~~~~~~~~~~
Merkezi exception hiyerarşisi. Tüm scanner ve core modülleri bu exception'ları kullanır.
Her exception; url, param, payload ve orijinal hatayı taşır — sessiz failure imkansız.
"""
from __future__ import annotations

from typing import Optional

try:
    import requests as _requests_lib
except ImportError:  # requests opsiyonel; wrap_requests_error guard'ı var
    _requests_lib = None  # type: ignore[assignment]

# Ağ hataları requests hiyerarşisinden de türer: SmartSession requests hatasını
# NetworkError'a sarar; tarayıcıların `except requests.exceptions.Timeout /
# ConnectionError / RequestException` blokları sarılmış hatayı da yakalamalı
# (önceden yakalamıyordu → her ağ hatası "Unexpected error" olarak düşüyordu).
if _requests_lib is not None:
    _ReqBase = _requests_lib.exceptions.RequestException
    _ReqTimeout = _requests_lib.exceptions.Timeout
    _ReqConn = _requests_lib.exceptions.ConnectionError
    _ReqSSL = _requests_lib.exceptions.SSLError
else:  # pragma: no cover
    _ReqBase = _ReqTimeout = _ReqConn = _ReqSSL = Exception


# ---------------------------------------------------------------------------
# Root
# ---------------------------------------------------------------------------

class WebSecureError(Exception):
    """Tüm WebSecure hatalarının base sınıfı."""

    def __init__(
        self,
        message: str,
        *,
        url: str = "",
        param: str = "",
        payload: str = "",
        original_exc: Optional[BaseException] = None,
    ) -> None:
        self.url = url
        self.param = param
        self.payload = payload
        self.original_exc = original_exc
        super().__init__(message)

    def __str__(self) -> str:
        parts = [super().__str__()]
        if self.url:
            parts.append(f"url={self.url!r}")
        if self.param:
            parts.append(f"param={self.param!r}")
        if self.payload:
            parts.append(f"payload={self.payload!r}")
        if self.original_exc:
            parts.append(f"caused_by={self.original_exc!r}")
        return " | ".join(parts)


# ---------------------------------------------------------------------------
# Network errors — ağ katmanı hataları
# ---------------------------------------------------------------------------

class NetworkError(WebSecureError, _ReqBase):
    """Ağ katmanından kaynaklanan hatalar (requests.RequestException da sayılır)."""


class ConnectionRefusedError(NetworkError, _ReqConn):  # noqa: A001 — intentional shadow
    """Hedefe bağlantı kurulamadı (refused veya unreachable)."""


class RequestTimeoutError(NetworkError, _ReqTimeout):
    """İstek zaman aşımına uğradı."""


class SSLHandshakeError(NetworkError, _ReqSSL):
    """SSL/TLS el sıkışması başarısız oldu."""


# ---------------------------------------------------------------------------
# Yardımcı: requests exception'larını WebSecure hiyerarşisine çevir
# ---------------------------------------------------------------------------

def wrap_requests_error(
    exc: BaseException,
    *,
    url: str = "",
    param: str = "",
    payload: str = "",
) -> NetworkError:
    """
    requests / urllib3 exception'ını uygun NetworkError alt sınıfına çevirir.
    Her zaman bir NetworkError döndürür — çağıran kod exception türünü bilir.
    requests yüklü değilse generic NetworkError döner (sözleşme bozulmaz).
    """
    if _requests_lib is not None:
        if isinstance(exc, _requests_lib.exceptions.SSLError):
            return SSLHandshakeError(
                str(exc), url=url, param=param, payload=payload, original_exc=exc
            )
        if isinstance(exc, (
            _requests_lib.exceptions.Timeout,
            _requests_lib.exceptions.ConnectTimeout,
            _requests_lib.exceptions.ReadTimeout,
        )):
            return RequestTimeoutError(
                str(exc), url=url, param=param, payload=payload, original_exc=exc
            )
        if isinstance(exc, _requests_lib.exceptions.ConnectionError):
            return ConnectionRefusedError(
                str(exc), url=url, param=param, payload=payload, original_exc=exc
            )
    # Genel hata ya da requests yoksa -> NetworkError
    return NetworkError(
        str(exc), url=url, param=param, payload=payload, original_exc=exc
    )


__all__ = [
    "WebSecureError",
    "NetworkError",
    "ConnectionRefusedError",
    "RequestTimeoutError",
    "SSLHandshakeError",
    "wrap_requests_error",
]
