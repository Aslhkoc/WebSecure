"""
websecure.core.redaction
~~~~~~~~~~~~~~~~~~~~~~~~~
Hassas veri maskeleme (redaction) sistemi.
Tüm tarama bulgularındaki password, token, secret, cookie gibi değerler
raporlamadan önce bu modül tarafından temizlenir.

FAZ 4.1: reporting.py'den ayrıştırıldı.
Geriye dönük uyumluluk: reporting.py bu modülden import edip re-export eder.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict

# ---------------------------------------------------------------------------
# Maskelenecek anahtar adları
# ---------------------------------------------------------------------------
REDACT_KEYS: frozenset = frozenset({
    "password", "passwd", "token", "authorization", "auth", "secret",
    "api_key", "apikey", "access_token", "refresh_token", "session",
    "cookie", "set-cookie", "csrf", "csrf_token", "xsrf",
})

_MASK = "<redacted>"

# ---------------------------------------------------------------------------
# Regex desenleri
# ---------------------------------------------------------------------------
_JWT_RE    = re.compile(r"\beyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.]{20,}\b", re.I)
_HEX_RE    = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_EMAIL_RE  = re.compile(r"[\w\.-]+@[\w\.-]+\.\w+")
# Çerez maskelemesi YALNIZ gerçek çerez bağlamında (2026-12-11). Eski desen
# ``(^|;\s*)ad=`` HER metne uygulanıyordu: "AD=" ile başlayan metni ilk ";"e kadar
# tümüyle yutuyor (.env içeriği → "APP_ENV=<redacted>", "id=1&id=2" HPP kanıtı)
# ve "text/html; charset=utf-8" → "charset=<redacted>" yapıyordu; hedeflediği
# "Cookie: sid=…" satırını ise hiç yakalamıyordu.
#   * "Cookie:" satırı → tüm değerler; "Set-Cookie:" satırı → yalnız ilk (asıl) çift
#     (Path/Expires/SameSite öznitelikleri sır değildir).
#   * Metnin TAMAMI ";" ile ayrılmış çerez dizisiyse (ör. "sid=abc; theme=dark").
_COOKIE_LINE_RE = re.compile(r"(?im)^([ \t]*(set-)?cookie[ \t]*:[ \t]*)([^\r\n]*)")
_COOKIE_PAIR_RE = re.compile(r"([A-Za-z0-9_\-.]{1,64}=)[^;]*")
_COOKIE_JAR_RE = re.compile(
    r"^\s*[A-Za-z0-9_\-.]{1,64}=[^;\s]*(?:;\s*[A-Za-z0-9_\-.]{1,64}=[^;\s]*)+;?\s*$")


def _mask_cookie_line(m: "re.Match[str]") -> str:
    head, is_set, value = m.group(1), m.group(2), m.group(3)
    return head + _COOKIE_PAIR_RE.sub(lambda p: p.group(1) + _MASK, value, count=1 if is_set else 0)


def _mask_cookies(t: str) -> str:
    t = _COOKIE_LINE_RE.sub(_mask_cookie_line, t)
    if _COOKIE_JAR_RE.match(t):
        t = _COOKIE_PAIR_RE.sub(lambda p: p.group(1) + _MASK, t)
    return t

# Pre-compiled per-key patterns to avoid recompiling on every _redact_str() call
_KEY_RE_PAIRS = [
    (
        re.compile(fr'("{re.escape(k)}"\s*:\s*")([^"]+)"', re.IGNORECASE),
        re.compile(fr'({re.escape(k)})=([^\s;&]+)', re.IGNORECASE),
    )
    for k in REDACT_KEYS
]


# ---------------------------------------------------------------------------
# Temel maskeleme işlevleri
# ---------------------------------------------------------------------------

def _redact_str(s: str) -> str:
    """Tek bir string değerini yerleşik pattern'lara göre maskeler."""
    if not s:
        return s
    t = s
    t = _JWT_RE.sub(_MASK, t)
    t = _BEARER_RE.sub("Bearer " + _MASK, t)
    t = _HEX_RE.sub(_MASK, t)
    t = _EMAIL_RE.sub(_MASK, t)
    t = _mask_cookies(t)
    for json_re, eq_re in _KEY_RE_PAIRS:
        t = json_re.sub(fr'\1{_MASK}"', t)
        t = eq_re.sub(r'\1=' + _MASK, t)
    return t


# ---------------------------------------------------------------------------
# Gerçek (kullanıcıya ait) gizli değerler kaydı
# ---------------------------------------------------------------------------
# Canlı izleme (terminal paneli + masaüstü penceresi + istek günlüğü) DENENEN
# değerleri (saldırı payload'ı, tahmin edilen e-posta/şifre) olduğu gibi gösterir;
# yalnız kullanıcının config'te verdiği GERÇEK kimlik bilgileri maskelenir.
# Anahtar-adı tabanlı redact_sensitive bunun için uygun değildir: şifre alanına
# denenen SQLi'yi ve her e-postayı da gizler.
# Kullanıcı adı/e-posta BİLEREK yok: gizli değildir ve "admin" gibi değerler
# maskelenirse denenen payload'lar (admin' OR 1=1--) bozulur.
_SECRET_HINT_RE = re.compile(
    r"pass|pwd|secret|token|api[_-]?key|cookie|authorization|bearer|session|"
    r"credential|otp|totp|private[_-]?key", re.IGNORECASE)
_KNOWN_SECRETS: set = set()
_KNOWN_SECRETS_MIN_LEN = 4
# "Bearer X" / "Basic X" / "Token X" / "ApiKey X" / "Digest X": şema + token.
_AUTH_SCHEME_RE = re.compile(r"(?:bearer|basic|token|apikey|digest)\s+(\S+)", re.IGNORECASE)


def register_secret(value: Any) -> None:
    """Gerçek bir gizli değeri kaydet (kısa/boş değerler yok sayılır).

    Şema önekli (``Bearer <tok>``) bir değerde ÇIPLAK token da kaydedilir:
    aynı token bir URL parametresinde veya gövdede şemasız geçebilir; yoksa
    header'da maskelenip URL'de sızardı.
    """
    s = str(value or "").strip()
    if len(s) >= _KNOWN_SECRETS_MIN_LEN:
        _KNOWN_SECRETS.add(s)
        m = _AUTH_SCHEME_RE.match(s)
        if m and len(m.group(1)) >= _KNOWN_SECRETS_MIN_LEN:
            _KNOWN_SECRETS.add(m.group(1))


def register_config_secrets(node: Any, _key: str = "", _depth: int = 0) -> int:
    """Config ağacındaki kimlik-benzeri anahtarların değerlerini kaydeder
    (auth.password, auth.username, headers.Authorization, cookie, api_key …).
    Döner: kaydedilen değer sayısı."""
    if _depth > 8:
        return 0
    n = 0
    if isinstance(node, dict):
        for k, v in node.items():
            n += register_config_secrets(v, str(k), _depth + 1)
    elif isinstance(node, (list, tuple)):
        for v in node:
            n += register_config_secrets(v, _key, _depth + 1)
    elif isinstance(node, str) and _key and _SECRET_HINT_RE.search(_key):
        before = len(_KNOWN_SECRETS)
        register_secret(node)
        n += len(_KNOWN_SECRETS) - before
    return n


def mask_known_secrets(text: Any) -> str:
    """Metindeki kayıtlı GERÇEK gizli değerleri maskeler; gerisine dokunmaz."""
    s = str(text or "")
    if not s or not _KNOWN_SECRETS:
        return s
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        if secret in s:
            s = s.replace(secret, _MASK)
    return s


def _placeholder(kind: str, value: str) -> str:
    import hashlib
    return f"<{kind}:{hashlib.sha1(value.encode('utf-8', 'ignore')).hexdigest()[:6]}>"


def redact_text(s: str) -> str:
    """Serbest metin (HTTP yanıt gövdesi) için maskeleme. ``_redact_str``'den farkı:
    cookie-başlığı deseni UYGULANMAZ (gövde ``AD=`` ile başlıyorsa ilk ``;``'e kadar
    TÜM metni yutuyordu) ve e-posta/uzun hex değerleri ayırt edilebilir yer
    tutucuyla maskelenir (aynı değer → aynı yer tutucu; IDOR'da sahiplik farkı
    görünür, değer görünmez). Config'teki gerçek sırlar da maskelenir."""
    if not s:
        return s
    t = _JWT_RE.sub(_MASK, s)
    t = _BEARER_RE.sub("Bearer " + _MASK, t)
    t = _mask_cookies(t)
    t = _EMAIL_RE.sub(lambda m: _placeholder("email", m.group(0)), t)
    t = _HEX_RE.sub(lambda m: _placeholder("hex", m.group(0)), t)
    for json_re, eq_re in _KEY_RE_PAIRS:
        t = json_re.sub(fr'\1{_MASK}"', t)
        t = eq_re.sub(r'\1=' + _MASK, t)
    return mask_known_secrets(t)


def redact_sensitive(val: Any, _depth: int = 0, _max: int = 6) -> Any:
    """
    Herhangi bir Python değerini (dict, list, str, bytes) yinelemeli olarak maskeler.
    Raporlama sistemine girmeden önce her bulguya uygulanır.
    """
    if _depth > _max:
        return _MASK
    if isinstance(val, dict):
        out: Dict[str, Any] = {}
        for k, v in val.items():
            if str(k).lower() in REDACT_KEYS:
                out[k] = _MASK
            else:
                out[k] = redact_sensitive(v, _depth + 1, _max)
        return out
    if isinstance(val, (list, tuple, set)):
        typ = type(val)
        return typ(redact_sensitive(x, _depth + 1, _max) for x in val)
    if isinstance(val, (bytes, str)):
        s = val.decode("utf-8", "ignore") if isinstance(val, bytes) else val
        return _redact_str(s)
    return val


# ---------------------------------------------------------------------------
# Logging filter — log mesajlarında hassas verileri maskeler
# ---------------------------------------------------------------------------

class RedactFilter(logging.Filter):
    """
    Python logging pipeline'ına eklenerek tüm log mesajlarındaki
    hassas verilerin (token, password vb.) maskelenmesini sağlar.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(redact_sensitive(a) for a in record.args)
        elif isinstance(record.args, dict) and record.args:
            record.args = {k: redact_sensitive(v) for k, v in record.args.items()}
        if isinstance(record.msg, str):
            record.msg = _redact_str(record.msg)
        return True


__all__ = [
    "REDACT_KEYS",
    "redact_sensitive",
    "redact_text",
    "RedactFilter",
    "_redact_str",
    "_MASK",
    # Canlı izleme gizliliği: gerçek config sırlarını kaydet + çıktıda maskele.
    "register_secret",
    "register_config_secrets",
    "mask_known_secrets",
]
