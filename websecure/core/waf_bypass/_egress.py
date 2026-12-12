"""Tor kontrolü (kimlik yenileme/oto-rotasyon) ve EgressManager; süreç-geneli tekiller burada.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import hashlib
import hmac
import locale
import os
import re
import socket
import threading
import time
from typing import Dict
from typing import List
from typing import Optional
from urllib.parse import urlparse
from websecure.core.waf_bypass._headers import (
    _logger,
    logger,
)
from websecure.core.waf_bypass._proxy import (
    ResidentialProxyPool,
)


class TorController:
    """Tor kontrol portu istemcisi: kimlik doğrulama + SIGNAL NEWNYM.

    Kimlik doğrulama yöntemi ``PROTOCOLINFO`` ile sorulur (tor control-spec §3.21):
    NULL, HASHEDPASSWORD (``password``), COOKIE ve SAFECOOKIE (HMAC meydan okuma).
    Tor Browser (kontrol 9151) yalnız COOKIE/SAFECOOKIE kabul eder — eskiden her
    zaman ``AUTHENTICATE ""`` gönderildiği için 515 alıp hiç IP değiştiremiyordu.

    ``min_interval``: iki NEWNYM arası en kısa süre. Tor zaten ~10 sn'de bir yeni
    kimlik verir; her 403'te (bir taramada binlerce kez) rotasyon denemek devreleri
    boşuna yıkar. Kısıt içindeki çağrı bağlanmadan ``False`` döner (çağıran
    Retry-After/devre kesici yoluna düşer)."""

    _SAFECOOKIE_C2S = b"Tor safe cookie authentication controller-to-server hash"
    _SAFECOOKIE_S2C = b"Tor safe cookie authentication server-to-controller hash"

    def __init__(self, control_port: int = 9051, password: Optional[str] = None,
                 min_interval: float = 12.0):
        self.control_port = control_port
        self.password = password
        self.min_interval = float(min_interval)
        self._rotate_lock = threading.Lock()
        self._last_rotation = 0.0
        self._unreachable_warned = False

    # -- protokol yardımcıları -------------------------------------------------
    @staticmethod
    def _command(f, line: str) -> List[str]:
        """Komut gönder, çok satırlı yanıtı (``250-…`` … ``250 …``) topla."""
        f.write(line + "\r\n")
        f.flush()
        out: List[str] = []
        while True:
            row = f.readline()
            if not row:
                break
            row = row.rstrip("\r\n")
            out.append(row)
            if len(row) < 4 or row[3] == " ":
                break
        return out

    @staticmethod
    def _ok(reply: List[str]) -> bool:
        return bool(reply) and reply[-1].startswith("250")

    _QUOTED_ESC = {"n": b"\n", "t": b"\t", "r": b"\r", "\\": b"\\", '"': b'"', "'": b"'"}

    @classmethod
    def _unquote(cls, quoted: str) -> bytes:
        r"""control-spec QuotedString içeriğini ham baytlara çevirir: ``\\``, ``\"``,
        ``\n``… ve sekizlik ``\NNN``. Satır latin-1 okunduğu için her karakter bir
        bayttır. Bilinmeyen kaçışta ters bölü olduğu gibi korunur."""
        out = bytearray()
        i, n = 0, len(quoted)
        while i < n:
            ch = quoted[i]
            if ch == "\\" and i + 1 < n:
                octal = re.match(r"[0-7]{1,3}", quoted[i + 1:i + 4])
                if octal:
                    out.append(int(octal.group(0), 8) & 0xFF)
                    i += 1 + len(octal.group(0))
                    continue
                esc = cls._QUOTED_ESC.get(quoted[i + 1])
                if esc is not None:
                    out += esc
                    i += 2
                    continue
            out += ch.encode("latin-1", "replace")
            i += 1
        return bytes(out)

    @classmethod
    def _cookie_path_candidates(cls, quoted: str) -> List[str]:
        r"""COOKIEFILE için olası yollar, en olasıdan başlayarak.

        Tor ASCII dışı baytları sekizlik kaçışla gönderir; baytların kodlaması
        platforma bağlıdır: Linux/macOS UTF-8, Windows ANSI kod sayfası (cp1254'te
        'Diğer' → ``Di\360er``). Eskiden sekizlik kaçış çözülmüyordu: Türkçe
        karakterli klasördeki Tor Browser'da çerez bulunamıyor, kimlik doğrulama ve
        TÜM IP rotasyonu sessizce başarısız oluyordu (canlı, 2026-12-12)."""
        raw = cls._unquote(quoted)
        encodings = ["utf-8", locale.getpreferredencoding(False)]
        if os.name == "nt":
            encodings.append("mbcs")
        out: List[str] = []
        for enc in encodings:
            try:
                cand = raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
            if cand not in out:
                out.append(cand)
        return out

    def _authenticate(self, f) -> bool:
        info = self._command(f, "PROTOCOLINFO 1")
        methods: set = set()
        cookie_paths: List[str] = []
        for row in info:
            m = re.search(r"METHODS=(\S+)", row)
            if m:
                methods = set(m.group(1).upper().split(","))
            c = re.search(r'COOKIEFILE="((?:[^"\\]|\\.)*)"', row)
            if c:
                cookie_paths = self._cookie_path_candidates(c.group(1))
        if "NULL" in methods:
            return self._ok(self._command(f, "AUTHENTICATE"))
        if "HASHEDPASSWORD" in methods and self.password:
            pw = str(self.password).replace("\\", "\\\\").replace('"', '\\"')
            return self._ok(self._command(f, f'AUTHENTICATE "{pw}"'))
        cookie = b""
        if cookie_paths and methods & {"COOKIE", "SAFECOOKIE"}:
            last_exc: Optional[OSError] = None
            for cookie_path in cookie_paths:
                try:
                    with open(cookie_path, "rb") as fh:
                        cookie = fh.read()
                    break
                except OSError as exc:
                    last_exc = exc
            if not cookie:
                _logger.warning(f"[Tor] Kontrol çerezi okunamadı ({cookie_paths[0]}): {last_exc}")
        if cookie and "COOKIE" in methods:
            return self._ok(self._command(f, f"AUTHENTICATE {cookie.hex()}"))
        if cookie and "SAFECOOKIE" in methods:
            client_nonce = os.urandom(32)
            ch = self._command(f, f"AUTHCHALLENGE SAFECOOKIE {client_nonce.hex()}")
            m = re.search(r"SERVERHASH=([0-9A-Fa-f]+)\s+SERVERNONCE=([0-9A-Fa-f]+)",
                          " ".join(ch))
            if not (self._ok(ch) and m):
                return False
            server_nonce = bytes.fromhex(m.group(2))
            expected = hmac.new(self._SAFECOOKIE_S2C, cookie + client_nonce + server_nonce,
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected.lower(), m.group(1).lower()):
                _logger.warning("[Tor] SAFECOOKIE sunucu doğrulaması tutmadı — kimlik reddedildi.")
                return False
            client_hash = hmac.new(self._SAFECOOKIE_C2S, cookie + client_nonce + server_nonce,
                                   hashlib.sha256).hexdigest()
            return self._ok(self._command(f, f"AUTHENTICATE {client_hash}"))
        _logger.warning(f"[Tor] Desteklenen kimlik yöntemi yok (METHODS={sorted(methods)}; "
                        "parola gerekiyorsa proxy.tor_control.password ayarlayın).")
        return False

    def _session(self, action):
        """Kontrol portuna bağlan, doğrula, ``action(f)`` çalıştır."""
        try:
            with socket.create_connection(("127.0.0.1", self.control_port), timeout=5) as s:
                f = s.makefile("rw", encoding="latin-1", newline="")
                if not self._authenticate(f):
                    _logger.warning(f"[Tor] Kontrol portu {self.control_port}: kimlik doğrulama başarısız.")
                    return False
                return action(f)
        except OSError as e:
            if not self._unreachable_warned:
                self._unreachable_warned = True
                _logger.warning(f"[Tor] Kontrol portuna ({self.control_port}) bağlanılamadı: {e} "
                                "— IP değiştirme devre dışı.")
            return False

    # -- genel API ---------------------------------------------------------------
    def probe(self) -> bool:
        """Yalnız bağlan + kimlik doğrula (IP değiştirmeden) — açılış kontrolü."""
        return bool(self._session(lambda _f: True))

    def renew_identity(self) -> bool:
        """SIGNAL NEWNYM ile yeni çıkış kimliği iste (kısıtlı; bkz. sınıf belgesi)."""
        with self._rotate_lock:
            now = time.monotonic()
            if self._last_rotation and now - self._last_rotation < self.min_interval:
                return False

            def _newnym(f) -> bool:
                reply = self._command(f, "SIGNAL NEWNYM")
                if not self._ok(reply):
                    _logger.warning(f"[Tor] NEWNYM reddedildi: {' | '.join(reply)}")
                    return False
                return True

            if not self._session(_newnym):
                return False
            self._last_rotation = time.monotonic()
        _logger.info(f"[Tor] Yeni çıkış kimliği istendi (SIGNAL NEWNYM, port {self.control_port}).")
        try:
            from websecure.core.circuit_breaker import cb_reset as _cb_reset
            _cb_reset()
        except Exception as _fix_e:
            logger.debug(f"[core.waf_bypass] {type(_fix_e).__name__}: {_fix_e!r}")
        try:
            from websecure.core.reporting import get_live_monitor
            get_live_monitor().log_rotation(0, f"tor:{self.control_port}")
        except Exception as _fix_e:
            logger.debug(f"[core.waf_bypass] live monitor rotation: {_fix_e!r}")
        return True

# ============================================================================
# Compatibility / Global Helpers (Merged from tor_control.py)
# ============================================================================

_global_tor: Optional[TorController] = None

_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
# Tor Browser SOCKS 9150 → kontrol 9151; Tor servisi SOCKS 9050 → kontrol 9051.
_CONTROL_FOR_SOCKS = {9150: 9151, 9050: 9051}


def tor_control_port_for(cfg: Optional[dict]) -> Optional[int]:
    """Taramanın Tor çıkışına ait kontrol portu (yoksa None).

    Yalnız yerel bir SOCKS çıkışı (Tor) kullanılıyorsa anlamlıdır. Öncelik:
    ``proxy.tor_control.control_port`` (enabled) → SOCKS portundan türetme
    (9150→9151, 9050→9051). Çalışma-anı kararı (``_tor_proxy``) statik
    ``proxy.url``'den önce gelir (sihirbaz Tor'u kapattıysa None)."""
    if not isinstance(cfg, dict):
        return None
    proxy = cfg.get("proxy") if isinstance(cfg.get("proxy"), dict) else {}
    tc = proxy.get("tor_control") if isinstance(proxy.get("tor_control"), dict) else {}
    if "_tor_proxy" in cfg:
        url = cfg.get("_tor_proxy") or ""
    else:
        url = (proxy.get("url") or "") if (proxy.get("enabled") or tc.get("enabled")) else ""
    try:
        pu = urlparse(str(url))
        host, port = (pu.hostname or "").lower(), pu.port
    except ValueError:
        return None
    if not pu.scheme.startswith("socks") or host not in _LOCAL_HOSTS:
        return None
    if tc.get("enabled") and tc.get("control_port"):
        try:
            return int(tc["control_port"])
        except (TypeError, ValueError):
            return None
    return _CONTROL_FOR_SOCKS.get(port or 0)


def setup_tor_control(cfg: Optional[dict]) -> Optional[bool]:
    """Taramanın Tor çıkışı için genel kontrolcüyü kur ve doğrula.

    None: Tor kullanılmıyor. True: kimlik doğrulandı, ban'da IP değiştirilebilir.
    False: port kapalı / kimlik reddedildi (tarama sürer, yalnız rotasyon yok).
    Eskiden kontrolcü yalnız hiçbir profilde olmayan ``tor_control_port`` ile ve
    Tor sihirbazından ÖNCE kuruluyordu → 5029 ban'da 0 rotasyon (circlecoffee)."""
    global _global_tor
    port = tor_control_port_for(cfg)
    if port is None:
        return None
    tc = ((cfg or {}).get("proxy") or {}).get("tor_control") or {}
    _global_tor = TorController(control_port=port, password=tc.get("password") or None)
    return _global_tor.probe()


def rotate_tor_identity() -> bool:
    """Helper to rotate identity if global controller is init."""
    if _global_tor:
        return _global_tor.renew_identity()
    return False


# ============================================================================
# EgressManager — Tor + Residential Proxy havuzunu birleştiren birleşik yönetici
# ============================================================================

class EgressManager:
    """
    Çıkış trafiği yöneticisi.

    Öncelik sırası:
      1. Tor (SOCKS5, 127.0.0.1:9050) — etkinse
      2. Residential Proxy Pool — kayıt varsa
      3. Doğrudan bağlantı (None döner)

    Kullanım::

        em = EgressManager(cfg)
        proxy_url = em.get_next_egress()
        # proxy_url örn: "socks5h://127.0.0.1:9050" veya "http://user:pass@host:port"
        # proxy_url None ise doğrudan bağlantı
    """

    def __init__(self, cfg: dict = None) -> None:
        cfg = cfg or {}

        # Tor ayarları
        tor_cfg = (cfg.get("privacy") or {}).get("tor") or cfg.get("tor") or {}
        self._tor_enabled = bool(tor_cfg.get("enabled", False))
        self._tor_socks_port = int(tor_cfg.get("socks_port", 9050))
        self._tor_proxy_url = f"socks5h://127.0.0.1:{self._tor_socks_port}"

        # Residential proxy havuzu
        try:
            # ResidentialProxyPool defined in this module (merged from proxy_pool.py)
            self._pool: Optional[ResidentialProxyPool] = ResidentialProxyPool(cfg)
        except Exception as exc:
            _logger.debug(f"[EgressManager] ResidentialProxyPool init failed: {exc!r}")
            self._pool = None

        # Tor kontrolcüsü (opsiyonel — Tor kuruluysa)
        self._tor_ctrl: Optional[TorController] = None
        if self._tor_enabled:
            control_cfg = tor_cfg.get("control") or {}
            ctrl_port = int(control_cfg.get("port", 9051))
            ctrl_pass = control_cfg.get("password")
            self._tor_ctrl = TorController(control_port=ctrl_port, password=ctrl_pass)

        _logger.info(
            f"[EgressManager] tor_enabled={self._tor_enabled}, "
            f"pool_size={len(self._pool) if self._pool else 0}"
        )

    # ------------------------------------------------------------------

    def get_next_egress(self, key: str = "", country: Optional[str] = None) -> Optional[str]:
        """
        Bir sonraki çıkış proxy URL'sini döner.

        key     : sticky/hash stratejisi için anahtar (genellikle hedef host)
        country : ülke bazlı hedefleme (yalnızca proxy pool için)
        """
        # 1) Tor
        if self._tor_enabled and self._is_tor_alive():
            return self._tor_proxy_url

        # 2) Residential proxy havuzu
        if self._pool and self._pool.enabled:
            entry = self._pool.next(key=key, country=country)
            if entry:
                return entry.url

        # 3) Doğrudan
        return None

    def record_success(self, proxy_url: str) -> None:
        """Kullanılan proxy'nin başarısını kaydet."""
        if self._pool:
            entry = self._find_entry(proxy_url)
            if entry:
                self._pool.record_success(entry)

    def record_failure(self, proxy_url: str) -> None:
        """Kullanılan proxy'nin başarısızlığını kaydet."""
        if proxy_url == self._tor_proxy_url:
            # Tor başarısızlığı -> yeni kimlik iste
            self.rotate_tor()
            return
        if self._pool:
            entry = self._find_entry(proxy_url)
            if entry:
                self._pool.record_failure(entry)

    def rotate_tor(self) -> bool:
        """Tor kimliğini yenile (SIGNAL NEWNYM)."""
        if self._tor_ctrl:
            return self._tor_ctrl.renew_identity()
        return rotate_tor_identity()

    def _find_entry(self, url: str):
        if self._pool:
            with self._pool._lock:
                for e in self._pool._entries:
                    if e.url == url:
                        return e
        return None

    def _is_tor_alive(self) -> bool:
        """Tor SOCKS portuna bağlanabilirliği hızlıca test eder."""
        import socket
        try:
            with socket.create_connection(("127.0.0.1", self._tor_socks_port), timeout=1):
                return True
        except OSError:
            return False


# ---------------------------------------------------------------------------
# Global EgressManager singleton
# ---------------------------------------------------------------------------

_global_egress: Optional[EgressManager] = None


def init_egress_manager(cfg: dict = None) -> EgressManager:
    """Global EgressManager'ı başlatır."""
    global _global_egress
    _global_egress = EgressManager(cfg or {})
    return _global_egress


def get_egress_manager() -> Optional[EgressManager]:
    """Global EgressManager örneğini döner (başlatılmamışsa None)."""
    return _global_egress


def get_tor_proxy() -> Optional[Dict[str, str]]:
    """
    Return a requests-compatible proxy dict for the current Tor/residential egress.

    Returns ``{"http": url, "https": url}`` or ``None`` if no proxy is configured.
    Used by http._try_rotate_identity() after a ban is detected.
    """
    em = _global_egress
    if em is not None:
        url = em.get_next_egress()
        if url:
            return {"http": url, "https": url}
    return None
