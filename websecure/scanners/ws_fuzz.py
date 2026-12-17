"""
websecure.scanners.ws_fuzz
--------------------------
Full WebSocket Fuzzing Scanner.

Techniques:
- WS endpoint discovery (page source + common path probing)
- Raw WebSocket connection via socket (no external library required)
- Payload injection: XSS, SQLi, NoSQLi, SSTI, CMDI, path traversal, null-byte
- CSWSH: rastgele yabancı / null Origin + oturum çerezi; şiddet çerez bağlamına
  (SameSite) ve bağlantının çereze bağlı olup olmadığına göre (tek test)
- Unauthenticated data access detection
- Subprotocol fuzzing
- Response anomaly / sensitive data detection
- Parallel payload testing via ThreadPoolExecutor
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import random
import string
import re
import socket
import ssl
import struct
from concurrent.futures import as_completed
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .base import BaseScanner
from websecure.core.reporting import add_result
from websecure.core.concurrency import ContextThreadPoolExecutor

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Payload catalog  (payload, category, short description)
# ---------------------------------------------------------------------------
_WS_PAYLOADS: List[Tuple[str, str, str]] = [
    # XSS
    ("<script>alert(1)</script>",           "xss",           "HTML script injection"),
    ("<img src=x onerror=alert(1)>",        "xss",           "onerror handler"),
    ("javascript:alert(1)",                 "xss",           "JS protocol"),
    # SQLi
    ("' OR '1'='1",                         "sqli",          "SQL tautology (single)"),
    ("\" OR 1=1--",                         "sqli",          "SQL tautology (double)"),
    ("' UNION SELECT 1,2,3--",              "sqli",          "UNION probe"),
    # Command injection
    ("; echo WSTEST_$(id)",                 "cmdi",          "Unix id via echo"),
    ("| echo WSTEST_$(id)",                 "cmdi",          "Pipe Unix id"),
    ("`echo WSTEST_$(whoami)`",             "cmdi",          "Backtick whoami"),
    ("& echo WSTEST_%USERNAME%",            "cmdi",          "Windows USERNAME"),
    # NoSQLi
    ('{"$ne": null}',                       "nosqli",        "MongoDB $ne:null"),
    ('{"$gt": ""}',                         "nosqli",        "MongoDB $gt empty"),
    ('{"$where": "1==1"}',                  "nosqli",        "MongoDB $where"),
    # SSTI
    ("{{7*7}}",                             "ssti",          "Jinja2/Twig math"),
    ("${7*7}",                              "ssti",          "FreeMarker/Mako math"),
    ("#{7*7}",                              "ssti",          "Ruby ERB math"),
    # Path traversal
    ("../../../etc/passwd",                 "path_traversal","Unix path traversal"),
    ("..\\..\\..\\windows\\win.ini",        "path_traversal","Windows path traversal"),
    # Null byte
    ("test\x00admin",                       "null_byte",     "Null byte injection"),
    # JSON polyglot
    ('{"action":"admin","role":"admin"}',   "mass_assign",   "Role escalation"),
    # Format string
    ("%s%s%s%s%s%n",                        "format_str",    "Format string probe"),
]

# Patterns that indicate a successful injection in WS response
_SUCCESS_PATTERNS: List[Tuple[str, str, str]] = [
    # (regex, vuln_type, description)
    (r"<script>alert\(1\)</script>",                    "xss",           "XSS payload reflected"),
    (r"uid=\d+\(.*?\)\s+gid=\d+",                      "cmdi",          "Unix id command executed"),
    (r"root:.*:0:0:",                                   "cmdi",          "/etc/passwd read"),
    (r"WSTEST_",                                        "cmdi",          "Echo marker reflected"),
    (r"\[extensions\].*for 16-bit app",                 "cmdi",          "Windows win.ini read"),
    (r"(?i)\bSQL syntax\b|ORA-\d{4}|PSQLException",    "sqli",          "SQL error in response"),
    (r"MongoError|CastError",                           "nosqli",        "MongoDB error"),
    (r"^49$|[>\s]49[<\s]",                              "ssti",          "SSTI math result (7*7=49)"),
    (r"(?i)(exception|traceback|stack.?trace)",         "info_leak",     "Server error leak"),
    (r"(?i)(password|secret|api_key|private_key)",      "info_leak",     "Sensitive keyword in response"),
]

# Common WebSocket paths to probe
_WS_PATHS = [
    "/ws", "/websocket", "/socket", "/socket.io/",
    "/ws/v1", "/api/ws", "/api/websocket",
    "/realtime", "/live", "/stream",
    "/chat", "/events", "/feed",
    "/notify", "/push", "/hub",
]

# Kimliksiz veri sızıntısı: yalnız gerçekten kişisel/gizli alanlar (eskiden "id",
# "name", "user" de vardı → her olay mesajı "High veri sızıntısı" sayılıyordu).
_SENSITIVE_RESPONSE_PATTERNS = re.compile(
    r'"(email|e_mail|password|passwd|token|access_token|api_key|secret|role|is_admin|'
    r'balance|phone|address|ssn)"\s*:',
    re.I,
)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"   # RFC 6455 §1.3


def _ws_accept(key: str) -> str:
    """Sunucunun döndürmesi gereken Sec-WebSocket-Accept değeri."""
    return base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()


def _handshake_ok(raw_response: str, key: str) -> bool:
    """Gerçek WebSocket el sıkışması mı: durum satırı 101 + Upgrade: websocket +
    anahtara karşılık gelen Sec-WebSocket-Accept. Gövdesinde '101' ve 'websocket'
    geçen sıradan bir sayfa (SPA, belge) artık uç sanılmaz."""
    head, _, _ = raw_response.partition("\r\n\r\n")
    lines = head.split("\r\n")
    if not lines or not re.match(r"HTTP/1\.[01] 101\b", lines[0]):
        return False
    hdrs = {}
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep:
            hdrs[k.strip().lower()] = v.strip()
    return (hdrs.get("upgrade", "").lower() == "websocket"
            and hdrs.get("sec-websocket-accept", "") == _ws_accept(key))


_VOLATILE_RX = re.compile(r"[0-9a-f]{8,}|\d+", re.IGNORECASE)


def _norm_msg(msg: Optional[str]) -> str:
    """Bağlantıya göre değişen zararsız değerleri (zaman damgası, sayaç, bağlantı
    kimliği) sabitler: yalnız gerçek içerik farkı kalır."""
    return _VOLATILE_RX.sub("0", msg or "")


def _cookie_header(session: Any, ws_url: str) -> str:
    """Oturumun WS host'una ait çerezleri ``Cookie`` başlığı olarak (tarayıcının
    el sıkışmaya ekleyeceği gibi). Oturum yoksa boş."""
    host = (urlparse(ws_url).hostname or "").lower()
    try:
        from websecure.scanners.csrf import _domain_matches
        return "; ".join(f"{c.name}={c.value}" for c in (getattr(session, "cookies", None) or [])
                         if _domain_matches(host, getattr(c, "domain", "")))
    except TypeError:
        return ""


# ---------------------------------------------------------------------------
# Raw WebSocket implementation (no external dependency)
# ---------------------------------------------------------------------------

def _make_ws_key() -> str:
    return base64.b64encode(os.urandom(16)).decode()


def _make_frame(payload: str, opcode: int = 0x1) -> bytes:
    """Build a masked client WebSocket text frame (RFC 6455)."""
    data = payload.encode("utf-8", errors="replace")
    length = len(data)
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))

    frame = bytearray()
    frame.append(0x80 | opcode)          # FIN + opcode
    if length <= 125:
        frame.append(0x80 | length)
    elif length <= 65535:
        frame.append(0x80 | 126)
        frame.extend(struct.pack("!H", length))
    else:
        frame.append(0x80 | 127)
        frame.extend(struct.pack("!Q", length))
    frame.extend(mask)
    frame.extend(masked)
    return bytes(frame)


def _read_frame(sock: socket.socket, timeout: float = 3.0) -> Optional[str]:
    """Read a single WebSocket frame from server, return decoded text."""
    sock.settimeout(timeout)
    try:
        header = b""
        while len(header) < 2:
            chunk = sock.recv(2 - len(header))
            if not chunk:
                return None
            header += chunk

        opcode = header[0] & 0x0F
        if opcode == 0x8:   # connection close frame
            return None

        payload_len = header[1] & 0x7F
        if payload_len == 126:
            ext = sock.recv(2)
            payload_len = struct.unpack("!H", ext)[0]
        elif payload_len == 127:
            ext = sock.recv(8)
            payload_len = struct.unpack("!Q", ext)[0]

        if payload_len > 131072:  # cap at 128 KB
            return None

        data = b""
        while len(data) < payload_len:
            chunk = sock.recv(payload_len - len(data))
            if not chunk:
                break
            data += chunk

        return data.decode("utf-8", errors="replace")
    except (OSError, ssl.SSLError, struct.error) as exc:
        logger.debug(f"[WSFuzz] Frame read error: {exc!r}")
        return None


class _RawWSConn:
    """Minimal raw WebSocket connection (plain or TLS)."""

    def __init__(self, url: str, extra_headers: Dict[str, str] = None, timeout: float = 5.0):
        self._url = url
        self._headers = extra_headers or {}
        self._timeout = timeout
        self._sock: Optional[socket.socket] = None
        self.connected = False

    def connect(self) -> bool:
        parsed = urlparse(self._url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

        key = _make_ws_key()
        raw = socket.create_connection((host, port), timeout=self._timeout)

        if parsed.scheme == "wss":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)

        self._sock = raw

        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {parsed.netloc.rsplit('@', 1)[-1] or host}",   # varsayılan dışı port dahil
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in self._headers.items():
            lines.append(f"{k}: {v}")
        lines += ["", ""]
        raw.sendall("\r\n".join(lines).encode())

        resp = b""
        while b"\r\n\r\n" not in resp and len(resp) < 65536:
            chunk = raw.recv(4096)
            if not chunk:
                break
            resp += chunk

        self.connected = _handshake_ok(resp.decode("utf-8", errors="replace"), key)
        return self.connected

    def send(self, text: str) -> bool:
        if not self._sock or not self.connected:
            return False
        try:
            self._sock.sendall(_make_frame(text))
            return True
        except OSError as exc:
            logger.debug(f"[WSFuzz] Send error: {exc!r}")
            return False

    def recv(self, timeout: float = 3.0) -> Optional[str]:
        return _read_frame(self._sock, timeout) if self._sock else None

    def close(self):
        if self._sock:
            try:
                self._sock.sendall(_make_frame("", opcode=0x8))
                self._sock.close()
            except OSError as exc:
                logger.debug(f"[WSFuzz] Close error: {exc!r}")
            self._sock = None
        self.connected = False


# ---------------------------------------------------------------------------
# WebSocketFuzzer
# ---------------------------------------------------------------------------

class WebSocketFuzzer(BaseScanner):
    """Full WebSocket security scanner with injection, origin bypass, and auth testing."""

    name = "ws_fuzz"
    MAX_WORKERS = 4

    def run(self, target: str, **kwargs) -> Any:
        bucket = self.name
        self.results.setdefault(bucket, [])

        ws_endpoints = self._discover_endpoints(target)
        if not ws_endpoints:
            logger.info(f"[WSFuzz] No WebSocket endpoints found on {target}")
            return self.results

        logger.info(f"[WSFuzz] Scanning {len(ws_endpoints)} WebSocket endpoint(s)")
        for ws_url in ws_endpoints:
            self._fuzz_endpoint(ws_url, bucket)
            self._test_cswsh(ws_url, bucket)

        return self.results

    def _session_probe(self, ws_url: str, origin: str,
                       cookie: str) -> Tuple[bool, Optional[str]]:
        """(el sıkışma kabul edildi mi, ilk mesaj). Sunucu bağlanınca kendiliğinden
        mesaj atmazsa zararsız bir ping gönderilir."""
        headers = {"Origin": origin}
        if cookie:
            headers["Cookie"] = cookie
        conn = _RawWSConn(ws_url, extra_headers=headers, timeout=5.0)
        try:
            if not conn.connect():
                return False, None
            msg = conn.recv(timeout=1.5)
            if msg is None and conn.send('{"type":"ping"}'):
                msg = conn.recv(timeout=1.5)
            return True, msg
        except (OSError, ssl.SSLError) as exc:
            logger.debug("[CSWSH] probe %s (%s): %r", ws_url, origin, exc)
            return False, None
        finally:
            conn.close()

    def _test_cswsh(self, ws_url: str, bucket: str) -> None:
        """
        Cross-Site WebSocket Hijacking: saldırgan sayfası kurbanın tarayıcısında WS
        açar; tarayıcı Origin'i saldırgan sitesi olarak, çerezleri de kurbanınki
        olarak gönderir. Açık için ÜÇ şart birlikte aranır:
          1. sunucu RASTGELE yabancı (ya da null) Origin'i kabul ediyor,
          2. tarayıcı çerezi siteler-arası gönderir (SameSite=None / özniteliksiz),
          3. bağlantı çereze bağlı: çerezsiz reddediliyor ya da farklı (oturuma özel)
             veri veriyor.
        Herkese açık (kimliksiz) bir akışın Origin denetlememesi tek başına açık değildir.
        """
        host = (urlparse(ws_url).hostname or "").lower()
        cookie = _cookie_header(self.session, ws_url)
        try:
            from websecure.scanners.csrf import cookie_context
            ctx = cookie_context(self.session, host)
        except Exception as exc:  # noqa: BLE001 — bağlam yoksa "çerez yok" say
            logger.debug("[CSWSH] cookie context: %r", exc)
            ctx = "none"
        tok = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
        accepted, origin, msg = False, "", None
        for origin in (f"https://wsv{tok}.example.com", "null"):
            accepted, msg = self._session_probe(ws_url, origin, cookie)
            if accepted:
                break
        if not accepted:
            return                                       # Origin denetleniyor
        evidence: Dict[str, Any] = {"origin": origin, "cookie_context": ctx,
                                    "first_message": (msg or "")[:200]}
        if ctx == "none" or not cookie:
            sev, verdict = "Low", ("Origin is not validated, but no cookie-based session was "
                                   "observed for this host — exploitable only if the socket "
                                   "authenticates with ambient cookies.")
        else:
            anon_ok, anon_msg = self._session_probe(ws_url, origin, "")
            evidence.update({"accepted_without_cookies": anon_ok,
                             "anonymous_first_message": (anon_msg or "")[:200]})
            # Saat/sayaç/oturum-kimliği farkı 'oturuma bağlı veri' sayılmaz: sayılar ve
            # onaltılık dizgiler normalleştirilip karşılaştırılır.
            session_bound = (not anon_ok) or (bool(msg) and _norm_msg(msg) != _norm_msg(anon_msg))
            if ctx == "samesite":
                sev, verdict = "Low", ("Origin is not validated, but session cookies are "
                                       "SameSite=Lax/Strict — the browser does not attach them "
                                       "to a cross-site WebSocket handshake (mitigated).")
            elif session_bound:
                sev, verdict = "High", ("Cross-site handshake with the victim's cookies is "
                                        "accepted and the connection is session-bound "
                                        + ("(rejected without cookies)." if not anon_ok
                                           else "(different data than without cookies)."))
            else:
                sev, verdict = "Medium", ("Cross-site handshake with cookies is accepted; the "
                                          "socket did not behave differently without cookies "
                                          "in this probe — verify whether it carries user data.")
        finding = self.create_finding(
            type="Cross-Site WebSocket Hijacking (CSWSH)", url=ws_url, severity=sev,
            details=verdict, payload=f"Origin: {origin}", evidence=evidence,
            severity_locked=sev != "High")
        self.add(bucket, finding)
        add_result("offensive", finding)

    # -------------------------------------------------------------------------
    # Endpoint discovery
    # -------------------------------------------------------------------------

    def _discover_endpoints(self, http_url: str) -> List[str]:
        """Aday WS uçları: sayfa kaynağı (mutlak ws(s):// + WS anahtar kelimeli göreli
        yollar), yaygın yollar ve hedefin kendisi. Her aday GERÇEK el sıkışmayla
        doğrulanır; yalnız hedef host (sayfadaki üçüncü taraf ws:// — pusher, analitik —
        kapsam dışıdır, eskiden doğrulanmadan taranıyordu)."""
        parsed = urlparse(http_url)
        host = (parsed.hostname or "").lower()
        scheme_ws = "wss" if parsed.scheme == "https" else "ws"
        base_ws = f"{scheme_ws}://{parsed.netloc}"
        candidates: List[str] = []
        try:
            resp = self.session.get(http_url, timeout=8)
            text = resp.text or ""
            candidates += [m.group(0).rstrip(",'\"")
                           for m in re.finditer(r"""wss?://[^\s'"<>)]+""", text)]
            candidates += [base_ws + m.group(1)
                           for m in re.finditer(r"""['"](/[^\s'"<>]+)['"]""", text)
                           if re.search(r"(?:^|[/_.-])(?:ws|wss|websockets?|socket(?:\.io)?|"
                                        r"realtime|live|stream|chat)(?:$|[/_.?-])",
                                        m.group(1).lower())]
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[WSFuzz] Page fetch failed: {e}")
        candidates += [base_ws + p for p in _WS_PATHS]
        candidates.append(http_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1))
        found: List[str] = []
        for c in dict.fromkeys(candidates):
            if (urlparse(c).hostname or "").lower() != host or len(found) >= 10:
                continue
            if self._probe_endpoint(c):
                found.append(c)
        return found

    def _probe_endpoint(self, ws_url: str) -> bool:
        conn = _RawWSConn(ws_url, timeout=4.0)
        try:
            return conn.connect()
        except (OSError, ssl.SSLError) as exc:
            logger.debug(f"[WSFuzz] Endpoint probe failed for {ws_url!r}: {exc!r}")
            return False
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # Per-endpoint fuzzing
    # -------------------------------------------------------------------------

    def _fuzz_endpoint(self, ws_url: str, bucket: str):
        self.add(bucket, self.create_finding(
            type="WebSocket Endpoint Discovered",
            url=ws_url,
            severity="Info",
            details="WebSocket upgrade handshake succeeded",
        ))

        # Origin denetimi tek yerde: _test_cswsh (eskiden ikinci bir test aynı
        # kabulü "Origin Policy Not Enforced" adıyla bir kez daha raporluyordu).
        self._test_payloads(ws_url, bucket)
        self._test_unauth_access(ws_url, bucket)

    def _test_payloads(self, ws_url: str, bucket: str):
        """Inject attack payloads and check responses for anomalies."""
        baseline = self._send_recv(ws_url, '{"action":"ping","id":1}')

        def test_one(payload: str, category: str, desc: str) -> Optional[Dict]:
            # Try as raw string and as JSON-wrapped
            for msg in [payload, f'{{"message":"{payload}","action":"test"}}'.replace('"', '\\"').replace("\\\"", '"')]:
                try:
                    resp = self._send_recv(ws_url, msg)
                    if resp is None:
                        continue
                    for pattern, vuln_type, vuln_desc in _SUCCESS_PATTERNS:
                        if re.search(pattern, resp, re.I | re.S):
                            if baseline is None or not re.search(pattern, baseline, re.I | re.S):
                                sev = "Critical" if vuln_type in ("cmdi", "ssti", "path_traversal") else "High"
                                return self.create_finding(
                                    type=f"WebSocket Injection — {vuln_type.upper()}",
                                    url=ws_url,
                                    severity=sev,
                                    details=f"{desc}: {vuln_desc}",
                                    evidence={"payload": payload[:120], "response": resp[:300]},
                                )
                except (OSError, ssl.SSLError) as exc:
                    logger.debug(f"[WSFuzz] Payload test error for payload={payload[:40]!r}: {exc!r}")
            return None

        with ContextThreadPoolExecutor(max_workers=self.MAX_WORKERS) as pool:
            futures = {
                pool.submit(test_one, p, cat, desc): (p, cat)
                for p, cat, desc in _WS_PAYLOADS
                if cat != "dos"
            }
            for f in as_completed(futures):
                result = f.result()
                if result:
                    self.add(bucket, result)
                    add_result("offensive", result)

    def _test_unauth_access(self, ws_url: str, bucket: str):
        """Check if WS returns sensitive data without authentication."""
        conn = _RawWSConn(ws_url, timeout=4.0)
        try:
            if not conn.connect():
                return
            for probe in ['{"action":"get_profile"}', '{"action":"list_users"}',
                          '{"type":"subscribe","channel":"user"}']:
                conn.send(probe)
                resp = conn.recv(2.0)
                if resp and len(resp) > 30:
                    if _SENSITIVE_RESPONSE_PATTERNS.search(resp):
                        finding = self.create_finding(
                            type="WebSocket — Unauthenticated Data Exposure",
                            url=ws_url,
                            severity="High",
                            details="WebSocket returns user/sensitive data fields without authentication",
                            evidence={"probe": probe, "response": resp[:300]},
                        )
                        self.add(bucket, finding)
                        add_result("offensive", finding)
                        break
        except (OSError, ssl.SSLError) as exc:
            logger.debug(f"[WSFuzz] Unauthenticated access test error for {ws_url!r}: {exc!r}")
        finally:
            conn.close()

    # -------------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------------

    def _send_recv(self, ws_url: str, message: str, timeout: float = 3.0) -> Optional[str]:
        conn = _RawWSConn(ws_url, timeout=5.0)
        try:
            if not conn.connect():
                return None
            conn.send(message)
            return conn.recv(timeout)
        except (OSError, ssl.SSLError) as exc:
            logger.debug(f"[WSFuzz] send/recv error for {ws_url!r}: {exc!r}")
            return None
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Module-level adapter
# ---------------------------------------------------------------------------

def run(url: str, session=None, results: Dict = None, debug: bool = False, **kwargs) -> Dict:
    scanner = WebSocketFuzzer(session=session, results=results or {}, debug=debug)
    return scanner.run(url, **kwargs)
