"""curl ikilisiyle istek geri dönüşü (tarayıcı-profil curl-impersonate eşlemesi).

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations
import logging

import subprocess as _subp
from typing import Any
from typing import Mapping
from websecure.core.http._exchange import (
    UnifiedResponse,
)


# ---------------------------------------------------------------------------
# curl-impersonate köprüsü
# ---------------------------------------------------------------------------


def _resolve_curl_bin(val: str) -> str:
    """curl-impersonate bin_map değerini platform/konum bağımsız çöz.

    - Ayraç içermeyen değerler (ör. 'curl_chrome120') PATH araması için aynen döner.
    - Windows dışında '.exe' uzantılı yol → PATH'teki 'curl'e düşer.
    - './tools/...' gibi göreli yollar yazılabilir köke göre (frozen-safe) çözülür.
    """
    if not val or ("/" not in val and "\\" not in val):
        return val
    import sys
    if not sys.platform.startswith("win") and val.lower().endswith(".exe"):
        return "curl"
    from pathlib import Path as _P
    if not _P(val).is_absolute():
        try:
            from websecure.core.paths import writable_root as _wr
            cleaned = val[2:] if val.startswith("./") else val
            cand = _wr() / cleaned
            if cand.exists():
                return str(cand)
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "core.http._curl._resolve_curl_bin", _swallowed)
    return val


def _bin_map_from_cfg(cfg: Mapping[str, Any] | None, profile: str) -> str:
    c = dict(cfg or {})
    imp = (c.get("privacy") or {}).get("impersonation") or {}
    p = str(profile or "chrome_120").lower()
    mp = imp.get("bin_map") or {}
    if isinstance(mp, dict) and p in mp:
        return _resolve_curl_bin(str(mp[p]))
    # built-in defaults
    default = {
        "chrome_120": "curl_chrome120",
        "chrome_121": "curl_chrome121",
        "chrome_122": "curl_chrome122",
        "chrome_123": "curl_chrome123",
        "chrome_124": "curl_chrome124",
        "firefox_115": "curl_ff115",
        "firefox_120": "curl_ff120",
        "firefox_128": "curl_ff128",
    }
    return default.get(p, default["chrome_120"])
class _FakeResponseForCurl:
    def __init__(self, url: str, status: int, headers: dict, body: bytes, http_version: str, elapsed: float):
        self.url = url
        self.status_code = int(status)
        self.headers = dict(headers or {})
        self.content = body or b""
        self.text = self.content.decode("utf-8", errors="ignore")
        self.elapsed = elapsed
        self.ok = self.status_code < 400
        self.reason = ""
        self.raw = None
        self.http_version = http_version


def _profile_to_curl_bin(profile: str) -> str:
    p = str(profile or "chrome_120").lower()
    mapping = {
        "chrome_120": "curl_chrome120",
        "chrome_124": "curl_chrome124",
        "firefox_120": "curl_ff120",
        "firefox_128": "curl_ff128",
    }
    return mapping.get(p, "curl_chrome120")


def _request_via_curl(
    method: str,
    url: str,
    *,
    headers: dict | None = None,
    data: bytes | None = None,
    json_body: dict | None = None,
    proxy_url: str | None = None,
    timeout: int = 30,
    profile: str = "chrome_120",
    alpn_prefs: tuple[bool, bool] | None = None,
    tls_min: str | None = None,
    ciphers: str | None = None,
    bin_name: str | None = None,
) -> UnifiedResponse:
    bin_name = bin_name or _profile_to_curl_bin(profile)
    cmd = [bin_name, "-i", "-sS", "-X", str(method or "GET").upper(), str(url), "--compressed", "--max-time", str(int(timeout))]

    # ALPN preference
    if alpn_prefs:
        use_h2, use_h1 = alpn_prefs
        if use_h2:
            cmd.append("--http2")
        elif use_h1:
            cmd.append("--http1.1")

    # Proxy
    if proxy_url:
        cmd += ["-x", str(proxy_url)]

    # TLS minimum
    if tls_min:
        lo = str(tls_min).upper().replace(" ", "")
        if lo in ("TLS1.3", "TLS13"):
            cmd.append("--tlsv1.3")
        elif lo in ("TLS1.2", "TLS12"):
            cmd.append("--tlsv1.2")
    if ciphers:
        cmd += ["--ciphers", str(ciphers)]

    # Headers
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]

    # Body
    stdin_data = None
    if json_body is not None:
        import json as _json
        body = _json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
        stdin_data = body
    elif data is not None:
        stdin_data = data if isinstance(data, (bytes, bytearray)) else str(data).encode("utf-8")
        cmd += ["--data-binary", "@-"]

    t0 = __import__("time").time()
    cp = _subp.run(cmd, input=stdin_data, capture_output=True, check=False)
    elapsed = __import__("time").time() - t0

    raw = cp.stdout.decode("utf-8", "ignore")
    # Split headers and body — curl -i outputs headers followed by \r\n\r\n or \n\n
    header_txt = ""
    body_txt = raw
    if "\r\n\r\n" in raw:
        header_txt, body_txt = raw.split("\r\n\r\n", 1)
    elif "\n\n" in raw:
        header_txt, body_txt = raw.split("\n\n", 1)


    lines = [ln for ln in header_txt.splitlines() if ln.strip()]
    http_version = "HTTP/1.1"
    status_code = 0
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status_code = int(parts[1])
        http_version = parts[0]

    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip()] = v.strip()

    fake = _FakeResponseForCurl(url, status_code, hdrs, body_txt.encode("utf-8", "ignore"), http_version, elapsed)
    unified = UnifiedResponse(fake, driver="requests")
    unified.http_version = fake.http_version  # _to_http_version_from_requests raw.version'u okur, fake'de yok
    return unified
