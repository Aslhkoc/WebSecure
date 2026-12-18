"""
websecure.core.egress
~~~~~~~~~~~~~~~~~~~~~~
Egress policy, IP gizleme ve Tor/proxy yönetimi.
main.py'den taşındı (FAZ-EK).
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

_logger = logging.getLogger(__name__)


# --- Tor / SOCKS5 proxy desteği ---


# ---------------------------------------------------------------------------
# Global socket-level Tor enforcement (kills raw-socket / direct-request IP leaks)
# ---------------------------------------------------------------------------
# PROBLEM: only the proxied requests.Session goes through Tor. Raw
# socket.create_connection() (TLS scanner's ~12 probes, ws_fuzz, port checks) and
# direct module-level requests.* calls (utils/net, analysis) connect with the REAL
# IP even when Tor is on. And socket.create_connection resolves DNS LOCALLY → DNS
# leak. This forces EVERY socket in the Python process through Tor with remote DNS,
# EXCEPT localhost/private destinations (Tor SOCKS port itself, SQLMap API,
# interactsh, Tor control) which must stay direct or everything deadlocks.
import ipaddress as _ipaddress

_TOR_SOCKET_STATE: Dict[str, Any] = {
    "patched": False, "orig_socket": None, "orig_getaddrinfo": None,
    "orig_gethostbyname": None, "orig_gethostbyname_ex": None,
    "host": None, "port": None,
}
_TOR_RESOLVE_TIMEOUT = 20.0


class TorDNSBlocked(OSError):
    """Tor açıkken Tor dışından DNS (düz UDP/TCP 53) engellendi — gizlilik."""


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS bağlantısı erken kapandı")
        buf += chunk
    return buf


def tor_resolve(name: str, proxy_host: str, proxy_port: int,
                timeout: float = _TOR_RESOLVE_TIMEOUT, socket_cls: Any = None) -> str:
    """Adı Tor'un SOCKS5 RESOLVE uzantısıyla (komut 0xF0) Tor ağı ÜZERİNDEN çözer.

    Üçüncü taraf DoH sunucusu gerekmez; çözümleme Tor çıkış düğümünde yapılır →
    internet sağlayıcısı hedefin adını görmez. Başarısızlıkta ``socket.gaierror``
    (yerel DNS'e asla düşülmez: fail-closed). ``socket_cls`` yamasız socket sınıfı
    (Tor'un kendi portuna doğrudan bağlanmak için)."""
    import socket as _socket
    cls = socket_cls or _socket.socket
    try:
        raw = name.encode("idna")
    except UnicodeError as exc:
        raise _socket.gaierror(_socket.EAI_NONAME, f"geçersiz ad: {name!r}") from exc
    if not raw or len(raw) > 255:
        raise _socket.gaierror(_socket.EAI_NONAME, f"geçersiz ad: {name!r}")
    s = cls(_socket.AF_INET, _socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect((proxy_host, int(proxy_port)))
        s.sendall(b"\x05\x01\x00")                           # SOCKS5, kimliksiz
        if _recv_exact(s, 2) != b"\x05\x00":
            raise _socket.gaierror(_socket.EAI_FAIL, "SOCKS el sıkışması reddedildi")
        s.sendall(b"\x05\xf0\x00\x03" + bytes([len(raw)]) + raw + b"\x00\x00")
        ver, rep, _rsv, atyp = _recv_exact(s, 4)
        if ver != 5 or rep != 0:
            raise _socket.gaierror(_socket.EAI_NONAME, f"Tor çözemedi: {name} (kod {rep})")
        if atyp == 1:
            ip = _socket.inet_ntoa(_recv_exact(s, 4))
        elif atyp == 4:
            ip = _socket.inet_ntop(_socket.AF_INET6, _recv_exact(s, 16))
        elif atyp == 3:
            ip = _recv_exact(s, _recv_exact(s, 1)[0]).decode("ascii", "replace")
        else:
            raise _socket.gaierror(_socket.EAI_FAIL, f"bilinmeyen adres türü {atyp}")
        _recv_exact(s, 2)                                        # port (kullanılmaz)
        return ip
    except _socket.gaierror:
        raise
    except OSError as exc:
        raise _socket.gaierror(_socket.EAI_AGAIN, f"Tor çözümleme hatası: {exc}") from exc
    finally:
        s.close()


def _is_plain_dns(address: Any, sock_type: int) -> bool:
    """Tor dışına çıkacak düz DNS mi? UDP/53 her zaman (Tor UDP taşımaz → ya doğrudan
    gider ya da düşer); TCP/53 yalnız yerel/özel hedefe (o da doğrudan gider)."""
    import socket as _socket
    try:
        if not isinstance(address, tuple) or len(address) < 2 or int(address[1]) != 53:
            return False
    except (TypeError, ValueError):
        return False
    if sock_type == _socket.SOCK_DGRAM:
        return True
    return _ws_is_local_host(address[0])


def _ws_is_local_host(host) -> bool:
    """localhost / private / link-local → bypass Tor (stay direct)."""
    try:
        h = str(host).strip("[]").lower()
        if h in ("localhost", "localhost.localdomain", ""):
            return True
        try:
            ip = _ipaddress.ip_address(h)
            return ip.is_loopback or ip.is_private or ip.is_link_local
        except ValueError:
            return False  # hostname → treat as remote, route via Tor (rdns)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.egress._ws_is_local_host", _swallowed)
        return False


def is_local_host(host) -> bool:
    """Genel API: localhost / loopback / özel (RFC1918) / link-local mi?"""
    return _ws_is_local_host(host)


def enable_global_tor_socket(host: str = "127.0.0.1", port: int = 9050) -> bool:
    """
    Route ALL process sockets through Tor (raw TLS sockets included) with remote
    DNS, bypassing only localhost/private. Reversible + idempotent + guarded.
    Returns True if enforcement is active.
    """
    try:
        import socks  # PySocks
    except ImportError:
        _logger.warning(
            "[egress] PySocks yok — socket seviyesi Tor zorlaması YAPILAMADI; "
            "ham socket'ler (TLS/ws_fuzz) ve proxy'siz requests GERÇEK IP ile bağlanır."
        )
        return False
    import socket as _socket
    if _TOR_SOCKET_STATE["patched"]:
        return True

    orig_socket = _socket.socket
    orig_gai = _socket.getaddrinfo

    orig_ghbn = _socket.gethostbyname
    orig_ghbn_ex = _socket.gethostbyname_ex

    class _WSTorSocket(socks.socksocket):  # type: ignore[misc]
        def connect(self, address):
            # Düz DNS (yerel çözücü / modem UDP 53) Tor'u atlar → hedef adı internet
            # sağlayıcısına sızar (dnspython vb.). Engelle; çağıran DoH/Tor'a döner.
            if _is_plain_dns(address, self.type):
                raise TorDNSBlocked(f"Tor açık: düz DNS engellendi ({address[0]}:53)")
            try:
                if address and _ws_is_local_host(address[0]):
                    self.set_proxy(None)  # localhost/private → direct (no Tor)
            except Exception as exc:
                _logger.debug("[egress] yerel bypass ayarlanamadı: %r", exc)
            return super().connect(address)

        def sendto(self, data, *args):
            address = args[-1] if args else None
            if _is_plain_dns(address, self.type):
                raise TorDNSBlocked("Tor açık: düz DNS (UDP 53) engellendi")
            return super().sendto(data, *args)

    def _ws_gethostbyname(name):
        # socket.gethostbyname getaddrinfo yamasını KULLANMAZ (doğrudan işletim
        # sistemi çözücüsü) → Tor açıkken bile ad internet sağlayıcısına sızıyordu
        # (subdomain çözümleme, DNS brute-force, takeover NXDOMAIN kontrolü).
        if name is None or _ws_is_local_host(name):
            return orig_ghbn(name)
        return tor_resolve(str(name), host, int(port), socket_cls=orig_socket)

    def _ws_gethostbyname_ex(name):
        if name is None or _ws_is_local_host(name):
            return orig_ghbn_ex(name)
        return (str(name), [], [_ws_gethostbyname(name)])

    def _ws_getaddrinfo(host_, *a, **kw):
        # Remote host → defer resolution to the SOCKS proxy (rdns) by returning the
        # hostname unresolved → no DNS leak to ISP. Local host → resolve normally.
        try:
            if host_ is not None and not _ws_is_local_host(host_):
                _port = a[0] if a else (kw.get("port") or 0)
                return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", (host_, _port))]
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.egress._ws_getaddrinfo", _swallowed)
        return orig_gai(host_, *a, **kw)

    try:
        socks.set_default_proxy(socks.SOCKS5, host, int(port), rdns=True)
        _socket.socket = _WSTorSocket
        _socket.getaddrinfo = _ws_getaddrinfo
        _socket.gethostbyname = _ws_gethostbyname
        _socket.gethostbyname_ex = _ws_gethostbyname_ex
        _TOR_SOCKET_STATE.update(patched=True, orig_socket=orig_socket, orig_getaddrinfo=orig_gai,
                                 orig_gethostbyname=orig_ghbn, orig_gethostbyname_ex=orig_ghbn_ex,
                                 host=host, port=int(port))
        _logger.info(
            "[egress] Global Tor socket yönlendirmesi AKTİF — ham socket + DNS Tor'dan "
            "geçer (localhost bypass)."
        )
        return True
    except Exception as exc:
        _logger.warning(f"[egress] Global Tor socket zorlaması kurulamadı: {exc!r}")
        return False


def is_global_tor_socket_active() -> bool:
    """True iken süreçteki TÜM socket'ler zaten Tor SOCKS'tan (PySocks) geçer.

    Bu aktifken requests/httpx'e AYRICA ``proxies=socks5h://...`` vermek PySocks'u
    PySocks üzerine sarar (çift-SOCKS) → "argument 1 must be str, not bytes".
    OAST gibi dış-IO yolları buna bakıp proxy'yi atlamalıdır.
    """
    return bool(_TOR_SOCKET_STATE.get("patched"))


def tor_socks_url() -> Optional[str]:
    """Global Tor socket yönlendirmesi aktifse onun SOCKS adresi, değilse None."""
    if not _TOR_SOCKET_STATE.get("patched") or not _TOR_SOCKET_STATE.get("port"):
        return None
    return f"socks5://{_TOR_SOCKET_STATE.get('host') or '127.0.0.1'}:{_TOR_SOCKET_STATE['port']}"


# Chromium, WebRTC ile proxy dışından gerçek IP'yi sızdırmasın; loopback de proxy'den geçsin.
_BROWSER_PROXY_ARGS: List[str] = [
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-features=WebRtcHideLocalIpsWithMdns",
    "--proxy-bypass-list=<-loopback>",
]


def _session_proxy(session: Any) -> Optional[str]:
    px = getattr(session, "proxies", None)
    if isinstance(px, dict):
        return px.get("https") or px.get("http") or None
    return None


def browser_launch_options(proxy_url: Optional[str] = None, session: Any = None,
                           extra_args: Optional[List[str]] = None) -> Dict[str, Any]:
    """Playwright ``chromium.launch`` seçenekleri — TEK KAYNAK (daima headless).

    Chromium AYRI bir süreçtir: Python'daki socket düzeyi Tor zorlaması ona
    uygulanmaz. Proxy verilmezse çağıran tarayıcı (DOM XSS, aktif doğrulama,
    giriş, ekran görüntüsü) Tor/stealth taramasında hedefe GERÇEK IP'den gider.
    Proxy sırası: ``proxy_url`` → tarama oturumunun ``proxies`` ayarı → global Tor
    yönlendirmesinin adresi.
    Chrome ``socks5h://`` anlamaz → ``socks5://`` (SOCKS5'te DNS zaten uzakta çözülür).
    """
    opts: Dict[str, Any] = {"headless": True}
    args: List[str] = list(extra_args or [])
    px = str(proxy_url or _session_proxy(session) or tor_socks_url() or "").strip()
    if px:
        px = px.replace("socks5h://", "socks5://").replace("socks4a://", "socks4://")
        opts["proxy"] = {"server": px}
        args.extend(_BROWSER_PROXY_ARGS)
    if args:
        opts["args"] = args
    return opts


def disable_global_tor_socket() -> None:
    """Restore the original socket / getaddrinfo (e.g. at scan end)."""
    if not _TOR_SOCKET_STATE["patched"]:
        return
    import socket as _socket
    try:
        if _TOR_SOCKET_STATE["orig_socket"] is not None:
            _socket.socket = _TOR_SOCKET_STATE["orig_socket"]
        if _TOR_SOCKET_STATE["orig_getaddrinfo"] is not None:
            _socket.getaddrinfo = _TOR_SOCKET_STATE["orig_getaddrinfo"]
        if _TOR_SOCKET_STATE["orig_gethostbyname"] is not None:
            _socket.gethostbyname = _TOR_SOCKET_STATE["orig_gethostbyname"]
        if _TOR_SOCKET_STATE["orig_gethostbyname_ex"] is not None:
            _socket.gethostbyname_ex = _TOR_SOCKET_STATE["orig_gethostbyname_ex"]
    finally:
        _TOR_SOCKET_STATE.update(patched=False, orig_socket=None, orig_getaddrinfo=None,
                                 orig_gethostbyname=None, orig_gethostbyname_ex=None,
                                 host=None, port=None)




def _enforce_egress_policy(cfg) -> None:
    pr = (cfg.get('privacy') or {}).get('egress') if isinstance(cfg, dict) else None
    if not isinstance(pr, dict):
        return
    if pr.get('kill_switch'):
        raise SystemExit('Egress kill-switch aktif. Ağ çıkışı engellendi.')
    if pr.get('required'):
        proxies = ((cfg.get('http') or {}).get('proxies') or {})
        if not isinstance(proxies, dict):
            proxies = {}
        from websecure.core.utils import current_identity

        px = (current_identity(cfg) or {}).get('proxy_url')
        if not proxies and not px:
            raise SystemExit('Egress proxy zorunlu ancak configte yok ve identity proxy de boş.')


def _egress_health_check(session, cfg: dict, results: dict) -> None:
    from websecure.core.session_factory import _proxy_alive
    from websecure.core.http import verify_for_phase

    privacy = (cfg.get("privacy") or {}) if isinstance(cfg, dict) else {}
    egress = (privacy.get("egress") or {}) if isinstance(privacy, dict) else {}
    eps_cfg = list((egress.get("ip_echo_endpoints") or [])) if isinstance(egress, dict) else []

    defaults = [
        "https://api.ipify.org?format=text",
        "https://checkip.amazonaws.com/",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://check.torproject.org/api/ip",
    ]
    eps = eps_cfg if eps_cfg else defaults

    eps = eps[:3]

    proxies_in_sess = getattr(session, "proxies", {}) or {}
    unique_proxies = {str(v) for v in proxies_in_sess.values() if v}
    any_proxy = bool(unique_proxies)

    proxy_alive = False
    if any_proxy:
        for purl in unique_proxies:
            if _proxy_alive(purl):
                proxy_alive = True
                break

    observations = []
    for u in eps:
        # verify bayrağını faz bağlamına göre hesapla
        ver = verify_for_phase(cfg, 'egress', u)

        # Proxy configured ama cevap vermiyorsa — bypass ETMEYİZ, uyarı ver
        # Bypass edilirse gerçek IP sızar (privacy leak).
        call_kwargs = dict(timeout=6, allow_redirects=True, verify=ver)
        if any_proxy and not proxy_alive:
            _logger.error(
                "[egress] UYARI: Proxy yapılandırıldı ama canlı değil! "
                "Gerçek IP sızmasını önlemek için egress health check isteği ATLANACAK."
            )
            observations.append({
                "endpoint": u,
                "error": "proxy_down:skipped_to_prevent_ip_leak",
                "used_proxy": False,
                "ip_leaked": True,
            })
            continue

        try:
            r = session.get(u, **call_kwargs)
            txt = (getattr(r, "text", "") or "").strip()
            ip = txt
            # cloudflare trace: "ip=1.2.3.4" biçimini ayrıştır
            if "ip=" in txt:
                for line in txt.splitlines():
                    if line.startswith("ip="):
                        ip = line.split("=", 1)[1].strip()
                        break
            code = int(getattr(r, "status_code", 0) or 0)
            observations.append({
                "endpoint": u,
                "code": code,
                "ip": (ip or "")[:128],
                "used_proxy": (any_proxy and proxy_alive)
            })
        except Exception as e:
            _logger.error('phase error [egress_health_check]', exc_info=True)
            observations.append({
                "endpoint": u,
                "error": f"{e.__class__.__name__}: {e}",
                "used_proxy": (any_proxy and proxy_alive)
            })

    if "sections" not in results or not isinstance(results.get("sections"), list):
        results["sections"] = []
    results["egress_health"] = {
        "observations": observations,
        "proxy_configured": any_proxy,
        "proxy_alive": proxy_alive,
    }


__all__ = [
    "is_global_tor_socket_active",
    "_enforce_egress_policy",
    "_egress_health_check",
]
