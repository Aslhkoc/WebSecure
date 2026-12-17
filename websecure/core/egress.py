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
    "host": None, "port": None,
}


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
    except Exception:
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

    class _WSTorSocket(socks.socksocket):  # type: ignore[misc]
        def connect(self, address):
            try:
                if address and _ws_is_local_host(address[0]):
                    self.set_proxy(None)  # localhost/private → direct (no Tor)
            except Exception:
                pass
            return super().connect(address)

    def _ws_getaddrinfo(host_, *a, **kw):
        # Remote host → defer resolution to the SOCKS proxy (rdns) by returning the
        # hostname unresolved → no DNS leak to ISP. Local host → resolve normally.
        try:
            if host_ is not None and not _ws_is_local_host(host_):
                _port = a[0] if a else (kw.get("port") or 0)
                return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", (host_, _port))]
        except Exception:
            pass
        return orig_gai(host_, *a, **kw)

    try:
        socks.set_default_proxy(socks.SOCKS5, host, int(port), rdns=True)
        _socket.socket = _WSTorSocket
        _socket.getaddrinfo = _ws_getaddrinfo
        _TOR_SOCKET_STATE.update(patched=True, orig_socket=orig_socket, orig_getaddrinfo=orig_gai,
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
    finally:
        _TOR_SOCKET_STATE.update(patched=False, orig_socket=None, orig_getaddrinfo=None,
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
