"""Birleşik istemci: UnifiedResponse, RetryPolicy, ProxyPool, requests/httpx sürücüleri, HttpClient ve get_http tekili.

websecure.core.http paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import importlib.util as _impspec
import random
import requests
import threading
import time
from dataclasses import dataclass
from requests.adapters import HTTPAdapter
from typing import Any
from typing import Mapping
from typing import Optional
from websecure.core.circuit_breaker import cb_wait_check as _cb_wait_check
from websecure.core.circuit_breaker import cb_record as _cb_record
from websecure.core.circuit_breaker import cb_record_error as _cb_record_error
from websecure.core.reporting import add_result
from websecure.core.reporting import counters_add_bytes
from websecure.core.reporting import counters_inc
from websecure.core.utils import allowed_http_methods
from websecure.core.utils import build_raw_http_request
from websecure.core.utils import build_response_head
from websecure.core.utils import current_identity
try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]  # opsiyonel bağımlılık
from websecure.core.http._exchange import (
    ACTIVE_PHASE,
    TRANSIENT_RETRY_STATUSES,
    UnifiedResponse,
    _HTTPX_AVAILABLE,
    _emit_egress_degraded,
    _logger,
    _to_float,
    is_open,
)
from websecure.core.http._lifecycle import (
    _TOR_DROP_STATE,
    _floor_request_timeout,
    _note_tor_egress_down,
    _note_tor_egress_up,
    tor_active,
)
from websecure.core.http._metrics import (
    IDEMPOTENT_DEFAULT,
    _alpn_prefs,
    _collect_rate_limit,
    _hook_record_status,
    _impersonation_headers,
    _normalize_endpoint_for_metrics,
    note_status_location,
    record_status,
    record_timing_ms,
)
from websecure.core.http._policy import (
    _MAX_BLOCK_SLEEP,
    _bounded_sleep,
)
from websecure.core.http._smart import (
    classify_access_block,
    hpm_current_policy,
    hpm_record_status,
)
from websecure.core.http._sessions import (
    hardened_session,
)
from websecure.core.http._curl import (
    _bin_map_from_cfg,
    _request_via_curl,
)
from websecure.core.http._builders import (
    AntiBlockingHTTP,
    build_http_client,
)


@dataclass
class RetryPolicy:
    total: int = 2
    base_backoff: float = 0.4
    max_backoff: float = 10.0
    status_forcelist: tuple[int, ...] = TRANSIENT_RETRY_STATUSES
    allowed_methods: frozenset[str] = IDEMPOTENT_DEFAULT
    jitter: bool = True
    respect_retry_after_header: bool = True

    def compute_sleep(self, attempt: int) -> float:
        raw = min(self.max_backoff, self.base_backoff * (2 ** (attempt - 1)))
        return random.uniform(0, raw) if self.jitter else raw


# ---------------------------------------------------------------------------
# Proxy Havuzu
# ---------------------------------------------------------------------------

class ProxyPool:
    def __init__(self, cfg: Mapping[str, Any] | None):
        c = dict(cfg or {})
        pool_list: list[str] = []
        ab = c.get("anti_blocking") or {}
        ident = ab.get("identity") or {}
        v = ident.get("proxies")
        if isinstance(v, list):
            pool_list += [str(x) for x in v if isinstance(x, (str, bytes)) and str(x).strip()]
        priv = (c.get("privacy") or {}).get("egress") or {}
        e = priv.get("entries")
        if isinstance(e, list):
            pool_list += [str(x) for x in e if isinstance(x, (str, bytes)) and str(x).strip()]
        net = c.get("network") or {}
        p = net.get("proxies") or {}
        if isinstance(p, dict):
            pool = p.get("pool") or []
            if isinstance(pool, list):
                pool_list += [str(x) for x in pool if isinstance(x, (str, bytes)) and str(x).strip()]
            self.rotate = str(p.get("rotate", "per_target"))
        else:
            self.rotate = "per_target"
        self.pool = list(dict.fromkeys(pool_list))  # sırayı koruyarak tekilleştir
        self.enabled = bool(self.pool)
        self._idx = 0


    def next(self, key: str = "") -> Optional[str]:
        if not self.enabled or not self.pool:
            return None
        if self.rotate == "none":
            return self.pool[0]
        if self.rotate == "per_target" and key:
            base = sum(ord(ch) for ch in key) % len(self.pool)
            return self.pool[base]
        self._idx = (self._idx + 1) % len(self.pool)
        return self.pool[self._idx]


# ---------------------------------------------------------------------------
# Requests Sürücüsü
# ---------------------------------------------------------------------------

class _RequestsDriver:
    def __init__(self, http_cfg: Mapping[str, Any], verify: bool, timeout_pair: tuple[float, float]):
        self.verify = verify
        self.timeout_pair = timeout_pair

        pool_conns = int(http_cfg.get("pool_connections", 100))
        pool_max = int(http_cfg.get("pool_maxsize", 100))
        
        # P4 fix: was hardcoded True — now reads from config; defaults to True
        # to preserve existing "strength" behaviour when not explicitly configured.
        _waf_sub = http_cfg.get("waf") or {}
        use_waf_bypass = bool(_waf_sub.get("enabled", True))
        
        from websecure.core.waf_bypass import WAFBypassAdapter
            
        adapter: HTTPAdapter
        if use_waf_bypass:
             adapter = WAFBypassAdapter(max_retries=0, pool_connections=pool_conns, pool_maxsize=pool_max)
        else:
             adapter = HTTPAdapter(max_retries=0, pool_connections=pool_conns, pool_maxsize=pool_max)

        # P4 fix: was passing empty dict {} — losing all http config (tls, user-agent, etc.)
        self.s = hardened_session(http_cfg)
        self.s.mount("http://", adapter)
        self.s.mount("https://", adapter)

        ua = http_cfg.get("user_agent")
        self._default_headers = {}
        # Gizlilik: tarayıcıyı ifşa eden UA'yı ASLA kullanma (session_factory ile
        # aynı kural). "WebSecure/..." gibi bir değer configte kalsa bile hedefe
        # "ben bir tarayıcıyım" demesin → rastgele gerçek tarayıcı UA'sına düş.
        if isinstance(ua, str) and ua.strip() and "WebSec" not in ua:
            self._default_headers["User-Agent"] = ua.strip()

        # If no strict UA set in config, prepopulate with a random one
        if "User-Agent" not in self._default_headers:
             from websecure.core.waf_bypass import get_random_user_agent
             self._default_headers["User-Agent"] = get_random_user_agent()

        # pacing/anti-blocking (policy ile beslenecek)
        self._rps: float = 0.0
        self._interval: float = 0.0
        self._extra_delay_ms: int = 0
        self._jitter_ms: int = 0
        self._last_ts: float = 0.0

    def _pace_before(self) -> None:
        if self._interval <= 0:
            return
        now = time.monotonic()
        target = self._last_ts + self._interval
        if target > now:
            gap = target - now
            gap = max(0.0, gap * random.uniform(0.70, 1.30))
            time.sleep(gap)
        self._last_ts = time.monotonic()
        delay = 0.0
        if self._extra_delay_ms > 0:
            delay += self._extra_delay_ms / 1000.0
        if self._jitter_ms > 0:
            delay += random.randint(0, self._jitter_ms) / 1000.0
        if delay > 0:
            time.sleep(delay)

    def _on_429(self, retry_after: Optional[float]) -> None:
        if retry_after is not None:
            ms = int(max(200.0, float(retry_after) * 1000.0))
        else:
            ms = max(200, self._extra_delay_ms * 2)
        self._extra_delay_ms = min(ms, 2500)
        # Attempt Tor Rotation on Block
        try:
            from websecure.core.waf_bypass import rotate_tor_identity as _rotate_tor
            _rotate_tor()
        except Exception as e:
            _logger.debug(f"[http] Tor identity rotation failed: {e}")

    def request_once(self, method: str, url: str, **kw) -> requests.Response:
        # Circuit breaker pre-check — waits out a short OPEN window, raises only
        # if the scan is still halted afterwards.
        _cb_wait_check()

        kw.pop("verify", None)
        kw.setdefault("timeout", self.timeout_pair)
        # Always resolve to a finite value: if timeout_pair itself was None this
        # still imposes the off-Tor default; on Tor it raises to the floor.
        kw["timeout"] = _floor_request_timeout(kw.get("timeout"))
        headers = dict(kw.pop("headers", {}) or {})
        for k, v in self._default_headers.items():
            headers.setdefault(k, v)
        kw["headers"] = headers

        # Scanner kimliğini ele veren başlıkları temizle
        for _hdr in ("X-Scanner", "X-WebSecure", "X-Forwarded-By", "Via"):
            headers.pop(_hdr, None)
            headers.pop(_hdr.lower(), None)

        if "proxies" not in kw:
            try:
                from websecure.core.waf_bypass import get_egress_manager as _gem
                em = _gem()
                proxy_url = em.get_next_egress() if em else None
            except (ImportError, AttributeError) as exc:
                _logger.debug(f"[HTTP] Egress manager lookup failed: {exc!r}")
                proxy_url = None
            if proxy_url:
                kw["proxies"] = {"http": proxy_url, "https": proxy_url}
            elif tor_active() and not (getattr(self.s, "proxies", None) or {}):
                # FAIL-CLOSED (gizlilik): Tor zorunlu çıkıştı ama canlı Tor/pool
                # proxy yok (Tor tarama ortasında koptu) VE session kendi proxy'sini
                # de taşımıyor. Bu isteği DOĞRUDAN göndermek gerçek IP'yi sızdırır →
                # reddet. get_next_egress'in sessiz None→direkt geri-düşüşü tek
                # fail-open noktasıydı; burada kapatılır. Circuit breaker hatayı sayar,
                # Tor geri gelince (get_next_egress yine proxy döndürünce) tarama
                # kaldığı yerden toparlar — donma/çökme değil, güvenli bekleme.
                _cb_record_error()
                _note_tor_egress_down("egress manager returned no live proxy")
                raise requests.exceptions.ProxyError(
                    "Tor egress unavailable (dropped) — request blocked to prevent real-IP leak"
                )

        pol = hpm_current_policy()
        self._rps = float(pol.get("rps", self._rps))
        self._interval = 0.0 if self._rps <= 0 else 1.0 / self._rps
        self._pace_before()

        __t0 = time.time()
        resp = self.s.request(method, url, verify=self.verify, **kw)
        # Any response (even 403) means egress works again → clear a prior Tor-drop notice.
        if _TOR_DROP_STATE["down"]:
            _note_tor_egress_up()
        __rt_ms = int((time.time() - __t0) * 1000)
        _collect_rate_limit(resp, url)
        st = int(getattr(resp, "status_code", 0) or 0)
        # Global HTTP metrics (feeds output/metrics.json → Saldırı Trafiği panosu).
        # Bu sürücü varsayılan istek yoludur; eksik kalırsa tüm sayaçlar 0 görünür.
        try:
            __clen = len(getattr(resp, "content", b"") or b"")
        except (TypeError, AttributeError):
            __clen = 0
        record_timing_ms(__rt_ms, st, content_bytes=__clen)
        record_status(st)
        note_status_location(url, st)
        hpm_record_status(st)
        _cb_record(st, url)  # feed circuit breaker (path-aware 403)

        if st == 429:
            ra = getattr(resp, "headers", {}).get("Retry-After") or None
            ra_s  = str(ra) if ra is not None else ""
            ra_val = float(ra_s) if ra_s.replace(".", "", 1).isdigit() else None
            self._on_429(ra_val)
            add_result("anti_block_event", {"type": "rate-limit", "url": url, "status": st, "retry_after": ra})
        elif st == 403:
            add_result("anti_block_event", {"type": "forbidden", "url": url, "status": st})

        return resp


# ---------------------------------------------------------------------------
# httpx Sürücüsü (opsiyonel)
# ---------------------------------------------------------------------------

class _HttpxDriver:
    def __init__(self, http_cfg: Mapping[str, Any], verify: bool, timeout_pair: tuple[float, float]):
        if not _HTTPX_AVAILABLE:
            raise RuntimeError("httpx yüklü değil ancak driver=httpx seçildi.")

        pool_max = int(http_cfg.get("pool_maxsize", 10))
        keepalive = int(http_cfg.get("pool_connections", 10))
        limits = httpx.Limits(max_connections=pool_max, max_keepalive_connections=keepalive)  # type: ignore

        connect_t, read_t = timeout_pair
        timeout = httpx.Timeout(connect=connect_t, read=read_t, write=read_t, pool=None)  # type: ignore

        ua = http_cfg.get("user_agent")
        headers = {}
        if isinstance(ua, str) and ua.strip():
            headers["User-Agent"] = ua.strip()

        _http2 = _impspec.find_spec("h2") is not None
        self.c = httpx.Client(http2=_http2, verify=verify, limits=limits, timeout=timeout, headers=headers)  # type: ignore

    def request_once(self, method: str, url: str, **kw) -> "httpx.Response":  # type: ignore
        kw.pop("verify", None)
        __t0 = time.time()
        resp = self.c.request(method, url, **kw)
        __rt_ms = int((time.time() - __t0) * 1000)
        try:
            __clen = len(getattr(resp, 'content', b'') or b'')
        except (TypeError, AttributeError):
            __clen = 0
        st = int(getattr(resp, 'status_code', 0) or 0)
        record_timing_ms(__rt_ms, st, content_bytes=__clen)
        record_status(st)
        note_status_location(url, st)
        _collect_rate_limit(resp, url)
        st = int(getattr(resp, "status_code", 0) or 0)
        if st in (429, 403):
            kind = classify_access_block(st, getattr(resp, "headers", {}), getattr(resp, "text", ""))
            if kind == "rate-limit":
                ra = getattr(resp, "headers", {}).get("Retry-After") or None
                add_result(
                    "anti_block_event",
                    {"type": "rate-limit", "url": url, "status": st, "retry_after": ra},
                )
            elif kind in ("waf", "ban"):
                add_result("anti_block_event", {"type": kind, "url": url, "status": st})
        return resp


# ---------------------------------------------------------------------------
# Merkezi HttpClient
# ---------------------------------------------------------------------------

class HttpClient:
    """
    Merkezi HTTP istemcisi — jitter'lı backoff, opsiyonel HTTP/2, kanıta dayalı kayıt.
    """

    def __init__(self, cfg: Optional[Mapping[str, Any]] = None):
        self.cfg = dict(cfg or {})
        self.mode = str((self.cfg.get("mode") or "authenticated")).lower()

        # Proxy havuzu — must be initialized BEFORE egress degrade detection
        self._proxy_pool = ProxyPool(self.cfg)
        self._consecutive_blocks = 0  # [ACIL DURUM] Ardışık blok sayacı

        # Egress degrade detection
        priv = (self.cfg.get('privacy') or {}) if isinstance(self.cfg, dict) else {}
        egress = (priv.get('egress') or {}) if isinstance(priv, dict) else {}
        mode = str(egress.get('mode') or 'direct').lower()
        # ProxyPool present but empty
        if mode == 'proxy_pool':
            pool = getattr(self._proxy_pool, 'pool', [])
            enabled = bool(getattr(self._proxy_pool, 'enabled', False))
            if (not enabled) or (not pool):
                _emit_egress_degraded('proxy_pool', 'empty_or_disabled', {'phase': ACTIVE_PHASE.get()})
        # Tor requested but SOCKS not reachable
        if mode == 'tor':
            ok = is_open('127.0.0.1', 9050)
            if not ok:
                _emit_egress_degraded('tor', 'socks_port_unreachable', {'port': 9050, 'phase': ACTIVE_PHASE.get()})
        # Anti-blocking pacing
        ab = (self.cfg.get("anti_blocking") or {})
        ab_http = (ab.get("http") or {})
        self._rps = float(ab_http.get("rps") or 0)
        self._interval = 0.0 if self._rps <= 0 else 1.0 / self._rps
        self._extra_delay_ms = int(ab_http.get("max_extra_delay_ms") or 0)
        self._jitter_ms = int(ab_http.get("jitter_ms") or 0)
        self._last_ts: float = 0.0

        # Anti-blocking HTTP client — wires token-bucket RateLimiter + jitter + penalty
        # backoff via AntiBlockingHTTP when anti_blocking.http is configured.
        # build_http_client() constructs AntiBlockingHTTP wrapping a hardened_session;
        # _pace_before() delegates to it when present, falling back to manual pacing.
        self._anti_blocking_http: Optional[AntiBlockingHTTP] = None
        if ab_http:
            try:
                self._anti_blocking_http = build_http_client(self.cfg)
            except Exception as _ab_exc:
                _logger.debug(f"[HTTP] AntiBlockingHTTP init failed, using manual pacing: {_ab_exc!r}")

        http_cfg: Mapping[str, Any] = self.cfg.get("http", {})  # type: ignore

        # TLS doğrulama
        self.verify: bool = not bool(http_cfg.get("insecure_skip_verify", False))

        # Timeout (connect, read)
        timeout = float(http_cfg.get("timeout_seconds", 20.0))
        self._timeout_pair: tuple[float, float] = (timeout, timeout)

        # Retry politikası
        allowed = frozenset(map(str.upper, http_cfg.get("retry_allowed_methods", list(IDEMPOTENT_DEFAULT))))
        self.retry_policy = RetryPolicy(
            total=int(http_cfg.get("retries", 2)),
            base_backoff=float(http_cfg.get("backoff_factor", 0.4)),
            max_backoff=float(http_cfg.get("max_backoff", 10.0)),
            status_forcelist=tuple(http_cfg.get("status_forcelist", TRANSIENT_RETRY_STATUSES)),
            allowed_methods=allowed,
            jitter=bool(http_cfg.get("jitter", True)),
        )

        # Sürücü seçimi
        driver = str(http_cfg.get("driver", "requests")).strip().lower()

        # Her zaman curl_cffi tercih et (TLS parmak izi gizleme)
        try:
            from websecure.core.waf_bypass import _CURL_CFFI_AVAILABLE
            if _CURL_CFFI_AVAILABLE and driver not in ("httpx", "curl_cffi"):
                driver = "curl_cffi"
            elif not _CURL_CFFI_AVAILABLE and _HTTPX_AVAILABLE and driver != "httpx":
                driver = "httpx"
        except ImportError:
            if _HTTPX_AVAILABLE and driver != "httpx":
                driver = "httpx"

        if driver == "httpx" and not _HTTPX_AVAILABLE:
            driver = "requests"

        self.driver_name = driver
        self._driver: Any

        if self.driver_name == "curl_cffi":
            try:
                from websecure.core.waf_bypass import make_cffi_driver
                _imp = (self.cfg.get("privacy", {}).get("impersonation", {}) or {}) if isinstance(self.cfg, dict) else {}
                _proxy = self._proxy_pool.next() if self._proxy_pool.enabled else None
                _cffi = make_cffi_driver(
                    profile=str(_imp.get("profile", "chrome_146_win")),
                    proxy_url=_proxy,
                    verify=self.verify,
                    timeout_connect=self._timeout_pair[0],
                    timeout_read=self._timeout_pair[1],
                )
                if _cffi is not None:
                    self._driver = _cffi
                else:
                    self.driver_name = "requests"
                    self._driver = _RequestsDriver(http_cfg=http_cfg, verify=self.verify, timeout_pair=self._timeout_pair)
            except Exception as exc:
                _logger.debug(f"[HTTP] curl_cffi driver init failed, falling back to requests: {exc!r}")
                self.driver_name = "requests"
                self._driver = _RequestsDriver(http_cfg=http_cfg, verify=self.verify, timeout_pair=self._timeout_pair)
        elif self.driver_name == "httpx":
            self._driver = _HttpxDriver(http_cfg=http_cfg, verify=self.verify, timeout_pair=self._timeout_pair)
        else:
            self._driver = _RequestsDriver(http_cfg=http_cfg, verify=self.verify, timeout_pair=self._timeout_pair)

        # Kimliksiz mod idempotent kısıtı
        kz = self.cfg.get("kimliksiz_mod") or {}
        self._kimliksiz_idempotent = bool(kz.get("idempotent_only", False))

    # ----- pacing -----
    def _pace_before(self, method: str = "GET") -> None:
        # Delegate to AntiBlockingHTTP token-bucket rate limiter when configured.
        # This connects build_http_client() → RateLimiter → jitter → penalty into the flow.
        if self._anti_blocking_http is not None:
            self._anti_blocking_http.rl.acquire()
            self._anti_blocking_http._sleep_policy(method)
            return
        # Fallback: simple interval-based pacing when AntiBlockingHTTP is not configured
        if self._interval <= 0:
            return
        now = time.monotonic()
        target = self._last_ts + self._interval
        if target > now:
            gap = target - now
            gap = max(0.0, gap * random.uniform(0.70, 1.30))
            time.sleep(gap)
        self._last_ts = time.monotonic()
        delay = 0.0
        if self._extra_delay_ms > 0:
            delay += self._extra_delay_ms / 1000.0
        if self._jitter_ms > 0:
            delay += random.randint(0, self._jitter_ms) / 1000.0
        if delay > 0:
            time.sleep(delay)

    def _should_retry(self, method: str, status: Optional[int], exc: Optional[BaseException]) -> bool:
        if method.upper() not in self.retry_policy.allowed_methods:
            return False
        if status is not None and status in self.retry_policy.status_forcelist:
            return True
        if exc is not None:
            return True
        return False

    def _do_request_with_retries(self, method: str, url: str, **kw) -> UnifiedResponse:
        attempts = 0

        def _retry_after_seconds(resp: UnifiedResponse) -> Optional[float]:
            ra = (resp.headers or {}).get("Retry-After")
            return _to_float(ra, None)

        while True:
            attempts += 1
            raw = self._driver.request_once(method, url, **kw)
            resp = UnifiedResponse(raw, driver=("httpx" if self.driver_name == "httpx" else "requests"))
            status = resp.status_code

            _collect_rate_limit(resp, url)
            
            # [ACIL DURUM] Smart Block Detection & Panic Mode
            # yumuşak (200 OK) blokları da yakalar (waf_challenge, captcha_block)
            block_type = classify_access_block(status, getattr(resp, "headers", {}), getattr(resp, "text", ""))
            
            if block_type in ("waf_challenge", "captcha_block", "rate_limit") or status == 403:
                self._consecutive_blocks += 1
                if self._consecutive_blocks >= 2:
                    # Hafif blok: Tor/Proxy rotasyonu dene
                    try:
                        from websecure.core.waf_bypass import rotate_tor_identity
                        rotate_tor_identity()
                    except (ImportError, OSError, Exception) as _exc:
                        import logging as _lg
                        _lg.getLogger("websecure.core.http").debug(f"[HTTP] Tor rotation attempt failed: {_exc!r}")
                    
                if self._consecutive_blocks >= 5:
                    # [PANIK MODU] 5 kere üst üste bloklandık -> soğuma molası.
                    # Bounded + cancel-aware: eski flat time.sleep(120) WAF'lı hedefte
                    # her worker thread'ini 2 dk dondurup taramayı "takılmış" gösteriyordu
                    # ve faz watchdog'una/Ctrl+C'ye yanıt vermiyordu.
                    _logger.critical(f"[PANIC] 5 defa üst üste bloklandık ({block_type})! soğuma molası (≤{_MAX_BLOCK_SLEEP:.0f}sn)…")
                    _bounded_sleep(_MAX_BLOCK_SLEEP)
                    self._consecutive_blocks = 0 # Sıfırla ve tekrar dene
                
                # Bloklandıysa hemen retry logic'e düşür (status_code manipülasyonu ile)
                # Retry policy 429/403'ü zaten kapsıyor mu? Evet.
                # Ama 200 OK dönen Captcha için status'u 429 gibi davranmaya zorlayabiliriz
                if block_type in ("waf_challenge", "captcha_block"):
                    status = 429 # Retry policy'nin bunu 'retryable' görmesini sağla
            
            elif status < 400:
                # Başarılı istek -> Sayacı sıfırla
                self._consecutive_blocks = 0

            if attempts <= self.retry_policy.total and self._should_retry(method, status, None):
                if self.retry_policy.respect_retry_after_header and status in (429, 503):
                    ra = _retry_after_seconds(resp)
                    if ra is not None:
                        _bounded_sleep(ra)  # cap a hostile Retry-After (e.g. 3600s)
                        continue
                _bounded_sleep(self.retry_policy.compute_sleep(attempts))
                continue

            return resp

    # ----- Dış API -----
    def request(self, method: str, url: str, **kw) -> UnifiedResponse:
        self._pace_before(method)

        # curl_cffi sürücüsü — proxy rotation entegrasyonu
        if self.driver_name == "curl_cffi" and hasattr(self._driver, "update_proxy"):
            try:
                from websecure.core.waf_bypass import get_egress_manager as _gem
                em = _gem()
                if em:
                    new_proxy = em.get_next_egress()
                    self._driver.update_proxy(new_proxy)
            except (ImportError, AttributeError) as exc:
                _logger.debug(f"[HTTP] Proxy rotation for curl_cffi driver failed: {exc!r}")

        # curl-impersonate subprocess modu (curl_cffi yokken fallback)
        imp_cfg = (self.cfg.get("privacy") or {}).get("impersonation") if isinstance(self.cfg, dict) else None
        if isinstance(imp_cfg, dict) and imp_cfg.get("enabled") and str(imp_cfg.get("mode", "")).lower() == "curl" and self.driver_name != "curl_cffi":
            ident = current_identity(self.cfg) if self.cfg else {}
            proxy_url = ident.get("proxy_url") or self._proxy_pool.next(url)
            hdrs = dict(kw.get("headers") or {})
            hdrs.update(_impersonation_headers(str(imp_cfg.get("profile", "chrome_146_win"))))
            use_h2, use_h1 = _alpn_prefs(self.cfg)
            resp = _request_via_curl(
                method,
                url,
                headers=hdrs,
                data=kw.get("data"),
                json_body=kw.get("json"),
                proxy_url=proxy_url,
                timeout=int(self._timeout_pair[0]),
                profile=str(imp_cfg.get("profile", "chrome_146_win")),
                alpn_prefs=(use_h2, use_h1),
                tls_min=str((((self.cfg.get("anti_blocking") or {}).get("tls") or {}).get("min_version", "")) or None),
                ciphers=str((((self.cfg.get("anti_blocking") or {}).get("tls") or {}).get("ciphers", "")) or None),
                bin_name=_bin_map_from_cfg(self.cfg, str(imp_cfg.get("profile", "chrome_146_win"))),
            )
            counters_inc("http_requests", 1)
            counters_add_bytes(len(getattr(resp, "content", b"") or b""))
            return _hook_record_status(resp)

        meth = (method or "").upper()

        # Kimliksiz modda idempotent-dışı çağrıları atla
        unauth = self.mode != "authenticated"
        if unauth and self._kimliksiz_idempotent:
            allowed = set(allowed_http_methods(self.cfg, unauthenticated=True))
            if meth not in allowed:
                # P6 fix: was silently skipping with no log — add debug trace for visibility
                _logger.debug("[HTTP] Skipping non-idempotent %s in unauthenticated mode: %s", meth, url)
                add_result("http_skipped", {"url": url, "method": meth, "reason": "idempotent_only"})

                class _Synthetic:
                    def __init__(self) -> None:
                        self.status_code = 0
                        self.headers: dict[str, str] = {}
                        self.text = "skipped (idempotent_only)"
                        self.content = b""
                        self.url = url
                        self.elapsed = None
                        self.ok = True
                        self.reason = ""
                        self.http_version = "HTTP/1.1"

                return UnifiedResponse(_Synthetic(), driver=("httpx" if self.driver_name == "httpx" else "requests"))

        # sürücüye ver
        kw.pop("verify", None)
        if self.driver_name == "requests":
            kw.setdefault("timeout", self._timeout_pair)

        start = time.time()
        resp = self._do_request_with_retries(meth, url, **kw)

        # Anti-blocking response adjustment — update penalty/backoff based on response status
        if self._anti_blocking_http is not None:
            _ab_status = int(getattr(resp, "status_code", 0) or 0)
            _ab_headers = dict(getattr(resp, "headers", {}) or {})
            self._anti_blocking_http._adjust_on_response(_ab_status, _ab_headers)

        # Kanıt/ölçüm kaydı
        counters_inc("http_requests", 1)
        counters_add_bytes(len(getattr(resp, "content", b"") or b""))
        _hdrs = dict(kw.get("headers") or {})
        _body = kw["data"] if "data" in kw else (kw["json"] if "json" in kw else None)
        _raw_req = build_raw_http_request(meth, url, _hdrs, _body)
        _status = int(getattr(resp, "status_code", 0) or 0)
        _ver = getattr(resp, "http_version", "HTTP/1.1")
        _reason = getattr(resp, "reason", "")
        _resp_head = build_response_head(_status, dict(getattr(resp, "headers", {}) or {}), _ver, _reason)
        add_result(
            "http_proof",
            {
                "method": meth,
                "url": url,
                "request": _raw_req,
                "response_head": _resp_head,
                "status": _status,
                "rt_ms": int((time.time() - start) * 1000),
            },
        )
        add_result(
            "http_timing",
            {
                "url": url,
                "endpoint": _normalize_endpoint_for_metrics(url),
                "method": meth,
                "status": _status,
                "rt_ms": int((time.time() - start) * 1000),
            },
        )
        return _hook_record_status(resp)

    # Kolaycı
    def head(self, url: str, **kw) -> UnifiedResponse:
        return self.request("HEAD", url, **kw)


# Tekil istemci (singleton)
_http_singleton: Optional[HttpClient] = None
_http_singleton_lock = threading.Lock()


def get_http(cfg: Optional[Mapping[str, Any]] = None) -> HttpClient:
    global _http_singleton
    if _http_singleton is None:
        with _http_singleton_lock:
            if _http_singleton is None:
                _http_singleton = HttpClient(cfg)
    return _http_singleton
