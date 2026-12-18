"""WAFBypassAdapter (requests HTTPAdapter: bayrak-güdümlü evasion) ve WAFBypassSession.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import random
import requests
import threading
from requests.adapters import HTTPAdapter
from requests.models import PreparedRequest
from urllib.parse import urlparse
from urllib.parse import urlunparse
from websecure.core.waf_bypass._headers import (
    _case_randomize_path,
    _double_encode_path,
    _generate_junk_header,
    _unicode_encode_path,
    get_random_user_agent,
    get_spoof_headers,
    logger,
)


class WAFBypassAdapter(HTTPAdapter):
    """
    Adapter that injects WAF bypass headers, randomizes casing,
    and performs path obfuscation + payload encoding based on bypass flags
    set by BypassStrategyEngine.
    """

    def __init__(self, session_ref=None, **kwargs):
        super().__init__(**kwargs)
        self._session_ref = session_ref

    def _get_flag(self, name: str, default=False):
        s = self._session_ref
        if s is None:
            return default
        return getattr(s, name, default)

    def send(self, request: PreparedRequest, **kwargs):
        self._rotate_proxy_if_due()
        self._apply_identity_headers(request)
        self._mutate_path(request)
        self._apply_noise_headers(request)
        self._apply_hpp(request)
        self._apply_chunked_body(request)
        self._apply_json_escape(request)
        self._apply_overlong_path(request)
        self._apply_param_fragmentation(request)
        self._apply_newline_injection(request)
        self._apply_encoding_chain(request)
        self._apply_http2_pseudo(request)
        return super().send(request, **kwargs)

    def _rotate_proxy_if_due(self):
        """Surekli IP rotasyonu: her _rotate_every istekte bir Tor proxy degistirir (yalniz WAFBypassSession)."""
        # 0. Continuous IP rotation — swap proxy every N requests
        sess = self._session_ref
        if sess is not None and hasattr(sess, "_req_counter"):
            _lock = getattr(sess, "_counter_lock", None)
            if _lock:
                with _lock:
                    sess._req_counter += 1
                    _cur = sess._req_counter
            else:
                sess._req_counter += 1
                _cur = sess._req_counter
            rotate_every = getattr(sess, "_rotate_every", 10)
            if _cur % max(1, rotate_every) == 0:
                try:
                    from websecure.core.waf_bypass import get_tor_proxy
                    new_proxy = get_tor_proxy()
                    if new_proxy:
                        sess.proxies.update(new_proxy)
                        proxy_str = list(new_proxy.values())[0]
                        logger.debug(
                            "[WAFBypass] Continuous rotation: proxy -> %s (req#%d)",
                            proxy_str, _cur,
                        )
                        try:
                            from websecure.core.reporting import get_live_monitor
                            get_live_monitor().log_rotation(_cur, proxy_str)
                        except (ImportError, AttributeError) as exc:
                            logger.debug(f"[WAFBypass] Live monitor log_rotation failed: {exc!r}")
                except Exception as exc:
                    logger.debug(f"[WAFBypass] Proxy rotation failed: {exc!r}")

    def _apply_identity_headers(self, request):
        """User-Agent rotasyonu, IP-spoofing basliklari ve X-Rewrite/X-Original-URL gecersiz kilma basliklari."""
        # 1. Rotate User-Agent
        if "User-Agent" not in request.headers or "python-requests" in request.headers["User-Agent"]:
            request.headers["User-Agent"] = get_random_user_agent()

        # 2. Inject IP Spoofing Headers
        spoof_headers = get_spoof_headers()
        for k, v in spoof_headers.items():
            if k not in request.headers:
                request.headers[k] = v

        # Extra Bypass Headers (Cloudflare, IIS, Nginx overrides)
        request.headers["X-Rewrite-URL"] = request.path_url
        request.headers["X-Original-URL"] = request.path_url
        request.headers["X-Forwarded-Scheme"] = "https"
        request.headers["X-Forwarded-Proto"] = "https"

    def _mutate_path(self, request):
        """Bayrak-gudumlu yol mutasyonu (double/unicode/case, ozel oturumda yapisal taktik, PathMutator, sonek)."""
        # 3. Path Mutations — applied based on active bypass flags
        try:
            parsed = urlparse(request.url)
            path = parsed.path or "/"

            # 3a. Double URL encoding (e.g. %27 -> %2527)
            if self._get_flag("_bypass_double_encode"):
                path = _double_encode_path(path)

            # 3b. Unicode char substitution
            elif self._get_flag("_bypass_unicode"):
                path = _unicode_encode_path(path)

            # 3c. Case randomization for case-insensitive WAF rules
            elif self._get_flag("_bypass_case"):
                path = _case_randomize_path(path)

            # 3d. Structural obfuscation — round-robin through all tactics.
            # YALNIZ özel bypass oturumunda (WAFBypassSession → session_ref var).
            # hardened_session() bu adapter'ı session_ref'siz bağlar (waf.enabled
            # config varsayılanı) → eskiden HER isteğin ~%20'si rastgele
            # '/./x', 'x;.css', 'x%00.html' oluyordu: WAF olmayan hedefte 404 →
            # keşif aynı hedefte bir koşuda 6, ötekinde 0 form buluyor, saldırı
            # istekleri sessizce kayboluyordu (deterministik olmayan FN).
            elif (self._session_ref is not None and random.random() < 0.2
                  and path.startswith("/")):
                _ALL_TACTICS = ["double_slash", "current_dir", "semicolon", "null_byte_ext"]
                sess = self._session_ref
                if sess is not None:
                    tried = getattr(sess, "_path_tactics_tried", set())
                    untried = [t for t in _ALL_TACTICS if t not in tried]
                    tactic = untried[0] if untried else random.choice(_ALL_TACTICS)
                    tried.add(tactic)
                    sess._path_tactics_tried = tried
                else:
                    tactic = random.choice(_ALL_TACTICS)
                if tactic == "double_slash":
                    path = "//" + path.lstrip("/")
                elif tactic == "current_dir":
                    path = "/./" + path.lstrip("/")
                elif tactic == "semicolon":
                    path = path + ";.css"
                elif tactic == "null_byte_ext":
                    path = path + "%00.html"

            # 3e. PathMutator structural obfuscation (_evasion_path_mutate flag)
            if self._get_flag("_evasion_path_mutate") and path.startswith("/"):
                try:
                    from websecure.core.evasion import PathMutator as _PM
                    _pm_variants = _PM().mutate(path)
                    if _pm_variants:
                        path = random.choice(_pm_variants)
                except Exception as exc:
                    logger.debug(f"[WAFBypass] PathMutator failed: {exc!r}")

            # Apply suffix if set (e.g. from random_path_suffix strategy)
            suffix = getattr(self._session_ref, "_bypass_path_suffix", None) if self._session_ref else None
            if suffix and not path.endswith(suffix):
                path = path.rstrip("/") + suffix

            request.url = urlunparse((
                parsed.scheme, parsed.netloc, path,
                parsed.params, parsed.query, parsed.fragment
            ))
        except (ValueError, AttributeError) as exc:
            logger.debug(f"[WAFBypass] Path mutation failed: {exc!r}")

    def _apply_noise_headers(self, request):
        """Rastgele junk baslik ve tarayici gurultu basliklari (Accept-Language, DNT, Sec-Fetch-*)."""
        # 4. Header Modification (Junk)
        if random.random() < 0.3:
            junk_k, junk_v = _generate_junk_header()
            request.headers[junk_k] = junk_v

        # 5. Browser noise headers
        if "Accept-Language" not in request.headers:
            request.headers["Accept-Language"] = random.choice([
                "en-US,en;q=0.9", "tr-TR,tr;q=0.9,en;q=0.8",
                "en-GB,en;q=0.8", "de-DE,de;q=0.9,en;q=0.7",
            ])
        if "DNT" not in request.headers:
            request.headers["DNT"] = "1"
        if "Upgrade-Insecure-Requests" not in request.headers:
            request.headers["Upgrade-Insecure-Requests"] = "1"
        if "Sec-Fetch-Site" not in request.headers:
            request.headers["Sec-Fetch-Site"] = "none"
        if "Sec-Fetch-Mode" not in request.headers:
            request.headers["Sec-Fetch-Mode"] = "navigate"
        if "Sec-Fetch-User" not in request.headers:
            request.headers["Sec-Fetch-User"] = "?1"

    def _apply_hpp(self, request):
        """HTTP Parameter Pollution: bayrakla ya da ozel oturumda rastgele ilk parametreyi ikiler."""
        # 6. HPP — duplicate a real parameter to confuse WAF parsers. Rastgele
        # HPP de yalnız özel bypass oturumunda (bkz. 3d): genel oturumda enjekte
        # edilen parametreyi ikilemek payload'ı/yanıtı rastgele bozuyordu.
        if self._get_flag("_bypass_hpp") or (
                self._session_ref is not None and random.random() < 0.15):
            try:
                parsed2 = urlparse(request.url)
                if parsed2.query:
                    first_pair = parsed2.query.split("&")[0]
                    request.url = request.url + "&" + first_pair
                else:
                    junk_param = f"_={random.randint(1000, 9999)}"
                    request.url += "?" + junk_param
            except (ValueError, AttributeError) as exc:
                logger.debug(f"[WAFBypass] HPP mutation failed: {exc!r}")

    def _apply_chunked_body(self, request):
        """_evasion_chunked: govdeyi chunked transfer-encoding ile yeniden kurar."""
        # 7. Chunked body encoding (_evasion_chunked flag)
        if self._get_flag("_evasion_chunked") and request.body:
            try:
                from websecure.core.evasion import ChunkedBodyBuilder
                body = (
                    request.body
                    if isinstance(request.body, bytes)
                    else str(request.body).encode("utf-8")
                )
                min_c = getattr(self._session_ref, "_chunk_min", 1) if self._session_ref else 1
                max_c = getattr(self._session_ref, "_chunk_max", 6) if self._session_ref else 6
                request.body = ChunkedBodyBuilder().build(body, min_chunk=min_c, max_chunk=max_c)
                request.headers.pop("Content-Length", None)
                request.headers["Transfer-Encoding"] = "chunked"
            except (ImportError, AttributeError, TypeError) as exc:
                logger.debug(f"[WAFBypass] Chunked encoding failed: {exc!r}")

    def _apply_json_escape(self, request):
        """_evasion_json_escape: JSON govdeyi unicode-escape eder."""
        # 8. JSON unicode escape (_evasion_json_escape flag)
        if self._get_flag("_evasion_json_escape") and request.body:
            try:
                ct = request.headers.get("Content-Type", "")
                if "json" in ct.lower():
                    from websecure.core.evasion import JSONUnicodeEscaper
                    body_s = (
                        request.body
                        if isinstance(request.body, str)
                        else request.body.decode("utf-8", "replace")
                    )
                    request.body = JSONUnicodeEscaper().escape_json(body_s).encode("utf-8")
                    if "Content-Length" in request.headers:
                        request.headers["Content-Length"] = str(len(request.body))
            except (ImportError, AttributeError, UnicodeDecodeError) as exc:
                logger.debug(f"[WAFBypass] JSON unicode escape failed: {exc!r}")

    def _apply_overlong_path(self, request):
        """_evasion_overlong: yolu kismi overlong UTF-8 ile kodlar."""
        # 9. Overlong UTF-8 path encoding (_evasion_overlong flag)
        if self._get_flag("_evasion_overlong"):
            try:
                from websecure.core.evasion import OverlongUTF8Encoder
                from urllib.parse import urlsplit, urlunsplit
                parts    = urlsplit(request.url)
                new_path = OverlongUTF8Encoder().partial_encode(parts.path, "/<>\"'()")
                request.url = urlunsplit(parts._replace(path=new_path))
            except (ImportError, AttributeError, ValueError) as exc:
                logger.debug(f"[WAFBypass] Overlong UTF-8 encoding failed: {exc!r}")

    def _apply_param_fragmentation(self, request):
        """_evasion_param_frag: uzun sorgu degerlerini parcalar."""
        # 10. Parameter fragmentation (_evasion_param_frag flag)
        if self._get_flag("_evasion_param_frag"):
            try:
                from websecure.core.evasion import ParamFragmentor
                from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
                parts = urlsplit(request.url)
                if parts.query:
                    params    = parse_qsl(parts.query, keep_blank_values=True)
                    fragmentor = ParamFragmentor()
                    new_params: list = []
                    for k, v in params:
                        if len(v) > 4:
                            new_params.extend(fragmentor.fragment(k, v, n=2))
                        else:
                            new_params.append((k, v))
                    request.url = urlunsplit(parts._replace(query=urlencode(new_params)))
            except (ImportError, AttributeError, ValueError) as exc:
                logger.debug(f"[WAFBypass] Param fragmentation failed: {exc!r}")

    def _apply_newline_injection(self, request):
        """_evasion_newline: ilk sorgu degerine CRLF dizisi ekler."""
        # 11. CRLF / newline injection in query string (_evasion_newline flag)
        if self._get_flag("_evasion_newline"):
            try:
                from websecure.core.evasion import CRLFInjector
                from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
                parts  = urlsplit(request.url)
                if parts.query:
                    params = parse_qsl(parts.query, keep_blank_values=True)
                    if params:
                        k, v   = params[0]
                        # Inject a benign newline-encoded string to probe WAF parsing
                        params[0] = (k, v + CRLFInjector.CRLF_SEQS[0] + "X-Waf-Test: 1")
                        request.url = urlunsplit(parts._replace(query=urlencode(params)))
            except (ImportError, AttributeError, ValueError) as exc:
                logger.debug(f"[WAFBypass] CRLF injection failed: {exc!r}")

    def _apply_encoding_chain(self, request):
        """_evasion_encoding_chain: govdeye cok katmanli kodlama uygular."""
        # 12. EncodingChain — multi-layer payload encoding (_evasion_encoding_chain flag)
        if self._get_flag("_evasion_encoding_chain") and request.body:
            try:
                from websecure.core.evasion import EncodingChain
                body_s = (
                    request.body if isinstance(request.body, str)
                    else request.body.decode("utf-8", "replace")
                )
                techniques = getattr(self._session_ref, "_evasion_chain_techniques", ["url", "html_entity"])
                request.body = EncodingChain().apply(body_s, techniques).encode("utf-8")
                if "Content-Length" in request.headers:
                    request.headers["Content-Length"] = str(len(request.body))
            except (ImportError, AttributeError, UnicodeDecodeError) as exc:
                logger.debug(f"[WAFBypass] EncodingChain failed: {exc!r}")

    def _apply_http2_pseudo(self, request):
        """_evasion_http2_pseudo: HTTP/2 pseudo-baslik sirasini oturuma yazar, pseudo olmayanlari ekler."""
        # 13. HTTP/2 pseudo-header reordering (_evasion_http2_pseudo flag)
        if self._get_flag("_evasion_http2_pseudo"):
            try:
                from websecure.core.evasion import HTTP2EvasionHelper
                _h2 = HTTP2EvasionHelper()
                parsed_h2 = urlparse(request.url)
                h2_headers = _h2.build_http2_headers(
                    method=request.method or "GET",
                    path=parsed_h2.path or "/",
                    authority=parsed_h2.netloc or "",
                    randomize_order=True,
                )
                # Store on session so curl_cffi / httpx drivers can consume them
                if self._session_ref is not None:
                    self._session_ref._h2_pseudo_headers = h2_headers
                    # Inject non-pseudo headers into the request
                    for k, v in h2_headers:
                        if not k.startswith(":") and k.lower() not in (
                            hk.lower() for hk in request.headers
                        ):
                            request.headers[k] = v
            except (ImportError, AttributeError, ValueError) as exc:
                logger.debug(f"[WAFBypass] HTTP2EvasionHelper failed: {exc!r}")

class WAFBypassSession(requests.Session):
    """
    A requests.Session subclass that automatically uses WAFBypassAdapter
    and adds random jitter/delay to requests.
    Bypass strategy flags (_bypass_double_encode, _bypass_unicode, etc.)
    are set by BypassStrategyEngine and read by WAFBypassAdapter at send time.

    Continuous IP rotation: proxy is rotated every _rotate_every requests
    (default 10) so the source IP changes throughout the entire scan, not
    only after a ban is detected.
    """
    def __init__(
        self,
        jitter_range: tuple[float, float] = (0.5, 2.0),
        rotate_every: int = 10,
    ):
        super().__init__()
        self.jitter_range   = jitter_range
        self._rotate_every  = rotate_every   # rotate proxy after this many requests
        self._req_counter   = 0              # incremented by WAFBypassAdapter.send()
        self._counter_lock  = threading.Lock()
        # Pass self so adapter can read bypass flags from this session
        adapter = WAFBypassAdapter(session_ref=self)
        self.mount("https://", adapter)
        self.mount("http://", adapter)
        self.headers.update({
            "User-Agent": get_random_user_agent(),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "keep-alive"
        })

    def request(self, method, url, *args, **kwargs):
        # Jitter is applied at scan-phase level (between scanner invocations),
        # NOT on every individual HTTP request.  Per-request sleep turns
        # concurrency=20 into ~20 s/round and makes aggressive mode impractical.
        # Callers that genuinely need stealth pacing should call
        # WAFBypassSession.phase_sleep() once per scan phase, not here.
        # Guarantee a finite per-request timeout: callers that omit timeout= used
        # to send timeout=None → a stalled WAF/tarpit connection hangs the phase
        # forever. _floor_request_timeout imposes the off-Tor default (or Tor floor)
        # only when no explicit timeout was given. Lazy import avoids a cycle
        # (http.py imports this module).
        if "timeout" not in kwargs:
            try:
                from websecure.core.http import _floor_request_timeout as _frt
                kwargs["timeout"] = _frt(None)
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "core.waf_bypass._adapter.request", _swallowed)
                kwargs["timeout"] = (15.0, 60.0)
        return super().request(method, url, *args, **kwargs)
