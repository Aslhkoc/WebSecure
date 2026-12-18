"""Gelişmiş evasion: HTTP/2 multiplexing, WAFFingerprint, WAFBypassLibrary, AdaptiveWAFBypass.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import random
import time
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from websecure.core.waf_bypass._headers import (
    _logger,
    logger,
)
from websecure.core.waf_bypass._learning import (
    AdaptiveMutationEngine,
    get_global_scorer,
)


# ---------------------------------------------------------------------------
# HTTP2MultiplexingEvasion — HTTP/2 stream multiplexing WAF bypass
# ---------------------------------------------------------------------------

class HTTP2MultiplexingEvasion:
    """
    HTTP/2 multiplexing-based WAF evasion.

    Sends multiple payloads as concurrent HTTP/2 streams on a SINGLE connection.
    Some WAFs apply rate-limiting per connection (not per stream) and may
    fail to inspect all multiplexed streams individually.

    Requires: httpx with h2 support (pip install httpx[http2] h2)

    SOLID/SRP: Only responsible for HTTP/2 multiplexed request dispatch.
    """

    def __init__(self, timeout: float = 10.0, max_concurrent_streams: int = 20):
        self.timeout = timeout
        self.max_concurrent_streams = max_concurrent_streams

    def send_multiplexed(
        self,
        url: str,
        payloads: List[Dict[str, Any]],
        base_headers: Optional[Dict[str, str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Send N payloads as concurrent HTTP/2 streams on one connection.

        payloads: list of {"params": {...}, "headers": {...}, "method": "GET"}
        Returns: list of {"payload": {...}, "status": int, "body": str, "error": str}
        """
        try:
            import httpx
        except ImportError:
            _logger.warning("[HTTP2Mux] httpx not available: pip install httpx[http2]")
            return []

        results: List[Dict[str, Any]] = []
        chunks = [
            payloads[i:i + self.max_concurrent_streams]
            for i in range(0, len(payloads), self.max_concurrent_streams)
        ]

        try:
            import asyncio

            async def _run_batch(batch: List[Dict]) -> List[Dict]:
                async with httpx.AsyncClient(
                    http2=True,
                    timeout=httpx.Timeout(self.timeout),
                    verify=False,
                    headers=base_headers or {},
                ) as client:
                    tasks = [self._send_one(client, url, p) for p in batch]
                    return await asyncio.gather(*tasks, return_exceptions=True)

            for chunk in chunks:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                try:
                    batch_results = loop.run_until_complete(_run_batch(chunk))
                    for i, res in enumerate(batch_results):
                        if isinstance(res, Exception):
                            results.append({"payload": chunk[i], "error": str(res), "status": 0})
                        else:
                            results.append(res)
                finally:
                    loop.close()

        except Exception as e:
            _logger.debug(f"[HTTP2Mux] Error: {e}")

        return results

    async def _send_one(
        self,
        client,
        url: str,
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        method = (payload.get("method") or "GET").upper()
        params = payload.get("params") or {}
        headers = payload.get("headers") or {}
        body = payload.get("body")
        try:
            if method == "POST":
                r = await client.post(url, params=params, headers=headers,
                                      content=body, timeout=self.timeout)
            else:
                r = await client.get(url, params=params, headers=headers)
            return {
                "payload": payload,
                "status": r.status_code,
                "body": r.text[:512],
                "http_version": r.http_version,
                "error": None,
            }
        except Exception as e:
            _logger.debug("%s yutuldu: %r", "core.waf_bypass._evasion._send_one", e)
            return {"payload": payload, "status": 0, "body": "", "error": str(e)}


# ===========================================================================
# WAF FINGERPRINTING + BYPASS SCANNER — Faz D (WAF Bypass Engine)
# Classes: WAFFingerprint, WAFBypassLibrary, AdaptiveWAFBypass, WAFBypassScanner
# ===========================================================================

class WAFFingerprint:
    """
    Lightweight WAF vendor detector for scanner use.
    Inspects HTTP response headers, cookies, and body to identify the WAF vendor.

    SOLID/SRP: Only responsible for WAF vendor identification from a response object.
    """

    SIGNATURES: Dict[str, Dict] = {
        "cloudflare": {
            "headers": ["CF-Ray", "CF-Cache-Status", "cf-request-id"],
            "cookies": ["__cfduid", "cf_clearance", "__cf_bm"],
            "body_patterns": [
                "Cloudflare Ray ID",
                "cloudflare.com",
                "DDoS protection by Cloudflare",
                "Attention Required! | Cloudflare",
            ],
        },
        "sucuri": {
            "headers": ["X-Sucuri-ID", "X-Sucuri-Cache"],
            "cookies": ["sucuri_cloudproxy_uuid"],
            "body_patterns": [
                "Sucuri WebSite Firewall",
                "Access Denied - Sucuri",
            ],
        },
        "imperva": {
            "headers": ["X-Powered-By-Imperva", "X-Iinfo", "X-Cdn"],
            "cookies": ["visid_incap_", "incap_ses_", "visid_incap", "incap_ses"],
            "body_patterns": [
                "Incapsula incident ID",
                "Request unsuccessful. Incapsula",
                "_Incapsula_Resource",
            ],
        },
        "aws_waf": {
            "headers": ["X-AMZ-CF-ID", "X-Cache", "X-Amzn-Requestid"],
            "cookies": ["aws-waf-token", "AWSALB"],
            "body_patterns": ["AWS WAF", "Request blocked"],
        },
        "akamai": {
            "headers": [],
            "server_patterns": ["AkamaiGHost", "Akamai"],
            "cookies": ["ak_bmsc", "bm_sz"],
            "body_patterns": [
                "Access Denied",
                "Reference #",
                r"Reference #\d+\.\w+\.\d+",
            ],
        },
        "modsecurity": {
            "headers": ["X-Mod-Security-Violations", "Mod-Security"],
            "cookies": [],
            "body_patterns": [
                "ModSecurity",
                "mod_security",
                "NAXSI_FMT",
                "406 Not Acceptable",
                "Not Acceptable!",
            ],
        },
        "f5_bigip": {
            "headers": ["X-WA-Info"],
            "cookies": ["TS01", "BIGipServer"],
            "body_patterns": [
                "The requested URL was rejected",
                "Please consult with your administrator",
                "F5 Networks",
            ],
        },
        "azure_waf": {
            "headers": ["X-Azure-Ref", "X-Ms-Request-Id"],
            "cookies": [],
            "body_patterns": [
                "The request is blocked",
                "Azure Web Application Firewall",
                "RequestId:",
            ],
        },
        "fortiweb": {
            "headers": ["X-Fw-Errcode"],
            "cookies": ["FORTITOKEN"],
            "body_patterns": [
                "FortiWeb",
                "This request is blocked by the Web Application Firewall",
            ],
        },
        "barracuda": {
            "headers": [],
            "cookies": ["barra_counter_session"],
            "body_patterns": [
                "Barracuda Web Application Firewall",
                "bwf_bl",
            ],
        },
    }

    def detect(self, response) -> str:
        """
        Inspect a requests.Response object and return the WAF vendor name.
        Returns 'unknown' if no signature matches.
        """
        try:
            resp_headers = {k.lower(): v for k, v in (response.headers or {}).items()}
            resp_cookies = {k.lower(): v for k, v in (response.cookies or {}).items()}
            resp_body = ""
            try:
                resp_body = response.text[:8192]
            except Exception as _fix_e:
                logger.debug(f"[core.waf_bypass] {type(_fix_e).__name__}: {_fix_e!r}")

            best_vendor = "unknown"
            best_score = 0

            for vendor, sig in self.SIGNATURES.items():
                score = 0

                # Check response headers
                for hdr in sig.get("headers", []):
                    if hdr.lower() in resp_headers:
                        score += 2

                # Check server header against server_patterns
                server_val = resp_headers.get("server", "")
                for sp in sig.get("server_patterns", []):
                    if sp.lower() in server_val.lower():
                        score += 2

                # Check cookies
                for ck_prefix in sig.get("cookies", []):
                    for ck_name in resp_cookies:
                        if ck_name.startswith(ck_prefix.lower()):
                            score += 2
                            break

                # Check body patterns
                for pattern in sig.get("body_patterns", []):
                    if pattern.lower() in resp_body.lower():
                        score += 3

                if score > best_score:
                    best_score = score
                    best_vendor = vendor

            return best_vendor if best_score >= 2 else "unknown"

        except Exception as exc:
            _logger.debug(f"[WAFFingerprint] Detection error: {exc!r}")
            return "unknown"


class WAFBypassLibrary:
    """
    Per-WAF bypass mutation library.
    Returns a list of bypass descriptor dicts for a given WAF vendor.

    SOLID/OCP: New WAF bypass sets can be added to BYPASS_SETS without
    modifying the retrieval logic.
    """

    BYPASS_SETS: Dict[str, List[Dict[str, Any]]] = {
        "cloudflare": [
            # Unicode normalization bypass: replace angle brackets with fullwidth equivalents
            {
                "type": "unicode",
                "transform": lambda p: p.replace("<", "＜").replace(">", "＞"),
            },
            # Chunked Transfer-Encoding header hint (adapter applies actual chunking)
            {
                "type": "header",
                "header": "Transfer-Encoding",
                "value": "chunked",
            },
            # Case mutation: alternate upper/lower per character
            {
                "type": "case",
                "transform": lambda p: "".join(
                    c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(p)
                ),
            },
            # Referrer spoofing
            {
                "type": "header",
                "header": "Referer",
                "value": "https://www.google.com/",
            },
        ],
        "aws_waf": [
            # Double URL encode angle brackets: < -> %253C
            {
                "type": "encode",
                "transform": lambda p: p.replace("<", "%253C").replace(">", "%253E")
                    .replace("'", "%2527").replace('"', "%2522"),
            },
            # Uppercase all alpha chars
            {
                "type": "case",
                "transform": lambda p: p.upper(),
            },
            # HPP (split first half)
            {
                "type": "hpp",
                "transform": lambda p: p[: max(1, len(p) // 2)],
            },
        ],
        "imperva": [
            # SQL comment injection between spaces
            {
                "type": "comment",
                "transform": lambda p: p.replace(" ", "/**/"),
            },
            # Tab instead of space
            {
                "type": "whitespace",
                "transform": lambda p: p.replace(" ", "\t"),
            },
            # Newline injection
            {
                "type": "newline",
                "transform": lambda p: p.replace(" ", "\n"),
            },
        ],
        "modsecurity": [
            # Multipart Content-Type hint (header only)
            {
                "type": "header",
                "header": "Content-Type",
                "value": "multipart/form-data; boundary=--xyz1234",
            },
            # CDATA wrap for XML contexts
            {
                "type": "cdata",
                "transform": lambda p: f"<![CDATA[{p}]]>",
            },
            # Overlong UTF-8 percent-encoding of angle brackets
            {
                "type": "overlong",
                "transform": lambda p: p.replace("<", "%C0%BC").replace(">", "%C0%BE"),
            },
        ],
        "akamai": [
            # Case randomization
            {
                "type": "case",
                "transform": lambda p: "".join(
                    c.upper() if random.random() > 0.5 else c.lower() for c in p
                ),
            },
            # Accept header abuse
            {
                "type": "header",
                "header": "Accept",
                "value": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        ],
        "f5_bigip": [
            # Path suffix to confuse normalizer
            {
                "type": "path_suffix",
                "transform": lambda p: p,  # suffix applied at request level
                "suffix": ";.css",
            },
            # Double encode
            {
                "type": "encode",
                "transform": lambda p: p.replace("<", "%253C").replace(">", "%253E"),
            },
        ],
        "sucuri": [
            # Referrer + XFF spoofing (header-type)
            {
                "type": "header",
                "header": "X-Forwarded-For",
                "value": "127.0.0.1",
            },
            # Unicode chars
            {
                "type": "unicode",
                "transform": lambda p: p.replace("<", "＜").replace(">", "＞"),
            },
        ],
        "azure_waf": [
            # JSON unicode escape of payload
            {
                "type": "json_escape",
                "transform": lambda p: "".join(
                    f"\\u{ord(c):04x}" if c in "<>\"'" else c for c in p
                ),
            },
            # Double URL encode
            {
                "type": "encode",
                "transform": lambda p: p.replace("<", "%253C").replace(">", "%253E"),
            },
        ],
        "generic": [
            # HPP split — send first half of payload
            {
                "type": "hpp",
                "transform": lambda p: p[: max(1, len(p) // 2)],
            },
            # Accept header abuse
            {
                "type": "header",
                "header": "Accept",
                "value": "text/html,application/xhtml+xml,*/*",
            },
            # Case mutation
            {
                "type": "case",
                "transform": lambda p: "".join(
                    c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(p)
                ),
            },
            # Comment injection
            {
                "type": "comment",
                "transform": lambda p: p.replace(" ", "/**/"),
            },
            # Double encode
            {
                "type": "encode",
                "transform": lambda p: p.replace("<", "%253C").replace(">", "%253E"),
            },
        ],
    }

    def get_bypasses(self, waf_name: str) -> List[Dict[str, Any]]:
        """
        Return bypass descriptor list for the given WAF vendor.
        Falls back to 'generic' if the vendor is not in the library.
        Always appends generic bypasses to the vendor-specific list.
        """
        specific = self.BYPASS_SETS.get(waf_name, [])
        generic = self.BYPASS_SETS.get("generic", [])
        # Merge: vendor-specific first, then generic ones not already present
        specific_types = {b.get("type") for b in specific}
        merged = list(specific)
        for b in generic:
            if b.get("type") not in specific_types:
                merged.append(b)
        return merged


class AdaptiveWAFBypass:
    """
    Adaptive WAF bypass engine.
    Iterates over WAF-specific bypass mutations and probes the target until
    a non-blocking response is received.

    SOLID/SRP: Only responsible for trying bypass mutations against a live target.
    """

    def __init__(self, session, waf_name: str):
        """
        session  : requests.Session (or WAFBypassSession) for HTTP requests
        waf_name : detected WAF vendor string (e.g. 'cloudflare', 'unknown')
        """
        self.session = session
        self.waf_name = waf_name
        self._bypass_library = WAFBypassLibrary()
        # ML scorer: ranks bypass strategies by historical success rate
        self._scorer = get_global_scorer()
        # Adaptive mutation engine: generates payload variants on block
        self._mutation_engine = AdaptiveMutationEngine()

    def try_bypass(
        self,
        url: str,
        param: str,
        payload: str,
        timeout: int = 10,
    ) -> Optional[Dict[str, Any]]:
        """
        Try WAF-specific bypass mutations on the given URL + param + payload.

        Returns the first successful bypass as::

            {
                "bypass_type": str,
                "mutated_payload": str,
                "response_code": int,
                "waf": str,
            }

        Returns None if all bypass attempts are blocked (or error).
        """
        bypasses = self._bypass_library.get_bypasses(self.waf_name)

        # ML scorer: rank strategies by historical success rate (epsilon-greedy)
        strategy_names = [b.get("type", "unknown") for b in bypasses]
        ranked_names = self._scorer.rank_strategies(strategy_names)
        ranked_bypasses = sorted(
            bypasses,
            key=lambda b: ranked_names.index(b.get("type", "unknown"))
            if b.get("type", "unknown") in ranked_names else len(ranked_names),
        )

        for bypass in ranked_bypasses:
            b_type = bypass.get("type", "unknown")
            transform = bypass.get("transform")
            t0 = time.time()

            try:
                # Header-only bypass: inject a special header, use original payload
                if b_type == "header":
                    extra_headers = {bypass["header"]: bypass["value"]}
                    resp = self.session.get(
                        url,
                        params={param: payload},
                        headers=extra_headers,
                        timeout=timeout,
                        allow_redirects=True,
                    )
                    mutated = payload  # payload unchanged for header-type bypasses
                elif transform is not None:
                    # Transform the payload and send
                    mutated = transform(payload)
                    resp = self.session.get(
                        url,
                        params={param: mutated},
                        timeout=timeout,
                        allow_redirects=True,
                    )
                else:
                    # No transform and not a header bypass — skip
                    continue

                elapsed_ms = (time.time() - t0) * 1000
                blocked = resp.status_code in (403, 406, 429)
                self._scorer.record_attempt(b_type, blocked=blocked, status_code=resp.status_code, response_time_ms=elapsed_ms)

                # A WAF bypass is CONFIRMED only when the malicious payload was
                # actually SERVED with a 2xx success — i.e. the application
                # processed the request. FALSE-POSITIVE FIX (2026-06-23,
                # atlassian.com): the old check ``not in (403,406,429)`` treated a
                # 405 (Method Not Allowed), 400/404 or any 5xx as a "bypass" even
                # though those are the WAF/server rejecting the request a DIFFERENT
                # way — the payload never got through. The scan reported a Critical
                # "WAF Bypass" with response_code=405 (a method rejection).
                if 200 <= resp.status_code < 300:
                    _logger.debug(
                        f"[AdaptiveWAFBypass] Bypass SUCCESS: type={b_type} "
                        f"status={resp.status_code} waf={self.waf_name}"
                    )
                    return {
                        "bypass_type": b_type,
                        "mutated_payload": mutated,
                        "response_code": resp.status_code,
                        "waf": self.waf_name,
                    }

                # WAF still blocking — try AdaptiveMutationEngine variants
                for mutated_variant in self._mutation_engine.mutate(payload, category="generic")[:3]:
                    try:
                        resp2 = self.session.get(
                            url,
                            params={param: mutated_variant},
                            timeout=timeout,
                            allow_redirects=True,
                        )
                        if 200 <= resp2.status_code < 300:
                            _logger.debug(
                                f"[AdaptiveWAFBypass] Mutation bypass SUCCESS: type={b_type} "
                                f"status={resp2.status_code} waf={self.waf_name}"
                            )
                            self._mutation_engine.record_tried(payload, mutated_variant)
                            return {
                                "bypass_type": f"{b_type}+mutation",
                                "mutated_payload": mutated_variant,
                                "response_code": resp2.status_code,
                                "waf": self.waf_name,
                            }
                    except Exception as _fix_e:
                        logger.debug(f"[core.waf_bypass] {type(_fix_e).__name__}: {_fix_e!r}")

            except Exception as exc:
                _logger.debug(f"[AdaptiveWAFBypass] Bypass attempt ({b_type}) failed: {exc!r}")
                continue

        return None
