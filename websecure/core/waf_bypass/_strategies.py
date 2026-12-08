"""BypassStrategyEngine kayıt defteri + @register ile kayıtlı _s_* stratejileri, build_bypass_session.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import random
from typing import List
from websecure.core.waf_bypass._headers import (
    logger,
)
from websecure.core.waf_bypass._adapter import (
    WAFBypassSession,
)


# ============================================================================
# BYPASS STRATEGY ENGINE
# Applies detected WAF's recommended bypass strategies to requests
# ============================================================================
class BypassStrategyEngine:
    """
    Applies WAF-specific bypass strategies to a requests.Session.
    Called after WAFDetector identifies the vendor and its bypass_strategies list.
    """

    _STRATEGIES = {}

    @classmethod
    def register(cls, name):
        def decorator(fn):
            cls._STRATEGIES[name] = fn
            return fn
        return decorator

    def apply(self, session: "WAFBypassSession", strategies: list) -> "WAFBypassSession":
        """Apply all listed strategies to the session. Tracks applied/failed for diagnostics."""
        applied: List[str] = []
        failed: List[str] = []
        for name in strategies:
            fn = self._STRATEGIES.get(name)
            if not fn:
                failed.append(f"unknown:{name}")
                logger.debug(f"[BypassEngine] Unknown strategy: '{name}'")
                continue
            try:
                fn(session)
                applied.append(name)
            except Exception as e:
                failed.append(f"{name}:{e}")
                logger.warning(f"[BypassEngine] Strategy '{name}' failed: {e}")
        if applied:
            logger.debug(f"[BypassEngine] Applied: {applied}")
        if failed:
            logger.info(f"[BypassEngine] Failed/unknown: {failed}")
        return session


_engine = BypassStrategyEngine()


@BypassStrategyEngine.register("chunked_encoding")
def _s_chunked(session):
    """Chunked body encoding — body is split across variable-size chunks at send time."""
    session._evasion_chunked = True
    session._chunk_min       = 3
    session._chunk_max       = 12
    # Transfer-Encoding header is set by WAFBypassAdapter.send() after building the body


@BypassStrategyEngine.register("content_type_mismatch")
def _s_ct_mismatch(session):
    session.headers["Content-Type"] = "application/x-www-form-urlencoded; charset=ibm037"


@BypassStrategyEngine.register("xff_internal_cidr")
def _s_xff(session):
    session.headers["X-Forwarded-For"] = "127.0.0.1"
    session.headers["X-Real-IP"] = "10.0.0.1"


@BypassStrategyEngine.register("unicode_normalization")
def _s_unicode(session):
    """Unicode normalization bypass — encode reserved chars as unicode escapes."""
    session._bypass_unicode = True
    # Also set Content-Type with charset hint
    if "Content-Type" not in session.headers:
        session.headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"


@BypassStrategyEngine.register("double_url_encoding")
def _s_double_enc(session):
    """Double URL encoding — marks session so WAFBypassAdapter applies %25xx encoding."""
    session._bypass_double_encode = True


@BypassStrategyEngine.register("case_sensitivity_bypass")
def _s_case(session):
    """Path case randomization for case-insensitive WAF rules."""
    session._bypass_case = True


@BypassStrategyEngine.register("hpp_duplicate_params")
def _s_hpp(session):
    """HTTP Parameter Pollution — duplicate key=val pairs to confuse WAF parsers."""
    session._bypass_hpp = True


@BypassStrategyEngine.register("json_unicode_escape")
def _s_json_esc(session):
    """Unicode-escape JSON string values so WAF keyword patterns miss 'select', 'union', etc."""
    session._evasion_json_escape = True
    session.headers["Content-Type"] = "application/json; charset=utf-8"


@BypassStrategyEngine.register("accept_header_rotation")
def _s_accept(session):
    session.headers["Accept"] = random.choice([
        "application/json",
        "text/html,application/xhtml+xml",
        "*/*",
        "application/xml,text/xml",
    ])


@BypassStrategyEngine.register("referrer_spoofing")
def _s_referer(session):
    session.headers["Referer"] = "https://www.google.com/search?q=site"


@BypassStrategyEngine.register("random_path_suffix")
def _s_path(session):
    session._bypass_path_suffix = f";.{random.choice(['css','js','png','gif'])}"


@BypassStrategyEngine.register("header_injection_variants")
def _s_header_variants(session):
    session.headers["X-Forwarded-Host"] = "localhost"
    session.headers["X-Host"] = "127.0.0.1"


@BypassStrategyEngine.register("param_fragmentation")
def _s_param_frag(session):
    """Split query-string parameter values across duplicate keys to confuse WAF parsers."""
    session._evasion_param_frag = True


@BypassStrategyEngine.register("captcha_bypass")
def _s_captcha_bypass(session):
    """
    Activates the CaptchaBypassMiddleware on this session.

    The middleware is already wired globally through http.install_captcha_config().
    This strategy marks the session so that per-session CAPTCHA solving is
    enabled when a challenge is encountered during scanning.
    """
    session._captcha_bypass_enabled = True


@BypassStrategyEngine.register("overlong_utf8")
def _s_overlong(session):
    """Overlong UTF-8 path encoding — encodes special chars as non-canonical multi-byte sequences."""
    session._evasion_overlong = True


@BypassStrategyEngine.register("chunked_small_chunks")
def _s_chunked_small(session):
    """Extreme 1-byte chunk encoding — maximum pattern-matching confusion."""
    session._evasion_chunked = True
    session._chunk_min       = 1
    session._chunk_max       = 2


@BypassStrategyEngine.register("newline_injection")
def _s_newline(session):
    """CRLF/newline injection into query parameters to probe WAF header-parsing."""
    session._evasion_newline = True


@BypassStrategyEngine.register("path_parameter_pollution")
def _s_path_param_poll(session):
    """
    Combine path obfuscation + parameter fragmentation to confuse WAF
    path-normalisation and parameter-inspection in a single request.
    """
    session._evasion_param_frag = True
    session._bypass_path_suffix = f";{random.choice(['v1','api','ext','cache'])}=1"


@BypassStrategyEngine.register("http2_pseudo_header_order")
def _s_http2_pseudo(session):
    """
    HTTP/2 pseudo-header reordering.
    Uses HTTP2EvasionHelper to build randomised pseudo-header order.
    Sets a flag so WAFBypassAdapter applies it in send().
    """
    session._evasion_http2_pseudo = True


@BypassStrategyEngine.register("path_mutator")
def _s_path_mutator(session):
    """
    PathMutator structural obfuscation — generates dot-segment, semicolon,
    double-slash and Unicode variants of the request path to bypass WAF
    path-normalisation rules.
    """
    session._evasion_path_mutate = True


@BypassStrategyEngine.register("encoding_chain")
def _s_encoding_chain(session):
    """
    EncodingChain multi-layer payload encoding — applies URL + HTML encoding
    layers to the request body to evade WAF signature matching.
    """
    session._evasion_encoding_chain = True
    # NOTE: technique names must match EncodingChain._apply_one in evasion.py.
    # "html" is NOT a valid technique (silently passes through) — use "html_entity".
    session._evasion_chain_techniques = ["url", "html_entity"]


_DEFAULT_BYPASS_STRATEGIES = [
    "xff_internal_cidr",
    "chunked_encoding",
    "double_url_encoding",
    "random_path_suffix",
    "path_mutator",
    "encoding_chain",
    "http2_pseudo_header_order",
]

def build_bypass_session(waf_profile=None) -> WAFBypassSession:
    """
    Build a WAFBypassSession with strategies applied for the detected WAF.
    If no WAF is detected, applies a default set of generic evasion strategies
    to maximise bypass chances against unknown protection.
    """
    session = WAFBypassSession()
    if waf_profile and getattr(waf_profile, "detected", False):
        strategies = waf_profile.bypass_strategies or []
        _engine.apply(session, strategies)
        logger.info(
            f"[BypassEngine] Vendor '{waf_profile.vendor}': "
            f"{len(strategies)} strategies applied"
        )
    else:
        # Unknown/undetected WAF — apply safe generic strategies
        _engine.apply(session, _DEFAULT_BYPASS_STRATEGIES)
        logger.info(
            f"[BypassEngine] No WAF detected — applied {len(_DEFAULT_BYPASS_STRATEGIES)} "
            "default generic strategies"
        )
    return session
