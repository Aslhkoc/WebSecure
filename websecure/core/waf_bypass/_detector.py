"""WAF imza veritabanı ve WAFDetector (pasif+aktif parmak izi), WAFProfile.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from dataclasses import field
from typing import Dict
from typing import List
from typing import Tuple
from websecure.core.waf_bypass._headers import (
    _logger,
)


# ---------------------------------------------------------------------------
# WAF Signatures
# ---------------------------------------------------------------------------
# Each entry: { "headers": [(name, pattern)], "body": [pattern], "cookies": [name],
#               "status": [int], "bypass_strategies": [...] }
_WAF_SIGNATURES: Dict[str, Dict] = {
    "cloudflare": {
        "headers": [
            ("server", r"cloudflare"),
            ("cf-ray", r".+"),
            ("cf-cache-status", r".+"),
        ],
        "body": [
            r"Attention Required! \| Cloudflare",
            r"Ray ID:",
            r"cloudflare\.com/5xx-error",
        ],
        "cookies": ["__cfduid", "cf_clearance", "__cf_bm"],
        "status": [403, 503],
        "bypass_strategies": [
            "chunked_encoding", "content_type_mismatch", "xff_internal_cidr",
            "unicode_normalization", "http2_pseudo_header_order",
            "random_path_suffix", "captcha_bypass",
        ],
    },
    "aws_waf": {
        # x-amzn-requestid HER API Gateway/Lambda/ALB yanıtında, x-amz-cf-id HER
        # CloudFront yanıtında var (cloudfront ayrı satıcı) → WAF kanıtı değil.
        "headers": [
            ("server", r"awselb"),
        ],
        "body": [
            r"AWS WAF",
            r"Request blocked",
        ],
        "cookies": ["aws-waf-token", "AWSALB"],
        "status": [403],
        "bypass_strategies": [
            "header_injection_variants", "param_fragmentation",
            "json_unicode_escape", "hpp_duplicate_params",
            "overlong_utf8", "double_url_encoding",
        ],
    },
    "imperva": {
        "headers": [
            ("x-iinfo", r".+"),
            ("x-cdn", r"Imperva"),
            ("server", r"Imperva"),
        ],
        "body": [
            r"Incapsula incident ID",
            r"Request unsuccessful\. Incapsula",
            r"_Incapsula_Resource",
        ],
        "cookies": ["visid_incap", "incap_ses"],
        "status": [403],
        "bypass_strategies": [
            "chunked_small_chunks", "path_parameter_pollution",
            "accept_header_rotation", "unicode_normalization",
            "referrer_spoofing", "newline_injection",
        ],
    },
    "akamai": {
        "headers": [
            ("server", r"AkamaiGHost"),
            ("x-check-cacheable", r".+"),
        ],
        # Çıplak "Access Denied" (S3'ün 403 XML'i dahil her yerde) ve "akamai"
        # (akamaihd.net varlık bağlantıları) Akamai kanıtı değil → yalnız referans no.
        "body": [
            r"Reference #\d+\.\w+\.\d+",
        ],
        "cookies": ["ak_bmsc", "bm_sz"],
        "status": [403],
        "bypass_strategies": [
            "xff_internal_cidr", "case_sensitivity_bypass",
            "double_url_encoding", "content_type_mismatch",
            "http2_pseudo_header_order",
        ],
    },
    "f5_bigip": {
        "headers": [
            ("server", r"BigIP"),
            ("x-wa-info", r".+"),
        ],
        "body": [
            r"The requested URL was rejected",
            r"F5 Networks",
        ],
        "cookies": ["TS[0-9a-f]{8}", "BIGipServer"],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "hpp_duplicate_params",
            "unicode_normalization", "path_parameter_pollution",
        ],
    },
    "modsecurity": {
        "headers": [
            ("server", r"mod_security"),
            ("x-webobjects-loadavg", r".+"),
        ],
        "body": [
            r"ModSecurity",
            r"Not Acceptable!.*?Apache",
            r"Mod_Security",
            r"406 Not Acceptable",
        ],
        "cookies": [],
        "status": [403, 406],
        "bypass_strategies": [
            "chunked_encoding", "content_type_mismatch",
            "overlong_utf8", "newline_injection",
            "case_sensitivity_bypass", "double_url_encoding",
        ],
    },
    "sucuri": {
        "headers": [
            ("server", r"Sucuri/Cloudproxy"),
            ("x-sucuri-id", r".+"),
            ("x-sucuri-cache", r".+"),
        ],
        "body": [
            r"Sucuri WebSite Firewall",
            r"Access Denied - Sucuri",
        ],
        "cookies": ["sucuri_cloudproxy_uuid"],
        "status": [403],
        "bypass_strategies": [
            "referrer_spoofing", "xff_internal_cidr",
            "unicode_normalization", "random_path_suffix",
        ],
    },
    "barracuda": {
        "headers": [
            ("server", r"barracuda"),
        ],
        "body": [
            r"Barracuda Web Application Firewall",
            r"bwf_bl",
        ],
        "cookies": ["barra_counter_session"],
        "status": [400, 403],
        "bypass_strategies": [
            "chunked_encoding", "hpp_duplicate_params",
            "content_type_mismatch",
        ],
    },
    "fortiweb": {
        "headers": [
            ("server", r"FortiWeb"),
            ("x-fw-errcode", r".+"),
            ("x-cache", r"MISS from FortiWeb"),
        ],
        "body": [
            r"FortiWeb",
            r"This request is blocked by the Web Application Firewall",
            r"block-page\.fortiwebcloud\.net",
        ],
        "cookies": ["FORTITOKEN"],
        "status": [403, 400],
        "bypass_strategies": [
            "chunked_small_chunks", "overlong_utf8",
            "double_url_encoding", "unicode_normalization",
            "path_parameter_pollution", "newline_injection",
        ],
    },
    "azure_waf": {
        # x-ms-request-id HER Azure depolama/API yanıtında var → WAF kanıtı değil.
        "headers": [
            ("x-azure-ref", r".+"),
            ("server", r"Microsoft-Azure-Application-Gateway"),
        ],
        "body": [
            r"The request is blocked",
            r"Azure Web Application Firewall",
            r"RequestId:",
        ],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "json_unicode_escape",
            "http2_pseudo_header_order", "double_url_encoding",
            "case_sensitivity_bypass", "overlong_utf8",
        ],
    },
    "wordfence": {
        # "Server: nginx" tek başına 0.35 puanla eşiği (0.30) aşıyordu → sıradan her
        # nginx sitesi "WAF: wordfence" görünüyordu. Sunucu adı WAF kanıtı değil.
        "headers": [
            ("x-wf-blocked", r".+"),
        ],
        "body": [
            r"Wordfence",
            r"generated by Wordfence",
            r"Your access to this site has been limited",
            r"wordfence\.com",
        ],
        "cookies": ["wordfence_verifiedHuman"],
        "status": [403, 503],
        "bypass_strategies": [
            "referrer_spoofing", "xff_internal_cidr",
            "case_sensitivity_bypass", "random_path_suffix",
            "unicode_normalization", "accept_header_rotation",
        ],
    },
    "nginx_waf": {
        "headers": [
            ("x-ngx-waf-blocked", r".+"),
        ],
        "body": [
            r"nginx WAF",
            r"Request Forbidden",
            r"403 Forbidden.*nginx",
        ],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "double_url_encoding",
            "overlong_utf8", "path_parameter_pollution",
            "newline_injection",
        ],
    },
    "wallarm": {
        "headers": [
            ("x-wallarm-node", r".+"),
            ("server", r"wallarm"),
        ],
        "body": [
            r"Wallarm",
            r"The request was blocked",
        ],
        "cookies": ["wallarm"],
        "status": [403],
        "bypass_strategies": [
            "chunked_small_chunks", "json_unicode_escape",
            "encoding_chain", "http2_pseudo_header_order",
            "overlong_utf8",
        ],
    },
    "radware": {
        "headers": [
            ("x-rdwr-waf", r".+"),
            ("server", r"Radware"),
        ],
        "body": [
            r"Radware",
            r"AppWall",
            r"Request blocked by AppWall",
        ],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "unicode_normalization",
            "double_url_encoding", "hpp_duplicate_params",
        ],
    },
    "cloudfront": {
        "headers": [
            ("x-amz-cf-id", r".+"),
            ("x-cache", r"Error from cloudfront"),
            ("via", r"CloudFront"),
        ],
        "body": [
            r"ERROR: The request could not be satisfied",
            r"Generated by cloudfront",
            r"Request blocked",
        ],
        "cookies": [],
        "status": [403, 503],
        "bypass_strategies": [
            "header_injection_variants", "xff_internal_cidr",
            "chunked_encoding", "json_unicode_escape",
        ],
    },
    "reblaze": {
        "headers": [
            ("server", r"reblaze"),
            ("x-rb-", r".+"),
        ],
        "body": [
            r"Reblaze",
            r"Access Denied.*Reblaze",
        ],
        "cookies": ["rbzid"],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "chunked_encoding",
            "referrer_spoofing",
        ],
    },
    "dotdefender": {
        "headers": [
            ("x-dotdefender-denied", r".+"),
        ],
        "body": [
            r"dotDefender Blocked Your Request",
            r"Site Guard",
        ],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "double_url_encoding",
            "case_sensitivity_bypass",
        ],
    },
    # -- Madde 4 (2026-12-13): tespit kapsamı 17 → ~45. Yalnız KAYITLI
    #    bypass_strategies kullanılır (core/waf_bypass/_strategies.py). İmzalar
    #    dar tutuldu (çıplak jenerik terim yok) → yanlış-vendor tespiti önlenir.
    "fastly": {
        "headers": [("via", r"\bfastly\b"), ("x-served-by", r"cache-"),
                    ("x-fastly-request-id", r".+")],
        "body": [r"Fastly error: unknown domain", r"Request blocked\. We can't connect"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "content_type_mismatch", "random_path_suffix",
            "double_url_encoding", "path_mutator",
        ],
    },
    "stackpath": {
        "headers": [("server", r"StackPath")],
        "body": [r"stackpath\.com", r"You are unable to access"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "xff_internal_cidr", "unicode_normalization",
            "random_path_suffix", "double_url_encoding",
        ],
    },
    "ddos_guard": {
        "headers": [("server", r"ddos-guard")],
        "body": [r"DDoS-Guard", r"ddos-guard\.net"],
        "cookies": ["__ddg", "__ddgid", "__ddgmark"],
        "status": [403],
        "bypass_strategies": [
            "captcha_bypass", "accept_header_rotation",
            "random_path_suffix", "referrer_spoofing",
        ],
    },
    "qrator": {
        "headers": [("server", r"QRATOR"), ("qrator-mark", r".+")],
        "body": [r"qrator\.net", r"Qrator"],
        "cookies": ["qrator_jsid"],
        "status": [403],
        "bypass_strategies": [
            "captcha_bypass", "xff_internal_cidr", "accept_header_rotation",
        ],
    },
    "citrix_netscaler": {
        "headers": [("via", r"NS-CACHE"), ("cneonction", r".+"),
                    ("nncoection", r".+")],
        "body": [r"NetScaler", r"Citrix\|NetScaler"],
        "cookies": ["ns_af", "citrix_ns_id", "NSC_", "NSC_mc"],
        "status": [403],
        "bypass_strategies": [
            "case_sensitivity_bypass", "double_url_encoding",
            "hpp_duplicate_params", "newline_injection",
        ],
    },
    "perimeterx": {
        "headers": [("x-px", r".+")],
        "body": [r"PerimeterX", r"px-captcha", r"captcha\.px-cloud\.net",
                 r"/px/captcha"],
        "cookies": ["_px", "_pxvid", "_pxCaptcha", "_px3", "_pxhd"],
        "status": [403],
        "bypass_strategies": [
            "captcha_bypass", "header_injection_variants",
            "random_path_suffix", "accept_header_rotation",
        ],
    },
    "datadome": {
        "headers": [("x-datadome", r".+"), ("x-dd-b", r".+")],
        "body": [r"geo\.captcha-delivery\.com", r"DataDome"],
        "cookies": ["datadome"],
        "status": [403],
        "bypass_strategies": [
            "captcha_bypass", "accept_header_rotation",
            "referrer_spoofing", "random_path_suffix",
        ],
    },
    "distil": {
        "headers": [("x-distil-cs", r".+")],
        "body": [r"distilnetworks", r"distil\.us"],
        "cookies": ["D_UID"],
        "status": [403, 429],
        "bypass_strategies": [
            "captcha_bypass", "accept_header_rotation", "referrer_spoofing",
        ],
    },
    "zenedge": {
        "headers": [("server", r"ZENEDGE")],
        "body": [r"zenedge"],
        "cookies": ["ZNEDGE"],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "xff_internal_cidr",
        ],
    },
    "aliyun": {
        "headers": [],
        "body": [r"errors\.aliyun\.com", r"Sorry, your request has been blocked"],
        "cookies": ["aliyungf_tc"],
        "status": [405, 403],
        "bypass_strategies": [
            "unicode_normalization", "overlong_utf8", "double_url_encoding",
            "param_fragmentation",
        ],
    },
    "tencent_cloud": {
        "headers": [("server", r"NWS_")],
        "body": [r"waf\.tencent", r"拦截"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "param_fragmentation",
        ],
    },
    "baidu_yunjiasu": {
        "headers": [("server", r"Yunjiasu")],
        "body": [r"yunjiasu", r"百度云加速"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "xff_internal_cidr",
        ],
    },
    "naxsi": {
        "headers": [("x-data-origin", r"naxsi")],
        "body": [r"blocked by naxsi", r"NAXSI"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "overlong_utf8", "double_url_encoding",
            "encoding_chain",
        ],
    },
    "webknight": {
        "headers": [("server", r"WebKnight")],
        "body": [r"AQTRONIX WebKnight", r"WebKnight Application Firewall"],
        "cookies": [],
        "status": [999, 403],
        "bypass_strategies": [
            "case_sensitivity_bypass", "double_url_encoding",
            "chunked_encoding", "unicode_normalization",
        ],
    },
    "qihoo_360": {
        "headers": [("x-powered-by-360wzb", r".+"), ("server", r"360wzws")],
        "body": [r"wangzhan\.360\.cn", r"qh360_session_id"],
        "cookies": ["qh360_session"],
        "status": [493, 403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "param_fragmentation",
        ],
    },
    "safedog": {
        "headers": [("server", r"Safedog"), ("x-powered-by", r"WAF/\d")],
        "body": [r"safedog", r"防火墙"],
        "cookies": ["safedog-flow-item"],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "overlong_utf8", "double_url_encoding",
            "case_sensitivity_bypass",
        ],
    },
    "jiasule": {
        "headers": [("server", r"jiasule-WAF")],
        "body": [r"notice-jiasule", r"\bjiasule\b"],
        "cookies": ["jsluid"],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "xff_internal_cidr",
        ],
    },
    "yunsuo": {
        "headers": [("server", r"\byunsuo\b")],
        "body": [r"\byunsuo\b"],
        "cookies": ["yunsuo_session"],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "param_fragmentation",
        ],
    },
    "nsfocus": {
        "headers": [("server", r"NSFocus")],
        "body": [r"NSFocus"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "chunked_encoding",
        ],
    },
    "sophos_utm": {
        "headers": [],
        "body": [r"Powered by UTM", r"Sophos"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "unicode_normalization", "double_url_encoding",
        ],
    },
    "comodo": {
        "headers": [("server", r"Protected by COMODO")],
        "body": [r"COMODO WAF", r"Protected by COMODO WAF"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "case_sensitivity_bypass",
        ],
    },
    "airlock": {
        "headers": [],
        "body": [r"The server detected a syntactically incorrect request"],
        "cookies": ["al_sess", "al_lb"],
        "status": [403],
        "bypass_strategies": [
            "chunked_encoding", "unicode_normalization", "newline_injection",
        ],
    },
    "greywizard": {
        "headers": [("server", r"greywizard")],
        "body": [r"Grey Wizard", r"greywizard"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "random_path_suffix",
        ],
    },
    "edgecast": {
        "headers": [("server", r"\b(ECS|ECAcc|ECD)\b")],
        "body": [r"edgecast", r"Edgecast"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "content_type_mismatch", "double_url_encoding", "random_path_suffix",
        ],
    },
    "anquanbao": {
        "headers": [("x-powered-by-anquanbao", r".+")],
        "body": [r"aqb_cc", r"anquanbao"],
        "cookies": [],
        "status": [405, 403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "param_fragmentation",
        ],
    },
    "bekchy": {
        "headers": [],
        "body": [r"Bekchy - Access Denied", r"\bBekchy\b"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "case_sensitivity_bypass",
        ],
    },
    "bluedon": {
        "headers": [("server", r"BDWAF")],
        "body": [r"BDWAF", r"Bluedon"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "double_url_encoding", "chunked_encoding",
        ],
    },
    "openresty_lua_waf": {
        "headers": [],
        "body": [r"lua-resty-waf", r"Sorry, you have been blocked"],
        "cookies": [],
        "status": [403],
        "bypass_strategies": [
            "unicode_normalization", "overlong_utf8", "encoding_chain",
        ],
    },
}

# Malicious probe payload — triggers most WAFs
_PROBE_PAYLOAD = "?id=1'+OR+1=1--&cmd=cat+/etc/passwd&path=../../../../etc/passwd&<script>alert(1)</script>"


def _probe_url(url: str) -> str:
    """Yoklama URL'si. Hedefte zaten sorgu varsa '&' ile eklenir (eskiden
    ``/p?a=1?id=…`` bozuk adresi üretiliyordu); parça (#…) atılır."""
    base = url.split("#", 1)[0]
    if "?" in base:
        return base + "&" + _PROBE_PAYLOAD[1:]
    return base.rstrip("/") + _PROBE_PAYLOAD


@dataclass
class WAFProfile:
    vendor: str = "unknown"
    confidence: float = 0.0
    bypass_strategies: List[str] = field(default_factory=list)

    @property
    def detected(self) -> bool:
        return self.confidence >= 0.3


class WAFDetector:
    """
    Detects WAF presence by sending a known-malicious probe request
    and scoring the response against vendor signature databases.
    """

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    def detect(self, url: str, session=None) -> WAFProfile:
        """
        Send probe and analyze response.
        Returns WAFProfile with detected vendor and confidence.
        """
        probe_url = _probe_url(url)
        headers, body, status, cookies = self._send_probe(probe_url, session)

        best_vendor = "unknown"
        best_score = 0.0
        best_strategies: List[str] = []

        for vendor, sig in _WAF_SIGNATURES.items():
            score = self._score_vendor(sig, headers, body, status, cookies)
            if score > best_score:
                best_score = score
                best_vendor = vendor
                best_strategies = sig.get("bypass_strategies", [])

        if best_score < 0.25:
            # Generic WAF detection: kötü niyetli yoklama engellendi AMA temiz istek
            # engellenmedi. Temiz istek de aynı kodu alıyorsa (her şeye 403 veren S3
            # kovası, bakımdaki 503 sitesi) bu WAF değil sitenin kendisidir — eskiden
            # karşılaştırma yoktu → "generic WAF" yanlış algılanıyordu. Temiz istek
            # ölçülemezse (0) eski davranış korunur.
            clean_status = 0
            if status in (403, 406, 429, 503) and body:
                clean_status = self._send_probe(url.split("#", 1)[0], session)[2]
            if status in (403, 406, 429, 503) and body and clean_status != status:
                best_vendor = "generic"
                best_score = 0.30
                best_strategies = ["chunked_encoding", "unicode_normalization",
                                   "xff_internal_cidr", "double_url_encoding"]

        profile = WAFProfile(
            vendor=best_vendor,
            confidence=round(min(best_score, 1.0), 2),
            bypass_strategies=best_strategies,
        )
        if not profile.detected:
            # Eşik altı skor (ör. yalnız 403 durum kodu = 0.1) satıcı ADI taşımamalı:
            # rapora "vendor: cloudflare, detected: false" yazılıyordu.
            profile.vendor, profile.bypass_strategies = "unknown", []
        if profile.detected:
            _logger.info(f"[WAFDetector] Detected: {best_vendor} (confidence={profile.confidence:.0%})")
        else:
            _logger.debug("[WAFDetector] No WAF detected")
        return profile

    def _send_probe(self, url: str, session) -> Tuple[Dict, str, int, Dict]:
        """Send probe request and return (headers, body, status, cookies)."""
        headers: Dict = {}
        body = ""
        status = 0
        cookies: Dict = {}

        try:
            if session:
                resp = session.get(url, timeout=self.timeout, allow_redirects=True)
            else:
                import requests as _req
                resp = _req.get(url, timeout=self.timeout, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (compatible; WebSecure/3.0)"})
            headers = dict(resp.headers)
            body = resp.text[:4096]
            status = resp.status_code
            cookies = dict(resp.cookies)
        except Exception as e:
            _logger.debug(f"[WAFDetector] Probe failed: {e}")

        return headers, body, status, cookies

    def _score_vendor(self, sig: Dict, headers: Dict, body: str,
                      status: int, cookies: Dict) -> float:
        score = 0.0
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}

        # Header name presence ("x-rb-" gibi '-' ile biten ad = önek: o önekle başlayan
        # herhangi bir başlık; eskiden tam ad aranıyordu → hiç eşleşmiyordu)
        for h_name, h_pattern in sig.get("headers", []):
            name = h_name.lower()
            if name.endswith("-"):
                vals = [v for k, v in headers_lower.items() if k.startswith(name)]
            else:
                vals = [headers_lower.get(name, "")]
            if any(v and re.search(h_pattern, v, re.I) for v in vals):
                score += 0.35

        # Body patterns
        for bp in sig.get("body", []):
            if re.search(bp, body, re.I | re.S):
                score += 0.25

        # Cookie presence
        for c_name in sig.get("cookies", []):
            for ck in cookies:
                if re.search(c_name, ck, re.I):
                    score += 0.2
                    break

        # Status code match
        if status in sig.get("status", []):
            score += 0.1

        return score
