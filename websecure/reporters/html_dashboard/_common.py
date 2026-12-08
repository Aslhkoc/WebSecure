"""Ortak yardimcilar: HTML kacisi, severity normalizasyonu, buyuk detay kirpma, paket logger'i.

websecure.reporters.html_dashboard paketinin parçası (O3 bölme; çıktı HTML'i değişmedi)."""
from __future__ import annotations

import logging


_logger = logging.getLogger("websecure.reporters.html_dashboard")


def _escape(s):
    if s is None:
        return ""
    return (str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;"))


# ---------------------------------------------------------------------------
# Helper: cap large string values inside finding detail dicts.
# Without this, a single finding with a full 50 KB HTTP response body inflates
# the embedded JS literal to several MB and causes browser parse failures.
# ---------------------------------------------------------------------------
# Severity normalizer: input is always lowercased before lookup
_HTML_SEV_NORM: dict = {
    "critical": "Critical",
    "high":     "High",
    "medium":   "Medium",
    "low":      "Low",
}


_LARGE_DETAIL_KEYS = {
    "response", "raw_response", "body", "html", "content",
    "page_source", "source", "html_content", "page", "text",
    "raw_body", "response_body", "res_body",
    "request_body", "payloads",
}


def _cap_detail(d, max_str: int = 1500, max_large: int = 400):
    """Return a copy of dict *d* with overly-long strings trimmed."""
    if not isinstance(d, dict):
        return d
    out: dict = {}
    for k, v in d.items():
        cap = max_large if k.lower() in _LARGE_DETAIL_KEYS else max_str
        if isinstance(v, str):
            out[k] = v[:cap] + f"…[+{len(v)-cap}]" if len(v) > cap else v
        elif isinstance(v, dict):
            out[k] = _cap_detail(v, max_str, max_large)
        elif isinstance(v, list):
            capped = []
            for item in v[:50]:
                if isinstance(item, dict):
                    capped.append(_cap_detail(item, max_str, max_large))
                elif isinstance(item, str) and len(item) > max_str:
                    capped.append(item[:max_str] + "…")
                else:
                    capped.append(item)
            out[k] = capped
        else:
            out[k] = v
    return out
