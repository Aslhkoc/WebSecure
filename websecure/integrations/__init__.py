"""
websecure.integrations
~~~~~~~~~~~~~~~~~~~~~~~
Harici araç entegrasyonları paketi.

Tüm entegrasyonlar `ToolIntegration` (base.py) soyut sınıfından türer.
Her araç bağımsız olarak import edilip doğrudan kullanılır (tarama fazları
`phases/__init__.py` içinde wrapper'ları doğrudan örnekler).

Hızlı Kullanım
--------------
```python
from websecure.integrations import NucleiWrapper

tool = NucleiWrapper()
if tool.is_available():
    result = tool.run("https://example.com")
    findings = [f.to_dict() for f in result.findings]
```

Araçlar (11 araç tam entegreli)
---------------------------------
- nuclei      : CVE, misconfiguration, exposure taraması
- ffuf        : Directory/endpoint/parametre fuzzing
- feroxbuster : Recursive directory brute-force
- nmap        : Port ve servis tespiti
- sqlmap      : SQL injection doğrulama
- amass       : Subdomain + ASN enumeration
- subfinder   : Pasif subdomain OSINT
- httpx       : HTTP/2 hızlı prob + tech detect
- katana      : JS-aware web crawler
- dalfox      : XSS doğrulama
- interactsh  : OAST/OOB callback server

SARIF
-----
```python
from websecure.integrations import merge_tool_results_to_sarif
merge_tool_results_to_sarif(results.values(), output_path="report.sarif.json")
```
"""
from __future__ import annotations

import logging

_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Base sınıflar (her zaman kullanılabilir)
# ---------------------------------------------------------------------------
from websecure.integrations.base import (
    ToolFinding,
    ToolIntegration,
    ToolResult,
    ToolSeverity,
    ToolStatus,
)

# ---------------------------------------------------------------------------
# SARIF normalizasyon
# ---------------------------------------------------------------------------
from websecure.integrations.sarif import (
    SARIFNormalizer,
    SARIFReport,
    findings_to_sarif,
    merge_tool_results_to_sarif,
)

# ---------------------------------------------------------------------------
# Araç entegrasyonları — lazy import hatalarını yakala
# ---------------------------------------------------------------------------

def _safe_import(module_path: str, names: list) -> dict:
    """Araç modülünü güvenli şekilde import et."""
    result = {}
    try:
        import importlib
        mod = importlib.import_module(module_path)
        for name in names:
            obj = getattr(mod, name, None)
            if obj:
                result[name] = obj
    except ImportError as exc:
        import logging
        logging.getLogger(__name__).debug(
            f"[integrations] {module_path} import atlandı: {exc!r}"
        )
    return result


# Nuclei
_nuclei = _safe_import("websecure.integrations.nuclei", [
    "NucleiWrapper", "run_nuclei_scan",
])
NucleiWrapper = _nuclei.get("NucleiWrapper")
run_nuclei_scan = _nuclei.get("run_nuclei_scan")
# FFUF + ParamDiscovery
_ffuf = _safe_import("websecure.integrations.ffuf", [
    "FFUFWrapper", "FeroxbusterWrapper",
    "ParamDiscoveryPipeline", "ParamDiscoveryResult",
])
FFUFWrapper = _ffuf.get("FFUFWrapper")
FeroxbusterWrapper = _ffuf.get("FeroxbusterWrapper")
ParamDiscoveryPipeline = _ffuf.get("ParamDiscoveryPipeline")
ParamDiscoveryResult = _ffuf.get("ParamDiscoveryResult")

# Nmap
_nmap = _safe_import("websecure.integrations.nmap", ["NmapWrapper"])
NmapWrapper = _nmap.get("NmapWrapper")

# SQLMap
_sqlmap = _safe_import("websecure.integrations.sqlmap", ["SQLMapWrapper"])
SQLMapWrapper = _sqlmap.get("SQLMapWrapper")

# Amass + Subfinder + Interactsh (recon + OAST)
_amass = _safe_import("websecure.integrations.amass", [
    "AmassWrapper", "SubfinderIntegration",
])
AmassWrapper = _amass.get("AmassWrapper")
SubfinderIntegration = _amass.get("SubfinderIntegration")
# httpx (YENİ)
_httpx = _safe_import("websecure.integrations.httpx_runner", [
    "HttpxWrapper", "ProbeResult",
])
HttpxWrapper = _httpx.get("HttpxWrapper")
ProbeResult = _httpx.get("ProbeResult")
# katana (YENİ)
_katana = _safe_import("websecure.integrations.katana", [
    "KatanaWrapper", "KatanaEndpoint",
])
KatanaWrapper = _katana.get("KatanaWrapper")
KatanaEndpoint = _katana.get("KatanaEndpoint")
# dalfox (YENİ)
_dalfox = _safe_import("websecure.integrations.dalfox", [
    "DalfoxWrapper", "DalfoxFinding",
])
DalfoxWrapper = _dalfox.get("DalfoxWrapper")
DalfoxFinding = _dalfox.get("DalfoxFinding")
# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    # Base
    "ToolIntegration",
    "ToolFinding",
    "ToolResult",
    "ToolSeverity",
    "ToolStatus",
    # SARIF
    "SARIFReport",
    "SARIFNormalizer",
    "findings_to_sarif",
    "merge_tool_results_to_sarif",
    # Araçlar
    "NucleiWrapper",
    "FFUFWrapper",
    "FeroxbusterWrapper",
    "NmapWrapper",
    "SQLMapWrapper",
    "AmassWrapper",
    "SubfinderIntegration",
    "HttpxWrapper",
    "KatanaWrapper",
    "DalfoxWrapper",
    # Kısayol fonksiyonlar
    "run_nuclei_scan",
    # ParamDiscovery
    "ParamDiscoveryPipeline",
    "ParamDiscoveryResult",
]
