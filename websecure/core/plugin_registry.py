"""
websecure.core.plugin_registry
--------------------------------
Plugin discovery and registration system.
Built-in scanners register here; third-party scanners can also register
via Python entry points (group: 'websecure.scanners').
"""
from __future__ import annotations
import importlib
import importlib.util
import logging
import threading
from typing import Dict, List, Optional

_logger = logging.getLogger(__name__)


class PluginRegistry:
    """
    Central registry for scanner plugins.
    Maps scanner name -> class.
    """

    def __init__(self):
        self._registry: Dict[str, type] = {}
        self._phase_map: Dict[str, List[str]] = {}  # phase -> [scanner names]

    def register(self, cls: type, phase: str = "offensive") -> None:
        """Register a scanner class."""
        name = getattr(cls, "name", cls.__name__.lower())
        self._registry[name] = cls
        self._phase_map.setdefault(phase, [])
        if name not in self._phase_map[phase]:
            self._phase_map[phase].append(name)
        _logger.debug(f"[PluginRegistry] Registered: {name} -> {cls.__name__} (phase={phase})")

    def get(self, name: str) -> Optional[type]:
        return self._registry.get(name)

    def list_all(self) -> List[str]:
        return list(self._registry.keys())


    def discover_entry_points(self) -> int:
        """Discover and load scanners registered via Python entry points."""
        loaded = 0
        try:
            import importlib.metadata as _meta
            eps = _meta.entry_points(group="websecure.scanners")
            for ep in eps:
                try:
                    cls = ep.load()
                    phase = getattr(cls, "phase", "offensive")
                    self.register(cls, phase=phase)
                    loaded += 1
                    _logger.info(f"[PluginRegistry] Loaded entry-point plugin: {ep.name}")
                except Exception as e:
                    _logger.warning(f"[PluginRegistry] Failed to load entry point '{ep.name}': {e}")
        except Exception as e:
            _logger.debug(f"[PluginRegistry] Entry point discovery error: {e}")
        return loaded


    def register_builtins(self) -> None:
        """Register all built-in scanners."""
        _BUILTIN_SCANNERS = [
            # (module_path, class_name, phase)
            ("websecure.scanners.xss",              "XSSScanner",           "offensive"),
            ("websecure.scanners.sqli",             "SQLInjectionScanner",  "offensive"),
            ("websecure.scanners.nosqli",           None,                   "offensive"),
            ("websecure.scanners.ssti",             "SSTIScanner",          "offensive"),
            ("websecure.scanners.idor",             "IDORScanner",          "offensive"),
            ("websecure.scanners.ssrf_xxe",         "SSRFScanner",          "offensive"),
            ("websecure.scanners.csrf",             "CSRFScanner",          "offensive"),
            ("websecure.scanners.jwt",              "JWTScanner",           "offensive"),
            ("websecure.scanners.graphql",          "GraphQLScanner",       "offensive"),
            ("websecure.scanners.file_upload",      None,                   "offensive"),
            ("websecure.scanners.mass_assignment",  None,                   "offensive"),
            ("websecure.scanners.request_smuggling", None,                  "offensive"),
            ("websecure.scanners.ws_fuzz",          "WebSocketFuzzer",      "offensive"),
            ("websecure.scanners.session_scanner",   "SessionScanner",       "offensive"),
            # auth_matrix.py merged into auth_scanners.py — correct module path:
            ("websecure.scanners.auth_scanners",    "AuthMatrixScanner",    "offensive"),
            ("websecure.scanners.dom_xss",          "DOMXSSScanner",        "browser"),
            ("websecure.scanners.passive_recon",    None,                   "discovery"),
            ("websecure.scanners.tls",              None,                   "tls"),
            ("websecure.scanners.infrastructure",   None,                   "sec_headers"),
            ("websecure.scanners.js_analyzer",      "JSAnalyzer",           "offensive"),
            ("websecure.scanners.prototype_pollution", None,                 "offensive"),
            ("websecure.scanners.crlf_injection",   None,                   "offensive"),
            ("websecure.scanners.race_condition",    None,                   "offensive"),
            ("websecure.scanners.clickjacking",     "ClickjackingScanner",  "offensive"),
            ("websecure.scanners.param_pollution",  "ParamPollutionScanner","offensive"),
            ("websecure.scanners.bypass_403",       "FourOhThreeScanner",   "offensive"),
            ("websecure.scanners.business_logic",   "BusinessLogicScanner", "offensive"),
            # Previously unwired scanners — now fully registered:
            ("websecure.scanners.open_redirect",    "OpenRedirectScanner",  "offensive"),
            ("websecure.scanners.lfi",              "LFIScanner",           "offensive"),
            ("websecure.scanners.cmdi",             "CmdiScanner",          "offensive"),
            ("websecure.scanners.cors",             "CORSScanner",          "offensive"),
            ("websecure.scanners.subdomain_takeover","SubdomainTakeoverScanner","offensive"),
            ("websecure.scanners.headers",          None,                   "sec_headers"),
            # WAF detection + bypass engine (Faz D):
            ("websecure.core.waf_bypass",           "WAFBypassScanner",     "offensive"),
        ]

        for module_path, class_name, phase in _BUILTIN_SCANNERS:
            try:
                mod = importlib.import_module(module_path)
                if class_name:
                    cls = getattr(mod, class_name, None)
                    if cls:
                        self.register(cls, phase=phase)
                else:
                    # Register the module's 'run' function as a pseudo-plugin
                    run_fn = getattr(mod, "run", None)
                    if not run_fn:
                        _logger.debug(
                            "[PluginRegistry] No class_name and no run() in %s — skipped",
                            module_path,
                        )
                    if run_fn:
                        # Create a lightweight wrapper class
                        scanner_name = module_path.split(".")[-1]

                        class _FnPlugin:
                            name = scanner_name
                            phase_name = phase

                            def run(self, target, _run_fn=run_fn, **kwargs):
                                return _run_fn(target, **kwargs)

                        _FnPlugin.__name__ = f"{scanner_name}_plugin"
                        self.register(_FnPlugin, phase=phase)
            except ImportError:
                _logger.debug(f"[PluginRegistry] Optional scanner not available: {module_path}")
            except Exception as e:
                _logger.warning(f"[PluginRegistry] Failed to register {module_path}: {e}")


# Global singleton — protected by a lock so concurrent callers don't create duplicates.
_REGISTRY: Optional[PluginRegistry] = None
_REGISTRY_LOCK = threading.Lock()


def get_registry(auto_discover: bool = True) -> PluginRegistry:
    """Get the global plugin registry, initializing if needed (thread-safe)."""
    global _REGISTRY
    if _REGISTRY is not None:
        return _REGISTRY
    with _REGISTRY_LOCK:
        if _REGISTRY is None:
            _REGISTRY = PluginRegistry()
            if auto_discover:
                _REGISTRY.register_builtins()
                _REGISTRY.discover_entry_points()
    return _REGISTRY


def reset_registry() -> None:
    """Reset the global registry (mainly for testing)."""
    global _REGISTRY
    with _REGISTRY_LOCK:
        _REGISTRY = None


__all__ = [
    'PluginRegistry',
    'get_registry',
    'reset_registry',
]
