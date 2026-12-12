# Facade for backward compatibility — explicit imports replace wildcard exports

# --- net.py ---
from .net import (
    silence_insecure_request_warnings,
    allowed_http_methods,
    build_raw_http_request,
    build_response_head,
    normalize_url,
    canonicalize_url,
    same_origin,
    same_site,
    registrable_domain,
    is_public_dns_name,
    is_junk_url,
    is_streaming_endpoint,
    is_static_asset,
    strip_inert_params,
    validate_url,
)

# --- helpers.py ---
from .helpers import (
    random_string,
    strip_reflections,
)

# redact_sensitive — canonical implementation lives in core.redaction
from ..redaction import redact_sensitive

# --- system.py ---
from .system import (
    setup_logging,
    setup_webdriver,
    quit_driver,
    reap_drivers,
    current_identity,
    effective_proxy,
    _ws_import_any,
    _ws_maybe_import_any,
)

# --- config.py ---
from .config import (
    load_config,
    get_logging_prefs,
    apply_active_profile,
)

# --- wordlists.py ---
from .wordlists import (
    collect_all_wordlists,
    get_tech_extensions,
)

# Façade'in dışa açtığı public API — re-export'ları açıkça beyan eder
# (pyflakes "unused import" yanılgısını önler, public yüzeyi belgeler).
__all__ = [
    # net
    "silence_insecure_request_warnings", "allowed_http_methods", "build_raw_http_request",
    "build_response_head", "normalize_url",
    "canonicalize_url", "same_origin", "same_site", "registrable_domain", "is_public_dns_name", "is_junk_url",
    "is_streaming_endpoint", "is_static_asset", "strip_inert_params",
    "validate_url",
    # helpers
    "random_string", "strip_reflections",
    # redaction
    "redact_sensitive",
    # system
    "setup_logging", "setup_webdriver", "quit_driver", "reap_drivers", "current_identity", "effective_proxy", "_ws_import_any", "_ws_maybe_import_any",
    # config
    "load_config",
    "get_logging_prefs", "apply_active_profile",
    # wordlists
    "collect_all_wordlists", "get_tech_extensions",
]
