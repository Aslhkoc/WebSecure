"""
WebSecure Analysis Framework
Sektör lideri web güvenlik tarama motoru.
"""
from __future__ import annotations
import logging

# SÜRÜMÜN TEK KAYNAĞI (O7): CLI --version, API /health, SARIF tool.version buradan okur.
# PEP 440 biçimi; git etiketi "v" + bu değer olmalı (CHANGELOG.md başlığıyla aynı).
__version__ = "21.0.0rc1"

# ---------------------------------------------------------------------------
# Temel bileşenler
# ---------------------------------------------------------------------------
from websecure.core.utils import setup_logging
from websecure.scanners.base import BaseScanner

# ---------------------------------------------------------------------------
# Exception hiyerarşisi — public API
# ---------------------------------------------------------------------------
from websecure.core.exceptions import (
    WebSecureError,
    NetworkError,
    ConnectionRefusedError,
    RequestTimeoutError,
    SSLHandshakeError,
    wrap_requests_error,
)

# ---------------------------------------------------------------------------
# Step 20 — Kalıcılık, Analitik, Mimari (lazy / graceful degradation)
# ---------------------------------------------------------------------------
try:
    from websecure.db import get_db, Database
    from websecure.db import (
        Scan, Finding, Tenant, ScoreRecord,
        ScanRepository, FindingRepository, TenantRepository,
        FPRuleRepository, ScoreRepository,
    )
    _HAS_DB = True
except Exception as _swallowed:
    logging.getLogger(__name__).debug("%s yutuldu: %r", "__init__.<module>", _swallowed)
    _HAS_DB = False

try:
    from websecure.core.fp_learner import get_fp_learner, FPLearner, FPRule
    _HAS_FP = True
except Exception as _swallowed:
    logging.getLogger(__name__).debug("%s yutuldu: %r", "__init__.<module>", _swallowed)
    _HAS_FP = False

try:
    from websecure.core.score_tracker import get_score_tracker, ScoreTracker, ScoreCalculator
    _HAS_SCORE = True
except Exception as _swallowed:
    logging.getLogger(__name__).debug("%s yutuldu: %r", "__init__.<module>", _swallowed)
    _HAS_SCORE = False

try:
    from websecure.core.correlation_engine import get_correlation_engine, CorrelationEngine
    _HAS_CORR = True
except Exception as _swallowed:
    logging.getLogger(__name__).debug("%s yutuldu: %r", "__init__.<module>", _swallowed)
    _HAS_CORR = False

try:
    from websecure.core.plugin_marketplace import get_marketplace, PluginMarketplace, BasePlugin
    _HAS_MARKETPLACE = True
except Exception as _swallowed:
    logging.getLogger(__name__).debug("%s yutuldu: %r", "__init__.<module>", _swallowed)
    _HAS_MARKETPLACE = False

try:
    from websecure.api import APIServer
    _HAS_API = True
except Exception as _swallowed:
    logging.getLogger(__name__).debug("%s yutuldu: %r", "__init__.<module>", _swallowed)
    _HAS_API = False

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "__version__",
    "setup_logging",
    "BaseScanner",
    # Exceptions
    "WebSecureError",
    "NetworkError", "ConnectionRefusedError", "RequestTimeoutError", "SSLHandshakeError",
    "wrap_requests_error",
    # DB
    "get_db", "Database",
    "Scan", "Finding", "Tenant", "ScoreRecord",
    "ScanRepository", "FindingRepository", "TenantRepository",
    "FPRuleRepository", "ScoreRepository",
    # Analytics
    "get_fp_learner", "FPLearner", "FPRule",
    "get_score_tracker", "ScoreTracker", "ScoreCalculator",
    "get_correlation_engine", "CorrelationEngine",
    # Plugin
    "get_marketplace", "PluginMarketplace", "BasePlugin",
    # API
    "APIServer",
]
