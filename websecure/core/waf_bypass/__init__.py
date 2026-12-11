"""WAF tespit ve atlatma paketi.

O3 (2026-12) ile tek 3.3K satırlık waf_bypass.py alt modüllere bölündü; bu dosya
yalnız dış API'yi yeniden dışa aktarır. _strategies MUTLAKA yüklenir: _s_* stratejileri
@BypassStrategyEngine.register ile import anında kaydolur. Alt modüller:

  _headers     Başlık/yol yardımcıları: rastgele User-Agent/IP, spoof başlıkları, junk başlık, yol kodlamaları.
  _adapter     WAFBypassAdapter (requests HTTPAdapter: bayrak-güdümlü evasion) ve WAFBypassSession.
  _strategies  BypassStrategyEngine kayıt defteri + @register ile kayıtlı _s_* stratejileri, build_bypass_session.
  _cffi        curl_cffi tarayıcı TLS/JA3 taklidi: profil haritası, CffiResponse, CurlCffiDriver, make_cffi_driver.
  _proxy       Residential proxy havuzu: sağlayıcı URL kurucuları, ProxyEntry, sticky oturum, ResidentialProxyPool.
  _egress      Tor kontrolü (kimlik yenileme/oto-rotasyon) ve EgressManager; süreç-geneli tekiller burada.
  _detector    WAF imza veritabanı ve WAFDetector (pasif+aktif parmak izi), WAFProfile.
  _learning    Öğrenen bypass: WAFBypassMLScorer (epsilon-greedy), strateji sınıflandırma, AdaptiveMutationEngine.
  _evasion     Gelişmiş evasion: HTTP/2 multiplexing, WAFFingerprint, WAFBypassLibrary, AdaptiveWAFBypass.
  _scanner     WAFBypassScanner (plan fazı waf_bypass_validate) ve run() giriş noktası.
"""
from __future__ import annotations

from websecure.core.waf_bypass._headers import (
    logger,
    get_random_user_agent,
    generate_random_ip,
    get_spoof_headers,
)
from websecure.core.waf_bypass._adapter import (
    WAFBypassAdapter,
    WAFBypassSession,
)
from websecure.core.waf_bypass._strategies import (
    BypassStrategyEngine,
    build_bypass_session,
)
from websecure.core.waf_bypass._cffi import (
    _CURL_CFFI_AVAILABLE,
    CFFI_PROFILE_MAP,
    DEFAULT_PROFILE,
    CffiResponse,
    CurlCffiDriver,
    make_cffi_driver,
)
from websecure.core.waf_bypass._proxy import (
    DEFAULT_FAILURE_THRESHOLD,
    HEALTH_CHECK_TIMEOUT,
    HEALTH_CHECK_URL,
    build_brightdata_url,
    build_oxylabs_url,
    build_smartproxy_url,
    build_iproyal_url,
    build_proxy_url,
    ProxyEntry,
    ResidentialProxyPool,
)
from websecure.core.waf_bypass._egress import (
    TorController,
    setup_tor_control,
    tor_control_port_for,
    rotate_tor_identity,
    EgressManager,
    init_egress_manager,
    get_egress_manager,
    get_tor_proxy,
)
from websecure.core.waf_bypass._detector import (
    WAFProfile,
    WAFDetector,
)
from websecure.core.waf_bypass._learning import (
    WAFBypassMLScorer,
    get_global_scorer,
    WAF_BLOCK_STATUS,
    classify_bypass_strategy,
    AdaptiveMutationEngine,
)
from websecure.core.waf_bypass._evasion import (
    HTTP2MultiplexingEvasion,
    WAFFingerprint,
    WAFBypassLibrary,
    AdaptiveWAFBypass,
)
from websecure.core.waf_bypass._scanner import (
    WAFBypassScanner,
    run,
)

__all__ = [
    'logger',
    'get_random_user_agent',
    'generate_random_ip',
    'get_spoof_headers',
    'WAFBypassAdapter',
    'WAFBypassSession',
    'BypassStrategyEngine',
    'build_bypass_session',
    '_CURL_CFFI_AVAILABLE',
    'CFFI_PROFILE_MAP',
    'DEFAULT_PROFILE',
    'CffiResponse',
    'CurlCffiDriver',
    'make_cffi_driver',
    'DEFAULT_FAILURE_THRESHOLD',
    'HEALTH_CHECK_TIMEOUT',
    'HEALTH_CHECK_URL',
    'build_brightdata_url',
    'build_oxylabs_url',
    'build_smartproxy_url',
    'build_iproyal_url',
    'build_proxy_url',
    'ProxyEntry',
    'ResidentialProxyPool',
    'TorController',
    'setup_tor_control',
    'tor_control_port_for',
    'rotate_tor_identity',
    'EgressManager',
    'init_egress_manager',
    'get_egress_manager',
    'get_tor_proxy',
    'WAFProfile',
    'WAFDetector',
    'WAFBypassMLScorer',
    'get_global_scorer',
    'WAF_BLOCK_STATUS',
    'classify_bypass_strategy',
    'AdaptiveMutationEngine',
    'HTTP2MultiplexingEvasion',
    'WAFFingerprint',
    'WAFBypassLibrary',
    'AdaptiveWAFBypass',
    'WAFBypassScanner',
    'run',
]
