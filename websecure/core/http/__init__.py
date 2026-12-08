"""WebSecure HTTP katmanı (tüm tarayıcıların istek yolu).

O3 (2026-12) ile tek 3K satırlık http.py alt modüllere bölündü; bu dosya yalnız dış
API'yi yeniden dışa aktarır. Yeniden bağlanan süreç durumu (güç bayrakları, RPS,
AIMD kapısı, CAPTCHA ara katmanı, get_http tekili) yazan fonksiyonlarıyla AYNI alt
modüldedir; dışarısı yalnız erişimci fonksiyonları kullanır. Alt modüller:

  _exchange    Temel katman: son istek/yanıt kaydı ve saldırı-denemesi telemetrisi, ACTIVE_PHASE, UnifiedResponse, TRANSIENT_RETRY_STATUSES, _to_float.
  _lifecycle   Tarama yaşam döngüsü: terk edilen faz (PhaseAbandoned), küresel kill-switch, TAM GÜÇ/Tor güç bayrakları ve istek-timeout tabanı, Tor/hedef-erişilemez izleme.
  _metrics     HTTP metrikleri: HTTP_METRICS, durum konumları, gecikme histogramı, trace id, oran-limit başlıkları, ALPN/taklit başlıkları.
  _policy      İstek politikası: kimlik havuzları, faz politikaları, RPS ve AIMD kabul kapısı, UA/client-hints, Retry-After ve geri çekilme.
  _smart       Merkez istek yolu: _smart_request ve SmartSession; CAPTCHA ara katmanı, erişim-blok sınıflandırma, HProfile köprüsü.
  _sessions    Oturum fabrikası: SoftTLS ön kontrolü + SoftTLSSession, hardened_session, instrument_requests_session.
  _curl        curl ikilisiyle istek geri dönüşü (tarayıcı-profil curl-impersonate eşlemesi).
  _builders    Yardımcı kurucular: verify_for_phase, note_http_response, RateLimiter, jitter, AntiBlockingHTTP, build_http_client/build_session.
  _client      Birleşik istemci: UnifiedResponse, RetryPolicy, ProxyPool, requests/httpx sürücüleri, HttpClient ve get_http tekili.
"""
from __future__ import annotations

from websecure.core.http._exchange import (
    is_open,
    ACTIVE_PHASE,
    get_last_exchange,
    record_attack_attempt,
    snapshot_attack_attempts,
    clear_attack_attempts,
    _to_float,
    UnifiedResponse,
    TRANSIENT_RETRY_STATUSES,
)
from websecure.core.http._lifecycle import (
    PhaseAbandoned,
    mark_phase_abandoned,
    clear_phase_abandoned,
    is_phase_abandoned,
    signal_scan_over,
    clear_scan_over,
    scan_is_over,
    set_power_flags,
    no_timeout_enabled,
    tor_active,
    _floor_request_timeout,
    reset_target_down_state,
    note_target_response,
    note_target_unreachable,
)
from websecure.core.http._metrics import (
    IDEMPOTENT_DEFAULT,
    HTTP_METRICS,
    HTTP_STATUS_LOCATIONS,
    note_status_location,
    HTTP_LAT_BUCKETS,
    HTTP_LATENCY_HIST,
    record_timing_ms,
    get_http_metrics,
    get_trace_id,
    record_status,
    note_http_response,
)
from websecure.core.http._policy import (
    configure_request_rate,
    set_active_phase,
    auth_phase,
    install_http_phase_policies,
    _respect_idempotent_first,
)
from websecure.core.http._smart import (
    SmartSession,
    install_captcha_config,
    classify_access_block,
    hpm_current_policy,
    hpm_record_status,
)
from websecure.core.http._sessions import (
    SoftTLSSession,
    hardened_session,
    instrument_requests_session,
)
from websecure.core.http._builders import (
    verify_for_phase,
    RateLimiter,
    jitter_delay,
    AntiBlockingHTTP,
    build_http_client,
    build_session,
)
from websecure.core.http._client import (
    RetryPolicy,
    ProxyPool,
    HttpClient,
    get_http,
)

__all__ = [
    'is_open',
    'ACTIVE_PHASE',
    'get_last_exchange',
    'record_attack_attempt',
    'snapshot_attack_attempts',
    'clear_attack_attempts',
    '_to_float',
    'UnifiedResponse',
    'TRANSIENT_RETRY_STATUSES',
    'PhaseAbandoned',
    'mark_phase_abandoned',
    'clear_phase_abandoned',
    'is_phase_abandoned',
    'signal_scan_over',
    'clear_scan_over',
    'scan_is_over',
    'set_power_flags',
    'no_timeout_enabled',
    'tor_active',
    '_floor_request_timeout',
    'reset_target_down_state',
    'note_target_response',
    'note_target_unreachable',
    'IDEMPOTENT_DEFAULT',
    'HTTP_METRICS',
    'HTTP_STATUS_LOCATIONS',
    'note_status_location',
    'HTTP_LAT_BUCKETS',
    'HTTP_LATENCY_HIST',
    'record_timing_ms',
    'get_http_metrics',
    'get_trace_id',
    'record_status',
    'note_http_response',
    'configure_request_rate',
    'set_active_phase',
    'auth_phase',
    'install_http_phase_policies',
    '_respect_idempotent_first',
    'SmartSession',
    'install_captcha_config',
    'classify_access_block',
    'hpm_current_policy',
    'hpm_record_status',
    'SoftTLSSession',
    'hardened_session',
    'instrument_requests_session',
    'verify_for_phase',
    'RateLimiter',
    'jitter_delay',
    'AntiBlockingHTTP',
    'build_http_client',
    'build_session',
    'RetryPolicy',
    'ProxyPool',
    'HttpClient',
    'get_http',
]
