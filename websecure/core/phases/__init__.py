"""WebSecure faz orkestrasyonu paketi.

O3 (2026-12) ile tek 7.3K satırlık modül alt modüllere bölündü; bu dosya yalnız
dış API'yi yeniden dışa aktarır. Alt modüller (bağımlılık sırası):

  _procs      Alt-süreç (nmap/ffuf/sqlmap…) kaydı, faz-farkında sonlandırma ve SIGINT/iptal.
  _common     Ortak yardımcılar: logger, sınır istisnaları, config okuma, sonuç birleştirme (endpoints/forms_meta).
  _policy     Zamanlama politikası: faz timeout/öncelik tabloları, watchdog son anı, _safe faz sarmalayıcı, Phase.
  _recon      Recon fazları: teknoloji tespiti, WAF tespiti, port tarama (nmap + Python fallback), genişletilmiş keşif.
  _seeding    Parametreli endpoint tohumlama (teknoloji şablonları) ve saldırı-yüzeyi önceliklendirme/dedup.
  _tools      Dış araç fazları: sqlmap, yerel sqli/xss, ffuf/feroxbuster, polyglot, nuclei, JS analizi.
  _discovery  Keşif runner'ları: katana, browser crawler/enjeksiyon, HTTP crawler orkestratörü, subdomain.
  _offensive  Saldırı runner'ları: her tarayıcının plan fazı sargısı (ctx → scanner.run/scan).
  _finalize   Sonlandırma fazları: raporlama/entegrasyon, OAST doğrulama, fuzz+param, yetki matrisi, yarış koşulları.
  _plan       Plan kurma ve koşturma: _offensive_phases, build_plan, run_plan_if_needed ve run() giriş noktası.

ScanContext/ScanMode → _context, HProfile politikası → _hprofile.
"""
from __future__ import annotations

from websecure.core.phases._procs import (
    _SCAN_CANCEL,
    register_child_proc,
    unregister_child_proc,
    kill_phase_children,
    _install_sigint_handler,
)
from websecure.core.phases._policy import (
    Phase,
    is_blocked,
    flush,
)
from websecure.core.phases._recon import (
    phase_waf_detect,
    phase_discovery,
    run_portscan,
    run_discovery_extended,
)
from websecure.core.phases._tools import (
    run_sqlmap_scan,
    run_sqli_scan,
    run_xss_scan,
    _is_real_header_bypass,
    run_ffuf_scan,
    run_feroxbuster_scan,
    run_polyglot_probe,
    run_nuclei_scan,
    run_js_analysis,
)
from websecure.core.phases._discovery import (
    _runner_browser_crawler,
)
from websecure.core.phases._finalize import (
    run_reporting_and_integration,
    run_oast_verification,
    run_fuzz_and_param_discovery,
    run_authorization_matrix,
    run_business_logic_races,
)
from websecure.core.phases._plan import (
    build_plan,
    run_plan_if_needed,
    run,
)

__all__ = [
    '_SCAN_CANCEL',
    'register_child_proc',
    'unregister_child_proc',
    'kill_phase_children',
    '_install_sigint_handler',
    'Phase',
    'is_blocked',
    'flush',
    'phase_waf_detect',
    'phase_discovery',
    'run_portscan',
    'run_discovery_extended',
    'run_sqlmap_scan',
    'run_sqli_scan',
    'run_xss_scan',
    '_is_real_header_bypass',
    'run_ffuf_scan',
    'run_feroxbuster_scan',
    'run_polyglot_probe',
    'run_nuclei_scan',
    'run_js_analysis',
    '_runner_browser_crawler',
    'run_reporting_and_integration',
    'run_oast_verification',
    'run_fuzz_and_param_discovery',
    'run_authorization_matrix',
    'run_business_logic_races',
    'build_plan',
    'run_plan_if_needed',
    'run',
]
