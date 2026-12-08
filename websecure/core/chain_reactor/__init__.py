"""Chain Reactor v3.0 — Otomatik Exploit Zinciri Motoru.

Bulgulardan bagimlilik grafi kurar, zincir kurallari (2/3/4-hop, cok-adimli DFS,
YAML playbook) ile zincir HIPOTEZLERI uretir; ChainExploitRunner bunlari gercek
somuruyle dogrular. Hipotezler bulgu degildir (chain_detection = bilgi); yalniz
kanitli chain_exploitation sonucu bulgu kovasina girer.

O3 (2026-12) ile tek 2.7K satirlik chain_reactor.py alt modullere bolundu; bu dosya
yalniz dis API'yi yeniden disa aktarir. Alt moduller:

  _model       Veri modeli: ChainNode/ChainEdge/ChainPath/ChainFinding, ExploitGraph (DAG), CVSSChainCalculator, ortak yardimcilar (_keywords_in_raw, _cvss_to_severity) ve paket logger'i.
  _rules       Zincir tespit kurallari: ChainRule (ABC, Strateji deseni) ve 10 somut 2/3/4-hop kural.
  _playbook    YAML playbook zincirleri: PlaybookChainRule ve PlaybookLoader (config/playbooks, ~/.websecure/playbooks, WEBSECURE_PLAYBOOK_DIR).
  _engine      Tespit motoru: ExploitGraphBuilder (bulgu -> graf), MultiHopDetector (DFS cok-adimli yol), ChainReactor (orkestrator), _chain_finding_to_dict.
  _runner      ChainExploitRunner: tespit edilen zincirleri GERCEK somuruyle dogrular (kanitli chain_exploitation sonucu).
  _phase       Faz giris noktasi: phase_chain_reactor (hipotezler chain_detection, kanitli somuru chain_exploitation kovasina).
"""
from __future__ import annotations

from websecure.core.chain_reactor._model import (
    ChainNode,
    ChainEdge,
    ChainPath,
    ChainFinding,
    ExploitGraph,
    CVSSChainCalculator,
)
from websecure.core.chain_reactor._rules import (
    ChainRule,
    XSSCSRFATOChain,
    InfoDisclosureIDORChain,
    SSRFCloudCompromiseChain,
    OpenRedirectXSSPhishingChain,
    UploadLFIRCEChain,
    LFILogPoisoningRCEChain,
    XSSCSRFPrivEscChain,
    SSRFLateralMovementChain,
    SQLiCredDumpATOChain,
    SQLiAdminFileWriteRCEChain,
)
from websecure.core.chain_reactor._playbook import (
    PlaybookChainRule,
    PlaybookLoader,
)
from websecure.core.chain_reactor._engine import (
    ExploitGraphBuilder,
    MultiHopDetector,
    ChainReactor,
    _chain_finding_to_dict,
)
from websecure.core.chain_reactor._runner import (
    ChainExploitRunner,
)
from websecure.core.chain_reactor._phase import (
    phase_chain_reactor,
)

__all__ = [
    'ChainNode',
    'ChainEdge',
    'ChainPath',
    'ChainFinding',
    'ExploitGraph',
    'CVSSChainCalculator',
    'ChainRule',
    'XSSCSRFATOChain',
    'InfoDisclosureIDORChain',
    'SSRFCloudCompromiseChain',
    'OpenRedirectXSSPhishingChain',
    'UploadLFIRCEChain',
    'LFILogPoisoningRCEChain',
    'XSSCSRFPrivEscChain',
    'SSRFLateralMovementChain',
    'SQLiCredDumpATOChain',
    'SQLiAdminFileWriteRCEChain',
    'PlaybookChainRule',
    'PlaybookLoader',
    'ExploitGraphBuilder',
    'MultiHopDetector',
    'ChainReactor',
    '_chain_finding_to_dict',
    'ChainExploitRunner',
    'phase_chain_reactor',
]
