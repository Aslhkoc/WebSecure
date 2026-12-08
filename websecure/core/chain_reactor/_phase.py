"""Faz giris noktasi: phase_chain_reactor (hipotezler chain_detection, kanitli somuru chain_exploitation kovasina).

websecure.core.chain_reactor paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

from typing import Any
from typing import Dict
from typing import List
from websecure.core.http import hardened_session as _hardened_session
from websecure.core.chain_reactor._model import (
    _logger,
)
from websecure.core.chain_reactor._engine import (
    ChainReactor,
    _chain_finding_to_dict,
)
from websecure.core.chain_reactor._runner import (
    ChainExploitRunner,
)


# -----------------------------------------------------------------------------
# phase_chain_reactor — Scan Phase Entry Point
# -----------------------------------------------------------------------------

def phase_chain_reactor(ctx: Dict[str, Any]) -> None:
    """
    Run chain detection + exploitation on all accumulated findings.

    Populates:
    - ctx["results"]["chain_detection"]    — ChainFinding summary list
    - ctx["results"]["chain_exploitation"] — ChainExploitRunner result list

    Called after the plan's offensive phases complete.

    Args:
        ctx: Shared scan context dict containing at minimum:
             - ctx["results"]: dict of bucket -> list-of-finding-dicts
             - ctx["session"]: optional requests.Session for exploitation
    """
    results = ctx.setdefault("results", {})

    # Collect all findings that look like real vulnerability reports
    all_findings: List[Dict[str, Any]] = []
    for key, val in results.items():
        if isinstance(val, list):
            for item in val:
                if isinstance(item, dict) and item.get("type") and item.get("severity"):
                    all_findings.append(item)

    if not all_findings:
        _logger.info("[ChainReactor] No findings to chain")
        return

    # Build exploit graph and detect chains
    reactor = ChainReactor()
    chain_findings = reactor.analyze(results)

    if not chain_findings:
        _logger.info("[ChainReactor] No chains detected")
        return

    _logger.info(f"[ChainReactor] {len(chain_findings)} chains detected")

    # Store chain detection results in the results bucket
    # Hipotez listesi (bilgi): tek şekil _chain_finding_to_dict — bulgu kovasına
    # GİRMEZ, runner bunu meta'ya özetler.
    results["chain_detection"] = [_chain_finding_to_dict(cf) for cf in chain_findings]

    # Attempt exploitation of top detected chains
    session = ctx.get("session") or _hardened_session({})
    runner = ChainExploitRunner(session=session, ctx=ctx)

    # Use the cached graph (includes synthetic nodes added by rules during analyze())
    # Do NOT rebuild — a fresh build() would miss synthetic nodes (log_poison, rce, etc.)
    graph = reactor._last_graph or reactor._builder.build(results)

    exploit_results: List[Dict[str, Any]] = []
    for cf in chain_findings[:5]:
        if cf.path is None:
            continue
        result = runner.run_chain(cf.path, graph._nodes)
        if result:
            exploit_results.append(result)

    results["chain_exploitation"] = exploit_results
    _logger.info(
        f"[ChainReactor] {len(exploit_results)} chains successfully exploited"
    )
