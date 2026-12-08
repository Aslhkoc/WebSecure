"""ChainExploitRunner: tespit edilen zincirleri GERCEK somuruyle dogrular (kanitli chain_exploitation sonucu).

websecure.core.chain_reactor paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from websecure.core.http import hardened_session as _hardened_session
from websecure.core.chain_reactor._exec_sqli import _SQLiATOExecutor
from websecure.core.chain_reactor._exec_lfi import _LFIRCEExecutor
from websecure.core.chain_reactor._exec_cloud import _CloudSSRFExecutor
from websecure.core.chain_reactor._exec_xss import _XSSATOExecutor
from websecure.core.chain_reactor._exec_upload import _UploadRCEExecutor
from websecure.core.chain_reactor._model import (
    ChainNode,
    ChainPath,
    _logger,
)


# -----------------------------------------------------------------------------
# ChainExploitRunner — Chain Detection -> Real Exploitation Bridge
# -----------------------------------------------------------------------------

class ChainExploitRunner(
    _SQLiATOExecutor,
    _LFIRCEExecutor,
    _CloudSSRFExecutor,
    _XSSATOExecutor,
    _UploadRCEExecutor,
):
    """
    Takes detected ChainPaths from ChainReactor and attempts REAL exploitation.

    This is the bridge between chain DETECTION and chain EXECUTION.

    Supported chains:
    - SQLi -> Credential Dump -> Password Reuse -> ATO
    - LFI -> Log Poisoning -> RCE (via log file inject + SSTI/LFI combo)
    - SSRF -> Cloud Metadata -> Credential Exfil
    - XSS -> CSRF Token Steal -> Account Takeover
    - File Upload -> LFI -> RCE

    Each executor lives in its own mixin module (_exec_sqli, _exec_lfi, _exec_cloud,
    _exec_xss, _exec_upload) following SRP; this class only dispatches.
    Results are stored in ctx["results"]["chain_exploitation"].
    """

    def __init__(self, session=None, ctx: Optional[Dict[str, Any]] = None) -> None:
        self.session = session or _hardened_session({})
        self.ctx = ctx or {}
        self._results: List[Dict[str, Any]] = []

    def run_chain(
        self,
        path: "ChainPath",
        nodes: Dict[str, "ChainNode"],
    ) -> Optional[Dict[str, Any]]:
        """
        Attempt to exploit a detected chain path.
        Dispatches to the appropriate executor based on the vuln types in the chain.

        Args:
            path:  The ChainPath to attempt.
            nodes: Mapping of node_id -> ChainNode for lookup.

        Returns:
            Exploitation result dict, or None if no executor matched / exploitation failed.
        """
        vuln_types = [nodes[nid].vuln_type for nid in path.node_ids if nid in nodes]
        chain_key = "->".join(vuln_types)
        _logger.info(
            f"[ChainExploitRunner] Attempting chain: {chain_key} "
            f"(CVSS={path.combined_cvss})"
        )

        executor = self._find_executor(vuln_types)
        if executor:
            result = executor(path, nodes)
            if result:
                result["chain_key"] = chain_key
                result["combined_cvss"] = path.combined_cvss
                self._results.append(result)
                return result
        return None

    def _find_executor(
        self, vuln_types: List[str]
    ) -> Optional[Callable[["ChainPath", Dict[str, "ChainNode"]], Optional[Dict[str, Any]]]]:
        """Map chain vuln type sequences to the appropriate executor method."""
        types_lower = [v.lower() for v in vuln_types]

        if "sqli" in types_lower and any(
            t in types_lower for t in ("credential_dump", "cred_dump", "account_takeover", "ato")
        ):
            return self._exec_sqli_to_ato

        if "lfi" in types_lower and any(
            t in types_lower for t in ("rce", "log_poisoning")
        ):
            return self._exec_lfi_to_rce

        if "ssrf" in types_lower and any(
            "cloud" in t or "aws" in t or "metadata" in t for t in types_lower
        ):
            return self._exec_ssrf_cloud

        if "xss" in types_lower and any(
            t in types_lower for t in ("csrf", "account_takeover", "ato")
        ):
            return self._exec_xss_csrf_ato

        if any(t in types_lower for t in ("upload", "file_upload")) and "lfi" in types_lower:
            return self._exec_upload_rce

        return None


    def get_results(self) -> List[Dict[str, Any]]:
        """Return all successful exploitation results collected so far."""
        return list(self._results)
