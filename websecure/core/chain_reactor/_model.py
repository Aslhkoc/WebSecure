"""Veri modeli: ChainNode/ChainEdge/ChainPath/ChainFinding, ExploitGraph (DAG), CVSSChainCalculator, ortak yardimcilar (_keywords_in_raw, _cvss_to_severity) ve paket logger'i.

websecure.core.chain_reactor paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Set


_logger = logging.getLogger("websecure.core.chain_reactor")

# -----------------------------------------------------------------------------
# Data Classes
# -----------------------------------------------------------------------------

@dataclass
class ChainNode:
    """Exploit grafındaki tek bir bulgu düğümü."""
    node_id:   str
    vuln_type: str          # canonical lowercase (e.g. "xss", "sqli")
    severity:  str          # Critical / High / Medium / Low / Info
    cvss:      float        # 0–10
    url:       str
    raw:       Dict[str, Any]   # orijinal finding dict

    @property
    def severity_rank(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(
            self.severity.lower(), 0
        )


@dataclass
class ChainEdge:
    """Kaynak düğüm -> hedef düğüm yönlü kenar."""
    source_id: str
    target_id: str
    label:     str          # "enables" | "amplifies" | "prerequisite" | "playbook_step"
    weight:    float = 1.0  # CVSS amplification çarpanı


@dataclass
class ChainPath:
    """Tespit edilmiş çok adımlı exploit yolu."""
    node_ids:      List[str]
    edges:         List[ChainEdge]
    combined_cvss: float
    impact_label:  str

    @property
    def length(self) -> int:
        return len(self.node_ids)


@dataclass
class ChainFinding:
    """Raporlanmaya hazır zincir bulgusu."""
    chain_id:     str
    title:        str
    description:  str
    severity:     str
    confidence:   str           # High / Medium / Low
    cvss_score:   float
    cvss_vector:  str
    url:          str
    nodes:        List[ChainNode]
    path:         Optional[ChainPath] = None
    playbook_name: Optional[str] = None
    remediation:  str = ""


# -----------------------------------------------------------------------------
# ExploitGraph — Yönlü Asiklik Graf (DAG)
# -----------------------------------------------------------------------------

class ExploitGraph:
    """
    Bulgular arası bağımlılık DAG.

    - add_node / add_edge : Graf oluşturma
    - find_all_paths      : DFS ile A->B->C yol keşfi (cycle-safe)
    """

    def __init__(self) -> None:
        self._nodes:   Dict[str, ChainNode]         = {}
        self._adj:     Dict[str, List[ChainEdge]]   = defaultdict(list)   # out-edges
        self._rev_adj: Dict[str, List[ChainEdge]]   = defaultdict(list)   # in-edges

    # -- Node / Edge yönetimi ---------------------------------------------

    def add_node(self, node: ChainNode) -> None:
        self._nodes[node.node_id] = node

    def add_edge(self, edge: ChainEdge) -> None:
        self._adj[edge.source_id].append(edge)
        self._rev_adj[edge.target_id].append(edge)

    def get_node(self, node_id: str) -> Optional[ChainNode]:
        return self._nodes.get(node_id)

    def nodes(self) -> List[ChainNode]:
        return list(self._nodes.values())

    def edges(self) -> List[ChainEdge]:
        return [e for edges in self._adj.values() for e in edges]


    # -- DFS multi-hop yol keşfi ------------------------------------------

    def find_all_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 6,
    ) -> List[List[str]]:
        """DFS ile kaynak->hedef tüm yolları döner (cycle-safe, derinlik sınırlı)."""
        results: List[List[str]] = []

        def _dfs(current: str, path: List[str], visited: Set[str]) -> None:
            if len(path) > max_depth:
                return
            if current == target_id:
                results.append(list(path))
                return
            for edge in self._adj.get(current, []):
                nxt = edge.target_id
                if nxt not in visited:
                    visited.add(nxt)
                    path.append(nxt)
                    _dfs(nxt, path, visited)
                    path.pop()
                    visited.discard(nxt)

        _dfs(source_id, [source_id], {source_id})
        return results


    def _path_edges(self, node_ids: List[str]) -> List[ChainEdge]:
        result: List[ChainEdge] = []
        for i in range(len(node_ids) - 1):
            src, dst = node_ids[i], node_ids[i + 1]
            for edge in self._adj.get(src, []):
                if edge.target_id == dst:
                    result.append(edge)
                    break
        return result

    # -- Kahn topolojik sıralama ------------------------------------------


# -----------------------------------------------------------------------------
# CVSSChainCalculator — Zincir CVSS Skoru
# -----------------------------------------------------------------------------

class CVSSChainCalculator:
    """
    Zincir bazlı birleşik CVSS 3.1 skoru.

    Formül:
      base        = max(individual scores)
      amplification = sum(weights) * 0.15   (her atlama ek risk ekler)
      combined    = min(10.0, base + amplification)

    Örnek: SQLi(7.5) -> CredDump(8.0) -> ATO(9.5) | weights=[1.5,1.3]
      combined = min(10.0, 9.5 + (1.5+1.3)*0.15) = min(10.0, 9.92) = 9.9
    """

    @staticmethod
    def combined(scores: List[float], weights: Optional[List[float]] = None) -> float:
        if not scores:
            return 0.0
        base = max(scores)
        w = weights or [1.0] * max(0, len(scores) - 1)
        amplification = sum(w) * 0.15
        return round(min(10.0, base + amplification), 1)

    @staticmethod
    def vector_string(
        attack_vector:        str = "N",   # N/A/L/P
        attack_complexity:    str = "L",   # L/H
        privileges_required:  str = "N",   # N/L/H
        user_interaction:     str = "N",   # N/R
        scope:                str = "C",   # U/C
        confidentiality:      str = "H",   # N/L/H
        integrity:            str = "H",
        availability:         str = "H",
    ) -> str:
        return (
            f"CVSS:3.1/AV:{attack_vector}/AC:{attack_complexity}"
            f"/PR:{privileges_required}/UI:{user_interaction}"
            f"/S:{scope}/C:{confidentiality}/I:{integrity}/A:{availability}"
        )

    @staticmethod
    def score_for_severity(severity: str) -> float:
        return {
            "critical": 9.5,
            "high":     7.5,
            "medium":   5.0,
            "low":      2.5,
            "info":     0.0,
        }.get(severity.lower(), 5.0)


# -----------------------------------------------------------------------------
# Yardımcı Fonksiyonlar
# -----------------------------------------------------------------------------

def _keywords_in_raw(raw: Dict[str, Any], keywords: List[str]) -> bool:
    """Bulgu dict'indeki herhangi bir string değerde keyword arar."""
    blob = " ".join(str(v) for v in raw.values()).lower()
    return any(k.lower() in blob for k in keywords)


def _cvss_to_severity(score: float) -> str:
    """Tek kaynak: cvss.cvss_to_severity (standart CVSS v3.1 bandı). Eski yerel kopya
    (>0.0→Low) buraya delege edildi; low-bound artık standart (>=0.1)."""
    from websecure.core.cvss import cvss_to_severity
    return cvss_to_severity(score)
