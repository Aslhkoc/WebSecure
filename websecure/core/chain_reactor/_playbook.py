"""YAML playbook zincirleri: PlaybookChainRule ve PlaybookLoader (config/playbooks, ~/.websecure/playbooks, WEBSECURE_PLAYBOOK_DIR).

websecure.core.chain_reactor paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

from pathlib import Path
from typing import Any
from typing import Dict
from typing import Generator
from typing import List
from typing import Optional
from websecure.core.chain_reactor._model import (
    CVSSChainCalculator,
    ChainEdge,
    ChainNode,
    _logger,
)
from websecure.core.chain_reactor._rules import (
    ChainRule,
)


# -----------------------------------------------------------------------------
# PlaybookChainRule — YAML Tabanlı Özel Zincir
# -----------------------------------------------------------------------------

class PlaybookChainRule(ChainRule):
    """
    YAML playbook dosyasından yüklenen özel zincir kuralı.

    Playbook YAML formatı:
    ```yaml
    name: "Custom Attack Chain"
    chain_id: "custom_001"
    severity: "Critical"
    confidence: "High"
    priority: 50
    required_types:
      - sqli
      - rce
    steps:
      - type: sqli
        label: "SQL Injection"
        description: "Veritabanına erişim sağlandı."
      - type: rce
        label: "Remote Code Execution"
        description: "Sunucuda komut çalıştırıldı."
    impact: "Tam sistem kontrolü elde edildi."
    remediation: "SQLi fix + RCE prevention."
    ```
    """

    def __init__(self, playbook: Dict[str, Any]) -> None:
        self._pb = playbook
        self.REQUIRED_TYPES = playbook.get("required_types", [])
        self.CHAIN_ID       = playbook.get("chain_id", "playbook_chain")
        self.PRIORITY       = playbook.get("priority", 50)

    def apply(self, graph, nodes_by_type):
        if self._missing_types(nodes_by_type):
            return []

        steps = self._pb.get("steps", [])
        selected_nodes: List[ChainNode] = []

        for step in steps:
            candidates = nodes_by_type.get(step.get("type", ""), [])
            if not candidates:
                return []
            selected_nodes.append(max(candidates, key=lambda n: n.cvss))

        # Graf kenarları
        for i in range(len(selected_nodes) - 1):
            graph.add_edge(ChainEdge(
                selected_nodes[i].node_id,
                selected_nodes[i + 1].node_id,
                "playbook_step", 1.2,
            ))

        cvss = CVSSChainCalculator.combined(
            [n.cvss for n in selected_nodes],
            [1.2] * max(0, len(selected_nodes) - 1),
        )

        step_parts = [
            f"**Adım {i + 1} — {step.get('label', step.get('type', ''))}**\n"
            f"  URL: `{node.url}`\n"
            f"  {step.get('description', '')}"
            for i, (step, node) in enumerate(zip(steps, selected_nodes, strict=False))
        ]

        description = (
            f"**Playbook Zinciri: {self._pb.get('name', self.CHAIN_ID)}**\n\n"
            + "\n\n".join(step_parts)
            + f"\n\n**Etki**: {self._pb.get('impact', 'Yüksek güvenlik riski.')}\n\n"
            f"**Birleşik CVSS**: {cvss}"
        )

        finding = self._to_finding(
            chain_id=self.CHAIN_ID,
            title=f"Playbook Zinciri: {self._pb.get('name', self.CHAIN_ID)}",
            description=description,
            severity=self._pb.get("severity", "High"),
            confidence=self._pb.get("confidence", "Medium"),
            nodes=selected_nodes,
            cvss_score=cvss,
            url=selected_nodes[0].url if selected_nodes else "",
            remediation=self._pb.get("remediation", ""),
        )
        finding.playbook_name = self._pb.get("name", self.CHAIN_ID)
        return [finding]


# -----------------------------------------------------------------------------
# PlaybookLoader — YAML Dosya Yükleyici
# -----------------------------------------------------------------------------

class PlaybookLoader:
    """
    YAML playbook dosyalarını yükler ve PlaybookChainRule listesi döner.

    Arama yolları (öncelik sırasıyla):
      1. websecure/config/playbooks/*.yml
      2. ~/.websecure/playbooks/*.yml
      3. WEBSECURE_PLAYBOOK_DIR ortam değişkeni
      4. extra_dirs constructor parametresi
    """

    def __init__(self, extra_dirs: Optional[List[str]] = None) -> None:
        self._extra_dirs = extra_dirs or []

    def load_rules(self) -> List[PlaybookChainRule]:
        rules: List[PlaybookChainRule] = []
        for pb_path in self._find_playbooks():
            try:
                with open(pb_path, "r", encoding="utf-8") as f:
                    import yaml  # noqa: PLC0415 — lazy import (optional dep)
                    pb = yaml.safe_load(f)
                if isinstance(pb, dict) and "required_types" in pb:
                    rules.append(PlaybookChainRule(pb))
                    _logger.debug(f"[PlaybookLoader] Yüklendi: {pb_path.name}")
            except ModuleNotFoundError:
                _logger.warning("[PlaybookLoader] PyYAML yüklü değil. `pip install pyyaml`")
                break
            except Exception as exc:
                _logger.warning(f"[PlaybookLoader] {pb_path.name} yüklenemedi: {exc!r}")
        return rules

    def _find_playbooks(self) -> Generator[Path, None, None]:
        import os
        search_dirs: List[Path] = [
            Path(__file__).parent.parent.parent / "config" / "playbooks",  # chain_reactor/ paketi: +1 seviye
            Path.home() / ".websecure" / "playbooks",
        ]
        if os.environ.get("WEBSECURE_PLAYBOOK_DIR"):
            search_dirs.append(Path(os.environ["WEBSECURE_PLAYBOOK_DIR"]))
        for d in self._extra_dirs:
            search_dirs.append(Path(d))

        for d in search_dirs:
            if d.is_dir():
                yield from d.glob("*.yml")
                yield from d.glob("*.yaml")
