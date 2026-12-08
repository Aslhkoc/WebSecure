"""Tespit motoru: ExploitGraphBuilder (bulgu -> graf), MultiHopDetector (DFS cok-adimli yol), ChainReactor (orkestrator), _chain_finding_to_dict.

websecure.core.chain_reactor paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Set
from websecure.core.chain_reactor._model import (
    CVSSChainCalculator,
    ChainFinding,
    ChainNode,
    ChainPath,
    ExploitGraph,
    _cvss_to_severity,
    _logger,
)
from websecure.core.chain_reactor._rules import (
    ChainRule,
    InfoDisclosureIDORChain,
    LFILogPoisoningRCEChain,
    OpenRedirectXSSPhishingChain,
    SQLiAdminFileWriteRCEChain,
    SQLiCredDumpATOChain,
    SSRFCloudCompromiseChain,
    SSRFLateralMovementChain,
    UploadLFIRCEChain,
    XSSCSRFATOChain,
    XSSCSRFPrivEscChain,
)
from websecure.core.chain_reactor._playbook import (
    PlaybookLoader,
)


# -----------------------------------------------------------------------------
# ExploitGraphBuilder — Bulgulardan Graf İnşa
# -----------------------------------------------------------------------------

class ExploitGraphBuilder:
    """
    Tüm tarama bulgularını ExploitGraph düğümlerine dönüştürür.
    Tip normalizasyon haritasıyla farklı scanner formatlarını birleştirir.
    """

    # Ham tip -> canonical tip eşlem tablosu
    TYPE_MAP: Dict[str, str] = {
        # XSS
        "xss": "xss", "cross-site scripting": "xss", "cross site scripting": "xss",
        "reflected xss": "xss", "stored xss": "xss", "dom xss": "xss",
        "mutation xss": "xss", "blind xss": "xss", "script": "xss",
        # CSRF
        "csrf": "csrf", "xsrf": "csrf", "cross-site request forgery": "csrf",
        # SQLi
        "sqli": "sqli", "sql injection": "sqli", "sql": "sqli",
        "blind sqli": "sqli", "error-based sqli": "sqli", "union sqli": "sqli",
        "time-based sqli": "sqli", "second-order sqli": "sqli",
        "oob sqli": "sqli", "stacked sqli": "sqli",
        # LFI
        "lfi": "lfi", "local file inclusion": "lfi", "path traversal": "lfi",
        "directory traversal": "lfi", "file inclusion": "lfi",
        # SSRF
        "ssrf": "ssrf", "server-side request forgery": "ssrf",
        "server side request forgery": "ssrf",
        # Upload
        "upload": "upload", "file upload": "upload", "unrestricted upload": "upload",
        "malicious upload": "upload",
        # IDOR
        "idor": "idor", "insecure direct object": "idor", "bola": "idor",
        "broken object level": "idor",
        # Disclosure
        "disclosure": "disclosure", "information disclosure": "disclosure",
        "sensitive data exposure": "disclosure", "leak": "disclosure",
        "sensitive": "disclosure", "information leak": "disclosure",
        # Redirect
        "redirect": "redirect", "open redirect": "redirect",
        "unvalidated redirect": "redirect", "url redirect": "redirect",
        # CMDI / RCE
        "cmdi": "cmdi", "command injection": "cmdi", "os command": "cmdi",
        "rce": "rce", "remote code execution": "rce",
        # SSTI
        "ssti": "ssti", "server-side template injection": "ssti",
        "template injection": "ssti",
        # XXE
        "xxe": "xxe", "xml external entity": "xxe",
        # CORS
        "cors": "cors", "cross-origin": "cors",
        # Session / Cookie
        "session": "session", "session fixation": "session",
        "cookie": "session",
        # Auth / JWT
        "jwt": "jwt", "json web token": "jwt",
        "auth": "auth", "authentication": "auth", "authorization": "auth",
        "2fa bypass": "auth", "oauth": "auth",
    }

    def build(self, results: Dict[str, Any]) -> ExploitGraph:
        graph = ExploitGraph()
        counter: Dict[str, int] = {}

        for finding in self._flatten(results):
            if not isinstance(finding, dict):
                continue
            raw_type  = str(finding.get("type") or finding.get("vuln_type", "")).lower()
            canonical = self._normalize(raw_type)
            severity  = finding.get("severity", "Info")
            url       = str(finding.get("url", ""))
            cvss      = self._extract_cvss(finding, severity)

            dedup_key = f"{canonical}:{url}"
            idx = counter.get(dedup_key, 0)
            counter[dedup_key] = idx + 1
            node_id = f"{canonical}_{abs(hash(url)) % 10_000}_{idx}"

            graph.add_node(ChainNode(
                node_id=node_id, vuln_type=canonical,
                severity=severity, cvss=cvss, url=url, raw=finding,
            ))

        _logger.debug(f"[ExploitGraph] {len(graph.nodes())} düğüm oluşturuldu.")
        return graph

    def _flatten(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        flat: List[Dict[str, Any]] = []
        for v in results.values():
            if isinstance(v, list):
                flat.extend(v)
        return flat

    def _normalize(self, raw: str) -> str:
        for kw, canonical in self.TYPE_MAP.items():
            if kw in raw:
                return canonical
        parts = raw.split()
        return parts[0] if parts else "unknown"

    def _extract_cvss(self, finding: Dict[str, Any], severity: str) -> float:
        for key in ("cvss", "cvss_score", "score", "cvss3_score"):
            try:
                val = float(finding.get(key, 0))
                if 0 < val <= 10:
                    return val
            except (TypeError, ValueError) as _fix_e:
                _logger.debug(f"[core.chain_reactor] {type(_fix_e).__name__}: {_fix_e!r}")
        return CVSSChainCalculator.score_for_severity(severity)


# -----------------------------------------------------------------------------
# MultiHopDetector — Otomatik Çok Adımlı Yol Keşfi
# -----------------------------------------------------------------------------

class MultiHopDetector:
    """
    Grafta hiçbir rule tarafından tanımlanmamış ek A->B->C yollarını keşfeder.

    Kriter:
      - Minimum 3 düğüm (>= 3-hop)
      - Birleşik CVSS >= MIN_COMBINED_CVSS
      - Daha önce raporlanmamış tip zinciri
    """

    MIN_HOPS          = 3
    MIN_COMBINED_CVSS = 7.0

    def detect(
        self,
        graph:                   ExploitGraph,
        already_reported:        Set[str],
    ) -> List[ChainFinding]:
        findings: List[ChainFinding] = []
        nodes = graph.nodes()

        for i, src in enumerate(nodes):
            for tgt in nodes[i + 1:]:
                for path_ids in graph.find_all_paths(src.node_id, tgt.node_id, max_depth=5):
                    if len(path_ids) < self.MIN_HOPS:
                        continue

                    path_nodes = [graph.get_node(nid) for nid in path_ids]
                    path_nodes = [n for n in path_nodes if n]

                    edges = graph._path_edges(path_ids)
                    cvss  = CVSSChainCalculator.combined(
                        [n.cvss for n in path_nodes],
                        [e.weight for e in edges],
                    )
                    if cvss < self.MIN_COMBINED_CVSS:
                        continue

                    chain_key = "->".join(n.vuln_type for n in path_nodes)
                    if chain_key in already_reported:
                        continue
                    already_reported.add(chain_key)

                    steps_desc = "\n\n".join(
                        f"**Adım {j + 1} — `{n.vuln_type}`** [{n.severity}]\n  URL: `{n.url}`"
                        for j, n in enumerate(path_nodes)
                    )

                    findings.append(ChainFinding(
                        chain_id=f"multihop_{chain_key[:48]}",
                        title=(
                            f"Otomatik Tespit: {len(path_nodes)}-Adımlı Exploit Zinciri"
                            f" [{chain_key}]"
                        ),
                        description=(
                            f"**Graftan Otomatik Keşfedilen {len(path_nodes)}-Hop Zinciri**\n\n"
                            f"{steps_desc}\n\n"
                            f"**Birleşik CVSS**: {cvss}"
                        ),
                        severity=_cvss_to_severity(cvss),
                        confidence="Medium",
                        cvss_score=cvss,
                        cvss_vector=CVSSChainCalculator.vector_string(),
                        url=path_nodes[0].url if path_nodes else "",
                        nodes=path_nodes,
                        path=ChainPath(
                            node_ids=path_ids,
                            edges=edges,
                            combined_cvss=cvss,
                            impact_label=_cvss_to_severity(cvss),
                        ),
                    ))

        return findings


# -----------------------------------------------------------------------------
# ChainReactor — Ana Orkestratör
# -----------------------------------------------------------------------------

class ChainReactor:
    """
    Adım 14 ana motoru.

    Algoritma:
      1. ExploitGraphBuilder ile bulgulardan DAG inşa et
      2. Düğümleri vuln_type bazında grupla
      3. Tüm ChainRule'ları PRIORITY sırasıyla uygula
      4. MultiHopDetector ile ek zincirleri otomatik keşfet
      5. PlaybookLoader YAML kurallarını uygula
      6. Tüm ChainFinding'leri "chain_reactor" bucket'ına raporla
    """

    def __init__(
        self,
        playbook_dirs:    Optional[List[str]] = None,
        enable_multihop:  bool = True,
    ) -> None:
        self._last_graph: Optional["ExploitGraph"] = None  # Cached after analyze()
        self._builder         = ExploitGraphBuilder()
        self._pb_loader       = PlaybookLoader(extra_dirs=playbook_dirs)
        self._multihop        = MultiHopDetector()
        self._enable_multihop = enable_multihop
        self._rules           = self._build_rules()

    def _build_rules(self) -> List[ChainRule]:
        rules: List[ChainRule] = [
            # 3-hop (önce — en yüksek etki)
            LFILogPoisoningRCEChain(),
            SQLiCredDumpATOChain(),
            SQLiAdminFileWriteRCEChain(),
            XSSCSRFPrivEscChain(),
            SSRFLateralMovementChain(),
            # 2-hop
            XSSCSRFATOChain(),
            SSRFCloudCompromiseChain(),
            UploadLFIRCEChain(),
            InfoDisclosureIDORChain(),
            OpenRedirectXSSPhishingChain(),
        ]
        try:
            pb_rules = self._pb_loader.load_rules()
            if pb_rules:
                rules.extend(pb_rules)
                _logger.info(f"[ChainReactor] {len(pb_rules)} playbook kuralı yüklendi.")
        except Exception as exc:
            _logger.warning(f"[ChainReactor] Playbook yükleme hatası: {exc!r}")
        return sorted(rules, key=lambda r: r.PRIORITY)

    def analyze(self, results: Dict[str, Any]) -> List[ChainFinding]:
        """Ana giriş noktası — tüm bulguları analiz eder, zincir tespitlerini döner."""
        graph = self._builder.build(results)

        nodes_by_type: Dict[str, List[ChainNode]] = defaultdict(list)
        for node in graph.nodes():
            nodes_by_type[node.vuln_type].append(node)

        chain_findings:   List[ChainFinding] = []
        reported_ids:     Set[str]           = set()

        # Kuralları uygula
        for rule in self._rules:
            try:
                for cf in rule.apply(graph, nodes_by_type):
                    if cf.chain_id not in reported_ids:
                        chain_findings.append(cf)
                        reported_ids.add(cf.chain_id)
                        _logger.info(
                            f"[ChainReactor] ZİNCİR TESPİT: {cf.chain_id} "
                            f"[{cf.severity}] CVSS={cf.cvss_score}"
                        )
            except Exception as exc:
                _logger.error(
                    f"[ChainReactor] Kural {rule.CHAIN_ID} hatası: {exc!r}",
                    exc_info=True,
                )

        # Multi-hop otomatik keşif
        if self._enable_multihop:
            mh_findings = self._multihop.detect(graph, reported_ids)
            chain_findings.extend(mh_findings)
            if mh_findings:
                _logger.info(
                    f"[ChainReactor] MultiHop: {len(mh_findings)} ek zincir keşfedildi."
                )

        # BULGU KOVASINA YAZILMAZ: buradaki zincirler graftan TÜRETİLEN hipotezlerdir
        # (bileşen bulgular birlikte görüldü → "zincirlenebilir"); zincir exploit
        # EDİLMEDİ. Eskiden her biri add_result("vulnerability", Critical/locked) ile
        # sürülüyordu → e2e'de hedefte olmayan "SSRF → Yanal Hareket", "Parola Tekrar
        # Kullanımı → ATO" gibi kanıtsız Critical FP'ler. Çağıran (phase_chain_reactor)
        # hipotezleri chain_detection olarak bilgiye taşır; yalnız ChainExploitRunner'ın
        # KANITLI sonucu (chain_exploitation) bulgu kovasına girer.
        _logger.info(
            f"[ChainReactor] Analiz tamamlandı: {len(chain_findings)} zincir tespit edildi "
            f"({len(graph.nodes())} düğüm)."
        )
        # Cache graph (including synthetic nodes added by rules) for phase_chain_reactor
        self._last_graph = graph
        return chain_findings


def _chain_finding_to_dict(cf: ChainFinding) -> Dict[str, Any]:
    return {
        "type":         f"Chain: {cf.title}",
        "chain_id":     cf.chain_id,
        "title":        cf.title,
        "severity":     cf.severity,
        # Zincir severity'si zaten birleşik (amplified) CVSS'ten türetilmiş
        # OTORİTATİF değerdir; reporting.add_result'ın tip-bazlı CVSS yeniden
        # türetmesi `type="Chain: ...IDOR..."` gibi substring'lere takılıp bir
        # bileşenin (örn. IDOR=Medium) severity'sine DÜŞÜRMEMELİ. severity_locked
        # bu chokepoint'i atlatır → "XSS+CSRF→ATO" Critical, Medium'a inmez.
        "severity_locked": True,
        "confidence":   cf.confidence,
        "cvss_score":   cf.cvss_score,
        "cvss_vector":  cf.cvss_vector,
        "url":          cf.url,
        "description":  cf.description,
        "remediation":  cf.remediation,
        "playbook_name": cf.playbook_name,
        "chain_length": len(cf.nodes),
        "node_types":   [n.vuln_type for n in cf.nodes],
        "timestamp":    time.time(),
        "evidence": {
            "nodes": [
                {
                    "type":     n.vuln_type,
                    "severity": n.severity,
                    "cvss":     n.cvss,
                    "url":      n.url,
                }
                for n in cf.nodes
            ]
        },
    }
