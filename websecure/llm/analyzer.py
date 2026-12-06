"""
websecure.llm.analyzer
~~~~~~~~~~~~~~~~~~~~~~~
Bulgu → istem → yapılandırılmış saldırı planı dönüşümü.

``LLMAnalyzer`` taramanın ürettiği bulguları (findings) alır, bir ``LLMProvider``
üzerinden LLM'e gönderir ve şu yapıyı döndürür::

    {
      "summary":              "<yönetici özeti>",
      "risk_assessment":      "<genel risk değerlendirmesi>",
      "attack_chains":        [ {title, severity, steps[], impact, findings_used[]} ],
      "prioritized_findings": [ {title, severity, why} ],
      "recommendations":      [ "<öneri>", ... ],
      "_meta":                {provider, model, usage, finding_count, truncated}
    }

Bu çıktı rapordaki ``results["llm_analysis"]`` kovasına yazılır; TARAMA
MOTORUNA geri beslenmez (saf danışmanlık katmanı).

Gizlilik: LLM'e hedef URL'leri, payload ve kanıt özetleri gider. Bu yüzden
katman VARSAYILAN KAPALI ve açık opt-in gerektirir (bkz. __init__ docstring).
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional

from websecure.llm.client import LLMProvider, build_provider

logger = logging.getLogger(__name__)

# LLM'e gönderilecek bulgu sayısı tavanı — token patlamasını ve maliyeti sınırla.
_MAX_FINDINGS = 60
# Tek alanın (payload/evidence) kısaltma uzunluğu.
_FIELD_CLIP = 300

_SYSTEM_PROMPT = (
    "You are a senior offensive security analyst reviewing the output of an "
    "automated web vulnerability scanner (WebSecure). You will receive a JSON "
    "list of confirmed/suspected findings for a single authorized engagement. "
    "Your job is ADVISORY only: correlate findings, identify realistic attack "
    "chains that combine multiple weaknesses, prioritise by real-world impact, "
    "and propose concrete next steps / proof-of-concept ideas a human pentester "
    "would try.\n\n"
    "Rules:\n"
    "- Reason only from the findings given; never invent vulnerabilities that "
    "are not supported by the data.\n"
    "- Be specific and technical. Reference findings by their 'type' and 'url'.\n"
    "- An attack chain must link 2+ findings or clearly explain escalation.\n"
    "- Respond with ONE JSON object and NOTHING else (no markdown fences, no prose "
    "before/after). Use this exact schema:\n"
    '{"summary": str, "risk_assessment": str, '
    '"attack_chains": [{"title": str, "severity": "Critical|High|Medium|Low", '
    '"steps": [str], "impact": str, "findings_used": [str]}], '
    '"prioritized_findings": [{"title": str, "severity": str, "why": str}], '
    '"recommendations": [str]}'
)


class LLMAnalyzer:
    """Bulgu listesini LLM ile analiz edip yapılandırılmış plan üretir."""

    def __init__(self, provider: LLMProvider, *, max_findings: int = _MAX_FINDINGS):
        self.provider = provider
        self.max_findings = max_findings

    # ------------------------------------------------------------------ #
    # Bulgu hazırlama
    # ------------------------------------------------------------------ #
    @staticmethod
    def _clip(val: Any, n: int = _FIELD_CLIP) -> Any:
        if isinstance(val, str) and len(val) > n:
            return val[:n] + "…"
        return val

    def _compact_findings(self, findings: List[Dict[str, Any]]) -> tuple[List[Dict[str, Any]], bool]:
        """Bulguları LLM için sadeleştir: yalnız anlamlı alanlar, kısaltılmış."""
        # Severity'ye göre sırala (en kritik önce) → tavan kesince önemliler kalır.
        rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        def _k(it: Dict[str, Any]) -> int:
            return rank.get(str(it.get("severity", "")).lower(), 0)
        ordered = sorted((f for f in findings if isinstance(f, dict)), key=_k, reverse=True)
        truncated = len(ordered) > self.max_findings
        compact: List[Dict[str, Any]] = []
        for it in ordered[: self.max_findings]:
            row = {
                "type": it.get("type") or it.get("vuln_type") or it.get("name"),
                "severity": it.get("severity"),
                "url": it.get("url") or it.get("endpoint") or it.get("location"),
                "param": it.get("param") or it.get("parameter"),
                "module": it.get("module"),
            }
            payload = it.get("payload") or it.get("poc")
            evidence = it.get("evidence") or it.get("detail") or it.get("description")
            if payload:
                row["payload"] = self._clip(payload)
            if evidence:
                row["evidence"] = self._clip(evidence)
            # None alanları at
            compact.append({k: v for k, v in row.items() if v not in (None, "", [])})
        return compact, truncated

    # ------------------------------------------------------------------ #
    # JSON ayrıştırma (LLM bazen fence/prose ekler)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _extract_json(text: str) -> Optional[Dict[str, Any]]:
        if not text:
            return None
        # 1) doğrudan
        try:
            return json.loads(text)
        except Exception:
            pass
        # 2) ```json ... ``` bloğu
        m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(1))
            except Exception:
                pass
        # 3) ilk { ... son } aralığı
        start, end = text.find("{"), text.rfind("}")
        if 0 <= start < end:
            try:
                return json.loads(text[start : end + 1])
            except Exception:
                pass
        return None

    @staticmethod
    def _coerce_shape(data: Dict[str, Any]) -> Dict[str, Any]:
        """Beklenen anahtarların var ve doğru tipte olduğundan emin ol."""
        def _list(v: Any) -> list:
            return v if isinstance(v, list) else ([] if v in (None, "") else [v])
        def _str(v: Any) -> str:
            return v if isinstance(v, str) else ("" if v is None else str(v))
        return {
            "summary": _str(data.get("summary")),
            "risk_assessment": _str(data.get("risk_assessment")),
            "attack_chains": _list(data.get("attack_chains")),
            "prioritized_findings": _list(data.get("prioritized_findings")),
            "recommendations": _list(data.get("recommendations")),
        }

    # ------------------------------------------------------------------ #
    # Ana akış
    # ------------------------------------------------------------------ #
    def analyze(self, findings: List[Dict[str, Any]], target: str = "") -> Optional[Dict[str, Any]]:
        """Bulguları analiz et. Hata/boş durumda ``None`` döner (tarama etkilenmez)."""
        real = [f for f in (findings or []) if isinstance(f, dict)]
        if not real:
            logger.info("[llm] Analiz edilecek bulgu yok — AI analizi atlanıyor.")
            return None

        compact, truncated = self._compact_findings(real)
        user_prompt = (
            f"Target: {target or 'N/A'}\n"
            f"Total findings: {len(real)}"
            + (f" (showing top {len(compact)} by severity)" if truncated else "")
            + "\n\nFindings (JSON):\n"
            + json.dumps(compact, ensure_ascii=False, default=str)
        )

        resp = self.provider.complete(_SYSTEM_PROMPT, user_prompt)
        if not resp.ok:
            logger.warning(f"[llm] AI analizi başarısız ({resp.provider}/{resp.model}): {resp.error}")
            return None

        data = self._extract_json(resp.text)
        if not isinstance(data, dict):
            logger.warning("[llm] AI yanıtı JSON olarak ayrıştırılamadı — analiz atlanıyor.")
            return None

        out = self._coerce_shape(data)
        out["_meta"] = {
            "provider": resp.provider,
            "model": resp.model,
            "usage": resp.usage,
            "finding_count": len(real),
            "analyzed_count": len(compact),
            "truncated": truncated,
        }
        logger.info(
            f"[llm] AI analizi tamam: {len(out['attack_chains'])} saldırı zinciri, "
            f"{len(out['recommendations'])} öneri ({resp.provider}/{resp.model})."
        )
        return out


# ---------------------------------------------------------------------------
# Rapor entegrasyon noktası — finalize_reports buradan çağırır
# ---------------------------------------------------------------------------

def run_llm_analysis(results: Dict[str, Any], cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Tarama sonuçlarından AI analizini çalıştır (opt-in).

    Koşullar:
      - ``cfg["llm"]["enabled"]`` doğru olmalı,
      - geçerli bir sağlayıcı kurulabilmeli (API anahtarı/model).

    Hiçbir koşulda istisna fırlatmaz; uygun değilse ``None`` döner.
    """
    try:
        llm_cfg = (cfg or {}).get("llm") if isinstance(cfg, dict) else None
        if not isinstance(llm_cfg, dict) or not llm_cfg.get("enabled"):
            return None

        provider = build_provider(llm_cfg)
        if provider is None:
            return None

        # Bulguları sonuç kovalarından düzleştir (reporting._coerce_final ile aynı mantık).
        try:
            from websecure.core.reporting import _coerce_final
            findings = _coerce_final(results)
        except Exception:
            findings = results.get("final") if isinstance(results, dict) else None
            if not isinstance(findings, list):
                findings = []

        target = ""
        if isinstance(results, dict):
            meta = results.get("meta") or {}
            target = meta.get("target") or meta.get("url") or ""

        max_findings = int(llm_cfg.get("max_findings", _MAX_FINDINGS) or _MAX_FINDINGS)
        analyzer = LLMAnalyzer(provider, max_findings=max_findings)
        print("\n\033[36m[AI] LLM analizi çalışıyor — bulgular ilişkilendiriliyor...\033[0m")
        out = analyzer.analyze(findings, target=target)
        if out:
            n = len(out.get("attack_chains") or [])
            print(f"\033[92m[AI] Analiz tamam: {n} saldırı zinciri önerildi "
                  f"({out['_meta']['provider']}/{out['_meta']['model']}).\033[0m")
        return out
    except Exception as exc:  # pragma: no cover - katman taramayı asla çökertmez
        logger.warning(f"[llm] AI analiz katmanı atlandı (hata): {exc!r}")
        return None
