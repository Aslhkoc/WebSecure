"""
websecure.core.report_generator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Dosyaya SARIF / JUnit dışa aktarma — her format için TEK üretici:

* SARIF  → integrations/sarif.SARIFReport (kararlı parmak izi, CWE bağlantısı, dedup)
* JUnit  → core.reporting.to_junit (summary/HTML ile aynı kanonik bulgu kümesi)

Eskiden her iki fonksiyonda da paket-içi import başarısız olursa devreye giren
ikinci, sapan minimal üreticiler vardı (pratikte hiç çalışmayan kopya kod).
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)


def _findings_of(results: Any) -> List[Dict]:
    if isinstance(results, dict):
        return results.get("findings") or results.get("final") or []
    return results if isinstance(results, list) else []


def export_sarif(results: Dict[str, Any], out_path: str) -> None:
    """SARIF 2.1.0 raporu yazar. ``results`` içinde 'findings' veya 'final' listesi beklenir."""
    from websecure.integrations.sarif import findings_to_sarif
    try:
        findings_to_sarif(_findings_of(results), output_path=out_path, tool_source="websecure")
        logger.info(f"[report_generator] SARIF raporu yazıldı: {out_path}")
    except (OSError, ValueError, TypeError) as exc:
        logger.error(f"[report_generator] SARIF yazılamadı ({out_path!r}): {exc!r}")


def export_junit(results: Dict[str, Any], out_path: str, suite_name: str = "WebSecure") -> None:
    """JUnit XML raporu yazar (core.reporting.to_junit)."""
    from websecure.core.reporting import to_junit
    try:
        xml_str = to_junit(results, suite_name=suite_name)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(xml_str)
        logger.info(f"[report_generator] JUnit XML raporu yazıldı: {out_path}")
    except (OSError, ValueError, TypeError) as exc:
        logger.error(f"[report_generator] JUnit yazılamadı ({out_path!r}): {exc!r}")


__all__ = [
    "export_sarif",
    "export_junit",
]
