"""
websecure.reporters
~~~~~~~~~~~~~~~~~~~~
Rapor renderer paketi (markdown / html_dashboard). PDF: core.reporting.PDFReportBuilder.

Format'lar arası ORTAK severity yardımcıları burada TEK KAYNAK olarak tutulur;
eskiden markdown (_norm_sev_tr/_norm_sev_en/_sev_rank) ve html_dashboard (iki ayrı
{Critical:4..Info:0} haritası) bunu kendi içinde tekrar ediyordu. ``severity_rank``
normalize-ederek-sıralar; bu sayede hem TR/EN string varyantları hem de zaten
büyük-harf kanonik etiketler doğru sıralanır.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional, Tuple

from websecure.core.utils.net import injection_point

# Severity string varyantları → kanonik İngilizce etiket (TR + EN superset).
_SEVERITY_VARIANTS = {
    "critical": "Critical", "crit": "Critical", "severe": "Critical", "kritik": "Critical",
    "high": "High", "yüksek": "High", "yuksek": "High",
    "medium": "Medium", "med": "Medium", "orta": "Medium",
    "low": "Low", "düşük": "Low", "dusuk": "Low", "düsük": "Low",
    "info": "Info", "informational": "Info", "bilgi": "Info",
}

# Kanonik etiket → sıralama rütbesi (critical en yüksek).
_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def normalize_severity(s: Optional[str]) -> str:
    """Severity string'ini kanonik İngilizce etikete indir (TR/EN varyantları dahil)."""
    return _SEVERITY_VARIANTS.get(str(s or "Info").strip().lower(), "Info")


def severity_rank(s: Optional[str]) -> int:
    """Severity'yi sayısal rütbeye çevir: Critical=4 > High=3 > Medium=2 > Low=1 > Info=0.

    Önce ``normalize_severity`` ile kanonikleştirir → hem 'critical'/'kritik'/'yüksek'
    gibi varyantlar hem de zaten 'Critical' olan etiketler doğru sıralanır.
    """
    return _SEVERITY_RANK.get(normalize_severity(s), 0)


# Aynı açığın farklı TEKNİK adları (Error/Differential/WAF-Bypass SQLi, Filter-Bypass/
# Separator-Fuzz CMDi, Traversal/Null-Byte LFI …) farklı tarayıcılardan gelir; BaseScanner
# slot sınırı yalnız tarayıcı-içi olduğundan raporda aynı nokta 2-3 kez görünüyordu.
# SIRA ÖNEMLİ: "NoSQL Injection" metninde "SQL Injection" geçer → nosqli önce.
_VULN_FAMILIES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("nosqli", re.compile(r"no-?sql", re.I)),
    ("sqli", re.compile(r"\bsql\s*injection|\bsqli\b|blind\s+sql", re.I)),
    ("cmdi", re.compile(r"command\s+injection|\bcmdi\b", re.I)),
    ("lfi", re.compile(r"\blfi\b|local\s+file\s+inclusion|(?:path|directory)\s+traversal", re.I)),
    ("ssti", re.compile(r"\bssti\b|template\s+injection", re.I)),
    ("xslt", re.compile(r"\bxslt\b", re.I)),
    ("ldap", re.compile(r"\bldap\s+injection", re.I)),
    ("el", re.compile(r"expression\s+language", re.I)),
    ("deserialization", re.compile(r"deserializ", re.I)),
    ("xss-dom", re.compile(r"\bdom\b.*\bxss\b|\bxss\b.*\bdom\b", re.I)),
    ("xss-stored", re.compile(r"\bstored\b.*\bxss\b|\bxss\b.*\bstored\b", re.I)),
    ("xss", re.compile(r"\bxss\b|cross[\s-]site\s+scripting", re.I)),
)


def vuln_family(vtype: Any) -> Optional[str]:
    """Bulgu türünü enjeksiyon ailesine indir (bilinmiyorsa None)."""
    t = str(vtype or "")
    for fam, rx in _VULN_FAMILIES:
        if rx.search(t):
            return fam
    return None


def finding_dedup_key(f: Mapping[str, Any], vtype: Any = None) -> Tuple:
    """Rapor-seviyesi TEK tekilleştirme anahtarı (summary.json / report.html / SARIF aynı küme).

    Enjeksiyon ailesi bilinen bulgu: (aile, enjeksiyon noktası, konum, parametre) →
    aynı noktadaki farklı teknikler tek bulguya çöker. Diğerleri: (tür, url, konum, parametre).
    ``vtype`` verilirse f["type"] yerine kullanılır (HTML'in kova ekli türü için).
    """
    t = f.get("type") if vtype is None else vtype
    url = f.get("url")
    param = f.get("param") or f.get("parameter")
    fam = vuln_family(t)
    if fam:
        return (fam, injection_point(url or ""), f.get("location"), param)
    return (t, url.rstrip("/") if isinstance(url, str) else url, f.get("location"), param)


__all__ = ["finding_dedup_key", "normalize_severity", "severity_rank", "vuln_family"]
