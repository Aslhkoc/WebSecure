"""
websecure.core.evidence_policy
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Kanıt standardı (olgunlaşma O6a): her bulgu türü için MİNİMUM kanıt tablosu ve
bulgunun güven (confidence) derecesinin tek merkezden belirlenmesi.

Güven sözlüğü kod tabanının geri kalanıyla aynıdır (reporting/_gates, learned
payload kapısı, rapor özetleri):

  * ``high``   — kesin kanıt: OOB callback, dosya imzası, komut çıktısı, DB hatası,
                 çıkarılmış veri ya da tarayıcının kendi "doğrulandı" beyanı.
  * ``medium`` — güçlü dolaylı kanıt: zaman/boolean diferansiyeli gibi.
  * ``low``    — kanıtsız: yalnız şüphe. High/Critical ise bir kademe düşürülür,
                 CVSS'in yeniden şişirmemesi için ``severity_locked`` konur ve rapor
                 "Manuel doğrulama gerekli" bölümünde gösterir.

Tasarım: kurallar veri tablosudur (Open/Closed) — yeni tür = yeni ``EvidenceRule``.
Tabloda olmayan türlere dokunulmaz (bilinmeyeni cezalandırmayız). Kanıt metni
payload yansımalarından arındırılarak okunur: payload'ın kendisi (ör. ``SLEEP(5)``,
``../../etc/passwd``) kanıt sayılmaz.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Pattern, Tuple

from websecure.core.utils.helpers import strip_reflections

HIGH, MEDIUM, LOW = "high", "medium", "low"

_SEV_DOWN = {"Critical": "High", "High": "Medium"}

MANUAL_NOTE = (
    "Kanıt standardı karşılanmadı (kesin kanıt yok) — şiddet bir kademe düşürüldü; "
    "manuel doğrulama gerekli."
)

# Kanıt metnine katılan alanlar. ``request`` bilerek YOK: yalnız gönderdiğimizi gösterir.
_PROOF_FIELDS = ("evidence", "response", "raw_response", "extracted_data", "details",
                 "proof", "oast_event", "response_snippet", "matched")


def _rx(*parts: str) -> Pattern[str]:
    return re.compile("|".join(parts), re.IGNORECASE)


@dataclass(frozen=True)
class EvidenceRule:
    """Bir bulgu ailesinin minimum kanıt tanımı."""

    family: str
    type_re: Pattern[str]
    proof_re: Optional[Pattern[str]] = None   # eşleşirse HIGH
    hint_re: Optional[Pattern[str]] = None    # eşleşirse MEDIUM
    oob_only: bool = False                    # kör tür: yalnız OOB/imza kanıt sayılır
    summary: str = field(default="", compare=False)


_DB_ERRORS = (
    r"SQL syntax", r"mysql_fetch", r"MySQLSyntaxErrorException", r"ORA-\d{5}",
    r"PostgreSQL.{0,40}ERROR", r"PG::SyntaxError", r"SQLite(?:3)?[ ._]?(?:error|Exception)",
    r"sqlite3\.OperationalError", r"SQLSTATE\[", r"Unclosed quotation mark",
    r"syntax error at or near", r"near \".{0,30}\": syntax error",
    r"Microsoft OLE DB", r"ODBC .{0,30}Driver", r"unterminated quoted string",
)
_TIME_HINT = (r"time[- _]?based", r"\bsleep\b", r"\bdelay", r"gecikme", r"zaman",
              r"waitfor", r"pg_sleep", r"benchmark\(")
_DIFF_HINT = (r"boolean", r"differential", r"diferansiyel", r"true/false", r"length diff",
              r"uzunluk fark", r"status diff", r"anomal")
_FILE_SIGS = (r"root:[^:\n]{0,40}:0:0:", r"\[boot loader\]", r"\[extensions\]",
              r"\[fonts\]", r"daemon:[^:\n]*:\d+:\d+:", r"<\?php")
_CMD_OUT = (r"uid=\d+\(", r"gid=\d+\(", r"Windows IP Configuration",
            r"Volume Serial Number", r"Directory of [A-Z]:\\")
_OOB = (r"oast", r"interactsh", r"callback", r"dns (?:lookup|interaction)",
        r"out[- ]of[- ]band")
_CLOUD_META = (r"ami-id", r"instance-id", r"iam/security-credentials",
               r"computeMetadata", r"metadata\.google")

RULES: Tuple[EvidenceRule, ...] = (
    # SIRA ÖNEMLİ: ilk eşleşen kural kazanır (NoSQL ⊃ 'sql injection', 'SSTI RCE' ⊃ 'rce').
    EvidenceRule(
        "nosqli", _rx(r"nosql"),
        # "unknown/Unrecognized operator: $x" = sorgu motoru girdiyi OPERATÖR olarak
        # yorumladı (Mongo "unknown operator", MarsDB/NeDB "Unrecognized operator") —
        # nosqli._probe_unknown_operator'ın yıkıcı olmayan kesin kanıtı.
        proof_re=_rx(r"MongoError", r"MongoServerError", r"CastError", r"\$where",
                     r"BSON", r"CouchDB",
                     r"(?:unknown|unrecogni[sz]ed)\s+(?:top[- ]level\s+)?operator\W{0,4}\$\w+"),
        hint_re=_rx(*_DIFF_HINT, r"auth(?:entication)? bypass", r"login bypass", *_TIME_HINT),
        summary="Mongo/Couch hata imzası (high); diferansiyel / giriş atlama (medium)",
    ),
    EvidenceRule(
        "sqli", _rx(r"sql\s*injection", r"\bsqli\b"),
        proof_re=_rx(*_DB_ERRORS), hint_re=_rx(*_TIME_HINT, *_DIFF_HINT),
        summary="DB hata imzası / çıkarılmış veri (high); boolean ikiz ya da zaman ×3 (medium)",
    ),
    EvidenceRule(
        "lfi", _rx(r"\blfi\b", r"local file", r"path traversal", r"directory traversal",
                   r"file inclusion", r"null byte"),
        proof_re=_rx(*_FILE_SIGS),
        summary="Dosya imzası (/etc/passwd, win.ini, PHP kaynağı)",
    ),
    EvidenceRule(
        "ssti", _rx(r"\bssti\b", r"template injection"),
        proof_re=_rx(r"\b49\b", r"7777777", r"\b1337\b", r"uid=\d+\(", r"__class__",
                     r"<Config ", r"jinja2", r"freemarker", r"twig"),
        hint_re=_rx(*_DIFF_HINT, r"evaluat", r"değerlendir"),
        summary="Hesaplanmış ifade sonucu / motor nesnesi",
    ),
    EvidenceRule(
        "cmdi", _rx(r"command injection", r"\bcmdi\b", r"\brce\b", r"remote code exec"),
        proof_re=_rx(*_CMD_OUT, *_OOB), hint_re=_rx(*_TIME_HINT),
        summary="Komut çıktısı / OOB (high); zaman gecikmesi (medium)",
    ),
    EvidenceRule(
        "ssrf", _rx(r"\bssrf\b", r"server[- ]side request"),
        proof_re=_rx(*_OOB, *_CLOUD_META, *_FILE_SIGS), oob_only=True,
        summary="OOB callback / bulut meta-veri / yerel dosya",
    ),
    EvidenceRule(
        "xxe", _rx(r"\bxxe\b", r"xml external"),
        proof_re=_rx(*_OOB, *_FILE_SIGS), oob_only=True,
        summary="OOB callback / dosya imzası",
    ),
    EvidenceRule(
        "xss", _rx(r"\bxss\b", r"cross[- ]site scripting"),
        proof_re=_rx(r"executed", r"çalıştı", r"dialog", r"alert\(.{0,40}\) (?:fired|triggered)",
                     r"dom[_ ]confirmed", r"playwright", r"headless"),
        hint_re=_rx(r"unescaped", r"executable", r"raw reflection", r"ham yans",
                    r"context", r"bağlam", r"<script", r"onerror", r"onload", r"javascript:"),
        summary="Yürütme kanıtı (high); çalıştırılabilir bağlamda ham yansıma (medium)",
    ),
    EvidenceRule(
        "open_redirect", _rx(r"open redirect", r"açık yönlendirme"),
        proof_re=_rx(r"location:\s*\S", r"refresh:\s*\S", r"window\.location", r"http-equiv"),
        hint_re=_rx(r"redirect", r"yönlendir"),
        summary="Location/Refresh başlığı ya da JS/meta yönlendirme",
    ),
    # Madde 6 — server_injection tarayıcısının sınıfları.
    EvidenceRule(
        "xslt", _rx(r"\bxslt\b"),
        proof_re=_rx(r"Apache Software Foundation", r"libxslt", r"SAXON", r"Transformiix",
                     r"Xalan", r"\b71923\b"),
        hint_re=_rx(r"XSLTProcessor", r"javax\.xml\.transform", r"System\.Xml\.Xsl", r"XTSE\d{4}"),
        summary="İşlemci vendor adı / XPath aritmetik sonucu (high); XSLT hata imzası (medium)",
    ),
    EvidenceRule(
        "ldap", _rx(r"\bldap\b"),
        proof_re=_rx(r"javax\.naming", r"com\.sun\.jndi\.ldap", r"LDAPException",
                     r"Bad search filter", r"ldap_\w+\(\)", r"Invalid DN syntax", r"LdapErr: DSID"),
        summary="Dizin istemcisi filtre hatası (tabanda yok)",
    ),
    EvidenceRule(
        "el", _rx(r"expression language"),
        proof_re=_rx(r"\b71923\b", r"java\.lang\.String"),
        hint_re=_rx(r"javax\.el\.", r"jakarta\.el\.", r"SpelEvaluationException",
                    r"org\.springframework\.expression", r"ognl\."),
        summary="Java'ya özgü değerlendirme sonucu (high); EL/SpEL/OGNL hata imzası (medium)",
    ),
    EvidenceRule(
        "deserialization", _rx(r"deserializ"),
        proof_re=_rx(r"StreamCorruptedException", r"InvalidClassException", r"ClassNotFoundException",
                     r"invalid stream header", r"unserialize\(\)", r"__PHP_Incomplete_Class",
                     r"UnpicklingError", r"marshal data", r"SerializationException",
                     r"not a valid binary format", *_OOB),
        oob_only=True,
        summary="Bozulmuş nesneye format-özgü deserializer hatası / OOB",
    ),
    EvidenceRule(
        "type_juggling", _rx(r"type juggling"),
        proof_re=_rx(r"auth bypass confirmed"),
        hint_re=_rx(r"strcmp\(\)", r"array given"),
        summary="Kontrollü giriş atlaması (high); strcmp dizi uyarısı (medium)",
    ),
)

_CONF_ALIASES = {
    "high": HIGH, "confirmed": HIGH, "certain": HIGH, "very high": HIGH, "verified": HIGH,
    "medium": MEDIUM, "firm": MEDIUM, "likely": MEDIUM, "probable": MEDIUM,
    "low": LOW, "tentative": LOW, "possible": LOW, "none": LOW, "unconfirmed": LOW,
}


def normalize_confidence(value: Any) -> Optional[str]:
    """Tarayıcıların farklı yazımlarını (str/float/bool) high/medium/low'a indirger."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return HIGH if value else LOW
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1.0:          # yüzde verilmiş
            v /= 100.0
        return HIGH if v >= 0.8 else MEDIUM if v >= 0.5 else LOW
    return _CONF_ALIASES.get(str(value).strip().lower())


def rule_for(vuln_type: str) -> Optional[EvidenceRule]:
    t = str(vuln_type or "")
    for rule in RULES:
        if rule.type_re.search(t):
            return rule
    return None


def _proof_text(finding: Dict[str, Any]) -> str:
    parts = []
    for key in _PROOF_FIELDS:
        val = finding.get(key)
        if val:
            parts.append(val if isinstance(val, str) else repr(val))
    text = "\n".join(parts)
    payload = finding.get("payload")
    if payload and isinstance(payload, str):
        text = strip_reflections(text, payload)
    return text


def assess(finding: Dict[str, Any]) -> Optional[str]:
    """Bulgunun güven derecesi; tabloda olmayan tür ve beyansız bulgu için None."""
    if finding.get("verified") is True or finding.get("extracted_data"):
        return HIGH
    declared = normalize_confidence(finding.get("confidence"))
    if declared is not None:
        return declared
    rule = rule_for(finding.get("type", ""))
    if rule is None:
        return None
    text = _proof_text(finding)
    if rule.proof_re is not None and rule.proof_re.search(text):
        return HIGH
    if not rule.oob_only and rule.hint_re is not None and rule.hint_re.search(text):
        return MEDIUM
    return LOW


def apply(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Kanıt standardını bulguya yerinde uygular ve aynı dict'i döner.

    ``confidence`` alanını normalleştirir/doldurur; kanıtsız (low) High/Critical
    bulguyu bir kademe düşürür, CVSS yükseltmesine karşı kilitler ve manuel
    doğrulama işaretini koyar. Hiçbir koşulda bulguyu silmez.
    """
    conf = assess(finding)
    if conf is None:
        return finding
    finding["confidence"] = conf
    if conf != LOW:
        return finding
    finding["needs_manual_verification"] = True
    lowered = _SEV_DOWN.get(str(finding.get("severity") or ""))
    if lowered:
        finding.setdefault("original_severity", finding["severity"])
        finding["severity"] = lowered
        finding["severity_locked"] = True
        finding.setdefault("verification_note", MANUAL_NOTE)
    return finding


def needs_manual_verification(finding: Dict[str, Any]) -> bool:
    return bool(finding.get("needs_manual_verification")) or \
        normalize_confidence(finding.get("confidence")) == LOW
