"""
websecure.core.cve_matcher
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
CVE correlation engine (Faz 1) — the "brain" that turns the detection
inventory (Faz 0) into known-vulnerability findings.

Flow
----
    TechInventory (DetectedProduct[])          # Faz 0 output
        → dedup unique (name, version)
        → per-product cache lookup (disk, TTL)
        → online query (OSV for ecosystem libs, NVD for CPE products)
        → CVE[] with id / cvss / severity / summary / source

Design (SOLID)
--------------
  * SRP  — this module only *correlates* versions to CVEs. It does not fetch
           the target, decide exploitation, or write reports.
  * OCP  — new data sources are added as :class:`CVESource` subclasses; the
           matcher routes products to whichever source ``can_handle`` them.
  * DIP  — the matcher depends on the ``CVESource`` abstraction and an
           injectable HTTP callable, so tests run fully offline (mocked).

Privacy / networking
--------------------
  * Only product name / version / CPE ever leave the host — NEVER the target
    URL or any user data (see Privacy rules).
  * Uses ``requests`` (synchronous), which honours the global socket-level Tor
    enforcement when Tor mode is active; the httpx-async path is deliberately
    avoided (Tor socket-patch ↔ httpx-async raises "argument 1 must be str").
  * Every network call is time-bounded and the whole pass has a firm budget,
    so "no_timeout / full-power" never means "hang forever".
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .tech_inventory import (
    DetectedProduct, TechInventory, normalize_name,
    CAT_JS_LIBRARY, CAT_CMS_PLUGIN,
)

_logger = logging.getLogger(__name__)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Generic, non-identifying client label — never leak the user / project here.
_USER_AGENT = "websecure-cve-matcher/1.0"


# ---------------------------------------------------------------------------
# CVE model + severity
# ---------------------------------------------------------------------------

def severity_from_cvss(score: Optional[float]) -> str:
    """Map a CVSS base score to WebSecure's canonical severity label.

    Severity thresholds are delegated to :func:`websecure.core.cvss.cvss_to_severity`
    (the project-wide SINGLE SOURCE OF TRUTH, Madde 4) so the CVE engine can never
    diverge from the rest of the report. The only CVE-specific policy kept here is
    the ``None`` fallback: a known-but-unscored CVE stays conservative ("Medium"),
    never silently Critical and never Info.
    """
    if score is None:
        return "Medium"          # known-but-unscored → conservative, never Critical
    try:
        from websecure.core.cvss import cvss_to_severity
        return cvss_to_severity(float(score))
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.cve_matcher.severity_from_cvss", _swallowed)
        # Defensive fallback — cvss.py always available, but never crash correlation.
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        if score >= 0.1:
            return "Low"
        return "Info"


def _match_confidence(product: "DetectedProduct", db_precise: bool) -> str:
    """Grade how trustworthy a CVE↔product match is (Faz 4, FP prevention).

    ``db_precise`` is True for authoritative CPE/version-range matches (NVD) and
    False for name+version matches (OSV). A version-less product, or one whose
    version was a weak banner-only guess (low detection confidence), can never be
    "firm": the CVE may not actually apply to what is really running.
    """
    if not getattr(product, "version", None):
        return "potential"                 # keyword lookup — version not pinned
    if float(getattr(product, "confidence", 0.5) or 0.0) < 0.4:
        return "potential"                 # banner-only / weak detection
    return "firm" if db_precise else "tentative"


def _apply_provenance(cve: "CVE", product: "DetectedProduct",
                      db_precise: bool) -> "CVE":
    """Copy detection provenance from the product onto the CVE and grade the match."""
    cve.det_source = getattr(product, "source", "") or ""
    cve.det_port = getattr(product, "port", None)
    cve.det_confidence = float(getattr(product, "confidence", 0.5) or 0.0)
    cve.det_evidence = (getattr(product, "evidence", "") or "")[:300]
    cve.match_confidence = _match_confidence(product, db_precise)
    return cve


@dataclass
class CVE:
    """One known vulnerability affecting a detected product/version."""
    id: str
    product: str
    version: str = ""
    cvss: Optional[float] = None
    severity: str = "Medium"
    summary: str = ""
    source: str = ""                       # osv | nvd  (CVE DB that matched)
    references: List[str] = field(default_factory=list)
    exploit_known: bool = False           # CISA KEV — gerçekten sömürüldüğü doğrulanmış
    kev_ransomware: bool = False          # KEV: fidye yazılımı kampanyalarında kullanılıyor
    epss: Optional[float] = None          # EPSS 0..1 — 30 gün içinde sömürülme olasılığı
    cpe: Optional[str] = None
    # -- detection provenance (Faz 4): WHERE the vulnerable version came from.
    #    Distinct from ``source`` (the CVE DB). Carried through from the
    #    DetectedProduct so the report can show nmap/header/js + port + evidence.
    det_source: str = ""                   # header | body | cookie | js | nmap | cloud
    det_port: Optional[int] = None
    det_confidence: float = 0.5            # detection confidence of the version
    det_evidence: str = ""                 # raw banner/string the version came from
    # Confidence of the CVE↔product MATCH itself (Faz 4, FP prevention):
    #   firm      → authoritative CPE + version-range match (NVD), strong version
    #   tentative → name+version match (OSV), version plausible but not range-checked
    #   potential → version-less / banner-only weak guess — may not actually apply
    match_confidence: str = "tentative"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "product": self.product,
            "version": self.version,
            "cvss": self.cvss,
            "severity": self.severity,
            "summary": self.summary[:400],
            "source": self.source,
            "references": self.references[:5],
            "exploit_known": self.exploit_known,
            "kev_ransomware": self.kev_ransomware,
            "epss": self.epss,
            "cpe": self.cpe,
            "det_source": self.det_source,
            "det_port": self.det_port,
            "det_confidence": round(self.det_confidence, 3),
            "det_evidence": self.det_evidence[:300],
            "match_confidence": self.match_confidence,
        }


# ---------------------------------------------------------------------------
# HTTP seam — injectable so tests never touch the network
# ---------------------------------------------------------------------------

class HttpClient:
    """
    Minimal synchronous HTTP wrapper over ``requests`` (Tor-socket aware).
    Tests inject a fake with the same ``get_json`` / ``post_json`` interface.
    """

    # NVD kamu limiti: anahtarsız 5 istek/30 sn, anahtarlı 50/30 sn. Aralıklamadan
    # art arda sorgular 5.'den sonra 403 alıp "CVE yok" sanılıyordu.
    _NVD_GAP_NOKEY = 6.2
    _NVD_GAP_KEY = 0.7

    def __init__(self, timeout: float = 12.0, api_key: str = "") -> None:
        self.timeout = timeout
        self.api_key = api_key or ""
        self._requests = None  # lazy import so module load never requires network stack
        self._nvd_lock = threading.Lock()
        self._nvd_last = 0.0

    def _nvd_pace(self) -> None:
        gap = self._NVD_GAP_KEY if self.api_key else self._NVD_GAP_NOKEY
        with self._nvd_lock:
            wait = self._nvd_last + gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._nvd_last = time.monotonic()

    def _mod(self):
        if self._requests is None:
            import requests  # noqa: PLC0415 — lazy by design
            self._requests = requests
        return self._requests

    def _headers(self, nvd: bool = False) -> Dict[str, str]:
        h = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
        if nvd and self.api_key:
            h["apiKey"] = self.api_key
        return h

    def get_json(self, url: str, params: Optional[Dict[str, Any]] = None,
                 nvd: bool = False) -> Optional[Dict[str, Any]]:
        # NVD 403/429 = hız limiti → bir aralık bekleyip TEK kez yeniden dene.
        for attempt in range(2 if nvd else 1):
            try:
                if nvd:
                    self._nvd_pace()
                r = self._mod().get(url, params=params, headers=self._headers(nvd),
                                     timeout=self.timeout)
                if r.status_code == 200:
                    return r.json()
                _logger.debug("[CVE] GET %s → HTTP %s", url, r.status_code)
                if not (nvd and r.status_code in (403, 429, 503)):
                    break
            except Exception as exc:
                _logger.debug("[CVE] GET %s failed (try %d): %r", url, attempt + 1, exc)
        return None

    def post_json(self, url: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            r = self._mod().post(url, json=payload, headers=self._headers(),
                                  timeout=self.timeout)
            if r.status_code == 200:
                return r.json()
            _logger.debug("[CVE] POST %s → HTTP %s", url, r.status_code)
        except Exception as exc:
            _logger.debug("[CVE] POST %s failed: %r", url, exc)
        return None


# ---------------------------------------------------------------------------
# Disk cache (TTL) — same (product, version) queried at most once per TTL
# ---------------------------------------------------------------------------

class CVECache:
    """JSON-per-key disk cache with a TTL. Any failure degrades to no-cache."""

    def __init__(self, directory: Optional[str] = None, ttl_days: float = 7.0) -> None:
        self.ttl = max(0.0, ttl_days) * 86400.0
        self.dir = directory
        if self.dir:
            try:
                os.makedirs(self.dir, exist_ok=True)
            except Exception as exc:
                _logger.debug("[CVE] cache dir unusable (%r) — disabling", exc)
                self.dir = None

    @staticmethod
    def _safe_key(key: str) -> str:
        return re.sub(r"[^a-zA-Z0-9._-]", "_", key)[:120]

    def _path(self, key: str) -> Optional[str]:
        return os.path.join(self.dir, self._safe_key(key) + ".json") if self.dir else None

    def get(self, key: str) -> Optional[List[Dict[str, Any]]]:
        path = self._path(key)
        if not path or not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                blob = json.load(fh)
            if self.ttl and (time.time() - float(blob.get("ts", 0))) > self.ttl:
                return None
            return blob.get("cves")
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.cve_matcher.get", _swallowed)
            return None

    def set(self, key: str, cves: List[Dict[str, Any]]) -> None:
        path = self._path(key)
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ts": time.time(), "cves": cves}, fh)
        except Exception as exc:
            _logger.debug("[CVE] cache write failed: %r", exc)


# ---------------------------------------------------------------------------
# CVE sources (Strategy)
# ---------------------------------------------------------------------------

class CVESourceError(Exception):
    """Kaynağa ulaşılamadı / hız limiti — 'CVE yok' ile karıştırılmamalı
    (aksi halde boş sonuç TTL boyunca önbelleğe yazılıp gerçek CVE'ler gizlenir)."""


class CVESource:
    """Abstract base — a single CVE knowledge source."""
    name: str = "base"
    # Bu kaynak başarılı olursa aynı ürün için ATLANACAK kaynak adları (ör. taze
    # çevrimdışı veritabanı → yavaş çevrimiçi nvd/osv sorgusu gereksiz).
    supersedes: Tuple[str, ...] = ()

    def can_handle(self, product: DetectedProduct) -> bool:
        raise NotImplementedError

    def query(self, product: DetectedProduct) -> List[CVE]:
        raise NotImplementedError


# OSV ecosystem for the JS libraries we fingerprint (npm).
_OSV_NPM_NAMES: Dict[str, str] = {
    "jquery": "jquery",
    "bootstrap": "bootstrap",
    "angularjs": "angular",
    "angular": "@angular/core",
    "vue.js": "vue",
    "react": "react",
    "lodash": "lodash",
    "moment.js": "moment",
}


class OSVProvider(CVESource):
    """
    OSV.dev — no API key, fresh for open-source ecosystems. Used for the
    client-side JS libraries (npm ecosystem). One ``/v1/query`` per library
    (libraries are few after dedup).
    """
    name = "osv"

    def __init__(self, http: HttpClient) -> None:
        self.http = http

    def can_handle(self, product: DetectedProduct) -> bool:
        return (product.category == CAT_JS_LIBRARY
                and bool(product.version)
                and normalize_name(product.name) in _OSV_NPM_NAMES)

    def query(self, product: DetectedProduct) -> List[CVE]:
        pkg = _OSV_NPM_NAMES[normalize_name(product.name)]
        payload = {"version": product.version,
                   "package": {"name": pkg, "ecosystem": "npm"}}
        data = self.http.post_json(OSV_QUERY_URL, payload)
        if data is None:
            raise CVESourceError("osv unreachable")
        out: List[CVE] = []
        for v in data.get("vulns", []) or []:
            out.append(self._to_cve(v, product))
        return out

    @staticmethod
    def _to_cve(v: Dict[str, Any], product: DetectedProduct) -> CVE:
        # Prefer the CVE alias as the id if present.
        aliases = v.get("aliases") or []
        cve_id = next((a for a in aliases if str(a).upper().startswith("CVE-")),
                      v.get("id", "OSV-?"))
        sev_label = ""
        dbs = v.get("database_specific") or {}
        if isinstance(dbs, dict):
            sev_label = str(dbs.get("severity") or "").strip().lower()
        severity = {
            "critical": "Critical", "high": "High",
            "moderate": "Medium", "medium": "Medium", "low": "Low",
        }.get(sev_label, "Medium")
        return _apply_provenance(CVE(
            id=str(cve_id), product=product.name, version=product.version or "",
            cvss=None, severity=severity,
            summary=str(v.get("summary") or v.get("details") or "")[:400],
            source="osv",
            references=[r.get("url", "") for r in (v.get("references") or [])
                        if isinstance(r, dict) and r.get("url")],
        ), product, db_precise=False)


class NVDProvider(CVESource):
    """
    NVD API 2.0 — authoritative CPE/version-range matching with CVSS scores.
    Queries by exact CPE (``cpeName``). API key optional (raises the rate
    limit from 5 to 50 requests / 30 s); without it NVD still works, slower.
    """
    name = "nvd"

    def __init__(self, http: HttpClient, max_cves: int = 25) -> None:
        self.http = http
        self.max_cves = max_cves

    def can_handle(self, product: DetectedProduct) -> bool:
        # NVD CPE lookup needs a version-bearing CPE.
        return bool(product.cpe) and bool(product.version) \
            and product.category != CAT_CMS_PLUGIN

    def query(self, product: DetectedProduct) -> List[CVE]:
        data = self.http.get_json(
            NVD_CVE_URL, params={"cpeName": product.cpe}, nvd=True)
        if data is None:
            raise CVESourceError("nvd unreachable / rate-limited")
        out: List[CVE] = []
        for item in (data.get("vulnerabilities") or []):
            cve = self._to_cve(item.get("cve") or {}, product)
            if cve:
                out.append(cve)
        # NVD eskiden-yeniye döner; ilk N'i kesmek en yeni/kritik CVE'leri atıyordu.
        # Önce CVSS'e (yoksa yıla) göre sırala, sonra kes.
        out.sort(key=lambda c: (c.cvss if c.cvss is not None else -1.0, c.id), reverse=True)
        return out[:self.max_cves]

    @staticmethod
    def _to_cve(cve_obj: Dict[str, Any], product: DetectedProduct) -> Optional[CVE]:
        cid = cve_obj.get("id")
        if not cid:
            return None
        summary = ""
        for d in cve_obj.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en":
                summary = d.get("value", "")
                break
        score, sev = NVDProvider._best_metric(cve_obj.get("metrics") or {})
        refs = [r.get("url", "") for r in (cve_obj.get("references") or [])
                if isinstance(r, dict) and r.get("url")]
        return _apply_provenance(CVE(
            id=str(cid), product=product.name, version=product.version or "",
            cvss=score, severity=sev or severity_from_cvss(score),
            summary=summary[:400], source="nvd", references=refs,
            cpe=product.cpe), product, db_precise=True)

    @staticmethod
    def _best_metric(metrics: Dict[str, Any]):
        """Pick the highest-priority CVSS metric NVD returned."""
        # V40: 2024+ CVE'lerin bir kısmında NVD yalnız CVSS 4.0 verir.
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if arr and isinstance(arr, list):
                data = arr[0].get("cvssData") or {}
                score = data.get("baseScore")
                sev = (arr[0].get("baseSeverity")
                       or data.get("baseSeverity") or "")
                try:
                    score = float(score) if score is not None else None
                except (TypeError, ValueError):
                    score = None
                sev = str(sev).title() if sev else ""
                if sev == "Informational":
                    sev = "Info"
                return score, sev
        return None, ""


# ---------------------------------------------------------------------------
# Exploit-intelligence enrichment (CISA KEV + EPSS) — API-KEY-FREE public feeds
# ---------------------------------------------------------------------------
# Neden: CVSS "ne kadar kötü" der; "GERÇEKTEN sömürülüyor mu / ne olasılıkla"
# demez. CISA KEV = vahşi-doğada sömürüldüğü DOĞRULANMIŞ CVE kataloğu (otorite).
# EPSS = 30 gün içinde sömürülme OLASILIĞI (0..1). İkisi de anahtarsız kamu
# beslemesi; disk-önbellekli; çevrimdışıyken/erişilemezken sessizce NO-OP
# (asla korelasyonu çökertmez, asla sahte "sömürülüyor" demez).

KEV_FEED_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json")
EPSS_QUERY_URL = "https://api.first.org/data/v1/epss"

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


class KEVCatalog:
    """CISA Known Exploited Vulnerabilities — anahtarsız kamu kataloğu.

    Üç kaynak, sırayla: (1) kullanıcının verdiği YEREL dosya (``kev_file`` —
    CISA'nın ``known_exploited_vulnerabilities.json``'unu bir kez indirip yol
    verin; ağ/bot-filtresi gerekmez, en güvenilir yol), (2) disk önbelleği (TTL),
    (3) çevrimiçi besleme (CISA bazı istemcileri 403'le reddedebilir → sessizce
    atlanır). Hiçbiri yoksa küme boştur → ``is_known_exploited`` False (NO-OP).
    """

    def __init__(self, http: HttpClient, cache_dir: Optional[str] = None,
                 ttl_days: float = 1.0, online: bool = True,
                 kev_file: Optional[str] = None) -> None:
        self.http = http
        self.ttl = max(0.0, ttl_days) * 86400.0
        self.online = online
        self.kev_file = kev_file or ""
        self._path = (os.path.join(cache_dir, "cisa_kev.json")
                      if cache_dir else None)
        self._ids: Optional[Dict[str, Dict[str, Any]]] = None  # id -> {ransomware}
        self._lock = threading.Lock()

    @staticmethod
    def _parse_feed(data: Any) -> Optional[Dict[str, Dict[str, Any]]]:
        """CISA KEV JSON gövdesini {id: {ransomware}} eşlemesine çevirir."""
        if not isinstance(data, dict) or "vulnerabilities" not in data:
            return None
        ids: Dict[str, Dict[str, Any]] = {}
        for v in data.get("vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            cid = str(v.get("cveID") or "").upper().strip()
            if _CVE_ID_RE.match(cid):
                rw = str(v.get("knownRansomwareCampaignUse") or "").strip().lower()
                ids[cid] = {"ransomware": rw == "known"}
        return ids

    def _load_file(self) -> Optional[Dict[str, Any]]:
        """Kullanıcının verdiği ham CISA KEV dosyasını okur (TTL uygulanmaz)."""
        if not self.kev_file or not os.path.isfile(self.kev_file):
            return None
        try:
            with open(self.kev_file, "r", encoding="utf-8") as fh:
                ids = self._parse_feed(json.load(fh))
            if ids is None:
                _logger.warning("[KEV] kev_file beklenen biçimde değil: %s", self.kev_file)
                return None
            return {"ts": time.time(), "ids": ids}
        except Exception as exc:
            _logger.warning("[KEV] kev_file okunamadı (%s): %r", self.kev_file, exc)
            return None

    def _load_cached(self) -> Optional[Dict[str, Any]]:
        if not self._path or not os.path.isfile(self._path):
            return None
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                blob = json.load(fh)
            if self.ttl and (time.time() - float(blob.get("ts", 0))) > self.ttl:
                return None
            return blob
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.cve_matcher._load_cached", _swallowed)
            return None

    def _fetch_and_cache(self) -> Optional[Dict[str, Any]]:
        if not self.online:
            return None
        ids = self._parse_feed(self.http.get_json(KEV_FEED_URL))
        if ids is None:
            return None
        blob = {"ts": time.time(), "ids": ids}
        if self._path:
            try:
                with open(self._path, "w", encoding="utf-8") as fh:
                    json.dump(blob, fh)
            except Exception as exc:
                _logger.debug("[KEV] cache write failed: %r", exc)
        return blob

    def _ensure(self) -> Dict[str, Dict[str, Any]]:
        if self._ids is not None:
            return self._ids
        with self._lock:
            if self._ids is not None:
                return self._ids
            blob = self._load_file() or self._load_cached()
            if blob is None:
                blob = self._fetch_and_cache()
            self._ids = (blob or {}).get("ids") or {}
            if self._ids:
                _logger.info("[KEV] %d known-exploited CVE yüklendi", len(self._ids))
            else:
                _logger.debug("[KEV] katalog boş (çevrimdışı/erişilemez) — NO-OP")
            return self._ids

    def is_known_exploited(self, cve_id: str) -> bool:
        return str(cve_id or "").upper() in self._ensure()

    def is_ransomware(self, cve_id: str) -> bool:
        meta = self._ensure().get(str(cve_id or "").upper())
        return bool(meta and meta.get("ransomware"))


class EPSSProvider:
    """FIRST.org EPSS skorları — anahtarsız. Verilen CVE id'leri için 0..1
    olasılık döndürür (toplu sorgu, disk-önbellekli, çevrimdışı-güvenli)."""

    _BATCH = 100

    def __init__(self, http: HttpClient, cache_dir: Optional[str] = None,
                 ttl_days: float = 1.0, online: bool = True) -> None:
        self.http = http
        self.ttl = max(0.0, ttl_days) * 86400.0
        self.online = online
        self._path = (os.path.join(cache_dir, "epss_scores.json")
                      if cache_dir else None)
        self._cache: Optional[Dict[str, float]] = None
        self._lock = threading.Lock()

    def _load(self) -> Dict[str, float]:
        if self._cache is not None:
            return self._cache
        with self._lock:
            if self._cache is not None:
                return self._cache
            self._cache = {}
            if self._path and os.path.isfile(self._path):
                try:
                    with open(self._path, "r", encoding="utf-8") as fh:
                        blob = json.load(fh)
                    if not (self.ttl and (time.time() - float(blob.get("ts", 0))) > self.ttl):
                        self._cache = {str(k).upper(): float(v)
                                       for k, v in (blob.get("scores") or {}).items()}
                except Exception as _swallowed:
                    _logger.debug("%s yutuldu: %r", "core.cve_matcher._load", _swallowed)
                    self._cache = {}
            return self._cache

    def _save(self) -> None:
        if not self._path or self._cache is None:
            return
        try:
            with open(self._path, "w", encoding="utf-8") as fh:
                json.dump({"ts": time.time(), "scores": self._cache}, fh)
        except Exception as exc:
            _logger.debug("[EPSS] cache write failed: %r", exc)

    def scores(self, cve_ids: List[str]) -> Dict[str, float]:
        want = [c.upper() for c in cve_ids if _CVE_ID_RE.match(str(c or ""))]
        if not want:
            return {}
        cache = self._load()
        missing = [c for c in want if c not in cache]
        if missing and self.online:
            for i in range(0, len(missing), self._BATCH):
                chunk = missing[i:i + self._BATCH]
                data = self.http.get_json(EPSS_QUERY_URL, params={"cve": ",".join(chunk)})
                if not isinstance(data, dict):
                    continue
                for row in data.get("data") or []:
                    if not isinstance(row, dict):
                        continue
                    cid = str(row.get("cve") or "").upper()
                    try:
                        cache[cid] = float(row.get("epss"))
                    except (TypeError, ValueError):
                        continue
            self._save()
        return {c: cache[c] for c in want if c in cache}


def enrich_with_exploit_intel(matches: Dict[str, List["CVE"]],
                              kev: Optional[KEVCatalog],
                              epss: Optional[EPSSProvider]) -> Dict[str, List["CVE"]]:
    """Eşleşen tüm CVE'leri KEV (exploit_known/ransomware) ve EPSS (olasılık) ile
    zenginleştirir. kev/epss None ise ya da beslemeler boşsa hiçbir şeyi bozmaz."""
    all_ids = sorted({c.id for cves in matches.values() for c in cves
                      if _CVE_ID_RE.match(str(c.id or ""))})
    if not all_ids:
        return matches
    epss_map: Dict[str, float] = {}
    if epss is not None:
        try:
            epss_map = epss.scores(all_ids)
        except Exception as exc:
            _logger.debug("[EPSS] enrich failed: %r", exc)
    for cves in matches.values():
        for c in cves:
            cid = str(c.id or "").upper()
            if kev is not None:
                try:
                    if kev.is_known_exploited(cid):
                        c.exploit_known = True
                        c.kev_ransomware = kev.is_ransomware(cid)
                except Exception as exc:
                    _logger.debug("[KEV] enrich failed for %s: %r", cid, exc)
            if cid in epss_map:
                c.epss = epss_map[cid]
    return matches


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------

class CVEMatcher:
    """
    Routes each detected product to the sources that ``can_handle`` it, with
    dedup, per-product caching and a firm overall time budget.
    """

    def __init__(self, sources: List[CVESource],
                 cache: Optional[CVECache] = None,
                 budget_seconds: float = 60.0,
                 max_products: int = 50,
                 kev: Optional[KEVCatalog] = None,
                 epss: Optional[EPSSProvider] = None) -> None:
        self.sources = sources
        self.cache = cache
        self.budget = max(1.0, budget_seconds)
        self.max_products = max(1, max_products)
        self.kev = kev
        self.epss = epss

    @staticmethod
    def _key(product: DetectedProduct) -> str:
        return f"{normalize_name(product.name)}@{product.version or '*'}"

    def match(self, inventory: TechInventory) -> Dict[str, List[CVE]]:
        """Return {product-key: [CVE, …]} for every version-bearing product."""
        results: Dict[str, List[CVE]] = {}
        started = time.time()
        # Dedup: unique (name, version); versioned products first.
        seen: Dict[str, DetectedProduct] = {}
        for p in inventory.versioned():
            seen.setdefault(self._key(p), p)

        for i, (key, product) in enumerate(seen.items()):
            if i >= self.max_products:
                _logger.info("[CVE] max_products (%d) reached", self.max_products)
                break
            if time.time() - started > self.budget:
                _logger.info("[CVE] budget (%.0fs) reached — stopping", self.budget)
                break
            cves = self._lookup_one(key, product)
            if cves:
                results[key] = cves
        _logger.info("[CVE] %d product(s) → %d with known CVEs",
                     len(seen), len(results))
        # Exploit-istihbaratı zenginleştirme (KEV/EPSS) — anahtarsız, NO-OP güvenli.
        if (self.kev is not None or self.epss is not None) and results:
            try:
                enrich_with_exploit_intel(results, self.kev, self.epss)
            except Exception as exc:
                _logger.debug("[CVE] exploit-intel enrich skipped: %r", exc)
        return results

    def _lookup_one(self, key: str, product: DetectedProduct) -> List[CVE]:
        if self.cache is not None:
            cached = self.cache.get(key)
            if cached is not None:
                return self._attach_provenance([
                    CVE(**{k: v for k, v in d.items() if k in CVE.__dataclass_fields__})
                    for d in cached], product)
        out: List[CVE] = []
        failed = False
        covered: set = set()
        for src in self.sources:
            if src.name in covered:
                continue
            try:
                if src.can_handle(product):
                    out.extend(src.query(product))
                    covered.update(getattr(src, "supersedes", ()) or ())
            except Exception as exc:
                failed = True
                _logger.debug("[CVE] source %s failed for %s: %r", src.name, key, exc)
        # Dedup CVEs by id (an id may come from both OSV and NVD).
        deduped: Dict[str, CVE] = {}
        for c in out:
            if c.id not in deduped or (c.cvss is not None and deduped[c.id].cvss is None):
                deduped[c.id] = c
        final = list(deduped.values())
        # Kaynak hatası varken önbelleğe yazma: kısmi/boş sonuç TTL boyunca kalır.
        if self.cache is not None and not failed:
            self.cache.set(key, [c.to_dict() for c in final])
        return self._attach_provenance(final, product)

    @staticmethod
    def _attach_provenance(cves: List[CVE], product: DetectedProduct) -> List[CVE]:
        """Overlay THIS scan's detection provenance onto every CVE (Faz 4).

        Provenance (where/how the version was detected, with what confidence)
        belongs to the current scan, not to the CVE record — so it is applied
        here, AFTER cache retrieval too, rather than baked in at parse time.
        ``db_precise`` is recovered from the CVE's own ``source`` ("nvd" =
        authoritative CPE/version-range match → eligible for "firm").
        """
        for c in cves:
            _apply_provenance(c, product, db_precise=(c.source in ("nvd", "nvd-offline")))
        return cves


# ---------------------------------------------------------------------------
# Factory — builds a matcher from config (used by the scan wiring)
# ---------------------------------------------------------------------------

def _build_offline_source(cfg: Dict[str, Any], cve_cfg: Dict[str, Any]) -> Optional[CVESource]:
    """Yerel CVE veritabanı varsa sağlayıcısını kurar; yoksa/bozuksa None (sessiz düşüş)."""
    if not bool(cve_cfg.get("use_offline_db", True)):
        return None
    try:
        from .cve_offline import OfflineCVEDB, OfflineCVEProvider, default_db_path
        db = OfflineCVEDB.open(default_db_path(cfg))
    except Exception as exc:
        _logger.debug("[CVE] çevrimdışı veritabanı kullanılamadı: %r", exc)
        return None
    if db is None:
        return None
    max_age = float(cve_cfg.get("offline_max_age_days", 30) or 30)
    age = db.age_days()
    fresh = age is not None and age <= max_age
    _logger.info("[CVE] çevrimdışı veritabanı: %s (yaş %s gün%s)", db.path,
                 "?" if age is None else f"{age:.1f}", "" if fresh else " — BAYAT, çevrimiçi de sorulacak")
    return OfflineCVEProvider(db, fresh=fresh)


def offline_db_available(config: Optional[Dict[str, Any]] = None) -> bool:
    """Kullanılabilir bir çevrimdışı CVE veritabanı var mı (dosya + şema)."""
    try:
        from .cve_offline import OfflineCVEDB, default_db_path
        return OfflineCVEDB.open(default_db_path(config or {})) is not None
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "core.cve_matcher.offline_db_available", _swallowed)
        return False


def cve_lookup_possible(config: Optional[Dict[str, Any]] = None) -> bool:
    """CVE korelasyonu yapılabilir mi: etkin VE (çevrimiçi izinli YA DA yerel veritabanı var).

    ``online=false`` artık "CVE hiç yok" demek değil: çevrimdışı veritabanı varsa
    internetsiz eşleştirme yapılır (main + phases ön-kapıları bunu kullanır).
    """
    cfg = config if isinstance(config, dict) else {}
    cve_cfg = ((cfg.get("offensive") or {}).get("cve")) or {}
    if not cve_cfg.get("enabled", True):
        return False
    if cve_cfg.get("online", True):
        return True
    return bool(cve_cfg.get("use_offline_db", True)) and offline_db_available(cfg)


def build_matcher(config: Optional[Dict[str, Any]] = None,
                  cache_dir: Optional[str] = None) -> CVEMatcher:
    """
    Build a :class:`CVEMatcher` from the ``offensive.cve.*`` config block.
    Reads the NVD API key from config or the ``NVD_API_KEY`` env var.
    """
    cfg = (config or {})
    cve_cfg = (((cfg.get("offensive") or {}).get("cve")) or {}) if isinstance(cfg, dict) else {}
    api_key = str(cve_cfg.get("nvd_api_key") or os.environ.get("NVD_API_KEY", "") or "")
    timeout = float(cve_cfg.get("http_timeout", 12.0) or 12.0)
    budget = float(cve_cfg.get("budget_seconds", 60.0) or 60.0)
    max_products = int(cve_cfg.get("max_products", 50) or 50)
    ttl_days = float(cve_cfg.get("cache_ttl_days", 7.0) or 7.0)
    online = bool(cve_cfg.get("online", True))
    # KEV/EPSS besleme önbellek tazeliği (gün) — hızlı değişir, kısa TTL.
    intel_ttl = float(cve_cfg.get("exploit_intel_ttl_days", 1.0) or 1.0)
    want_kev = bool(cve_cfg.get("use_kev", True))
    want_epss = bool(cve_cfg.get("use_epss", True))
    kev_file = str(cve_cfg.get("kev_file") or os.environ.get("WS_KEV_FILE", "") or "")

    http = HttpClient(timeout=timeout, api_key=api_key)
    sources: List[CVESource] = []
    # Çevrimdışı veritabanı (``websecure cve-db update``) — varsa İLK sorulur; tazeyse
    # (offline_max_age_days) aynı ürün için çevrimiçi nvd/osv atlanır.
    offline = _build_offline_source(cfg, cve_cfg)
    if offline is not None:
        sources.append(offline)
    # online=false → yalnız yerel kaynak. (Eskiden bu bayrak yalnız KEV/EPSS'yi
    # kapatıyor, OSV/NVD yine internete çıkıyordu.)
    if online:
        sources += [OSVProvider(http), NVDProvider(http)]
    cache = CVECache(cache_dir, ttl_days=ttl_days) if cache_dir else None
    # KEV/EPSS: anahtarsız kamu beslemeleri; çevrimdışıyken/erişilemezken NO-OP.
    kev = (KEVCatalog(http, cache_dir=cache_dir, ttl_days=intel_ttl, online=online,
                      kev_file=kev_file)
           if want_kev else None)
    epss = (EPSSProvider(http, cache_dir=cache_dir, ttl_days=intel_ttl, online=online)
            if want_epss else None)
    return CVEMatcher(sources, cache=cache, budget_seconds=budget,
                      max_products=max_products, kev=kev, epss=epss)


__all__ = [
    "CVE", "severity_from_cvss",
    "HttpClient", "CVECache",
    "CVESource", "CVESourceError", "OSVProvider", "NVDProvider",
    "KEVCatalog", "EPSSProvider", "enrich_with_exploit_intel",
    "CVEMatcher", "build_matcher", "cve_lookup_possible", "offline_db_available",
    "OSV_QUERY_URL", "NVD_CVE_URL", "KEV_FEED_URL", "EPSS_QUERY_URL",
]
