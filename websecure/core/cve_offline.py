"""
websecure.core.cve_offline
~~~~~~~~~~~~~~~~~~~~~~~~~~
Çevrimdışı CVE veritabanı — anahtarsız, internet gerektirmeyen CVE eşleştirme.

Neden: NVD API anahtarsız 5 istek/30 sn ile sınırlı (ürün başına ~6 sn), Tor
altında ya da hava boşluklu (air-gapped) ortamda hiç çalışmaz. Bu modül NVD'nin
resmi JSON 2.0 yıllık beslemelerini ve OSV'nin npm arşivini BİR KEZ indirip
yerel bir SQLite dosyasına kurar; tarama sırasında ağ isteği atmadan eşleştirir.

Bileşenler (SRP):
  * :func:`version_key` / :func:`version_matches` — NVD/OSV sürüm aralığı mantığı.
  * :func:`iter_json_array` — yüzlerce MB'lık beslemeyi belleğe almadan akışla
    ayrıştırır (json.load 2-3 GB RAM isterdi).
  * :class:`OfflineCVEDB` — salt-okunur sorgu katmanı (thread-safe).
  * :class:`OfflineCVEProvider` — ``cve_matcher.CVESource`` uygulaması (DIP:
    matcher kaynağın çevrimiçi/çevrimdışı olduğunu bilmez).
  * :class:`OfflineCVEBuilder` — indir + doğrula (sha256) + kur; artımlı: NVD'nin
    yıllık ``.meta`` özeti değişmeyen yıl yeniden indirilmez.

Kayıtlar NVD/OSV'nin KENDİ biçiminde (sıkıştırılmış) saklanır → CVE nesnesine
çeviri çevrimiçi sağlayıcıların ``_to_cve`` ayrıştırıcılarıyla yapılır (tek kaynak).
CLI: ``websecure cve-db update`` / ``websecure cve-db status``.
"""
from __future__ import annotations

import codecs
import gzip
import hashlib
import json
import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
import zipfile
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from .cve_matcher import (
    CVE, CVESource, NVDProvider, OSVProvider, _OSV_NPM_NAMES, _apply_provenance,
)
from .tech_inventory import CAT_CMS_PLUGIN, CAT_JS_LIBRARY, DetectedProduct, normalize_name

_logger = logging.getLogger(__name__)

NVD_FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta"
OSV_NPM_ZIP_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
NVD_FIRST_YEAR = 2002
SCHEMA_VERSION = "1"
_USER_AGENT = "websecure-cve-offline/1.0"   # kimliksiz, genel istemci etiketi
_SUMMARY_MAX = 400
_REFS_MAX = 5


# ---------------------------------------------------------------------------
# Sürüm karşılaştırma (NVD versionStart/End*, OSV introduced/fixed)
# ---------------------------------------------------------------------------

_VTOKEN_RX = re.compile(r"\d+|[a-z]+")
# Ön-sürüm etiketleri sürümün KENDİSİNDEN küçüktür: 1.2rc1 < 1.2 < 1.2.1
_PRE_RANK = {"dev": -5, "snapshot": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3,
             "pre": -2, "preview": -2, "m": -2, "rc": -1, "cr": -1}
# Bileşen sınıfları: ön-sürüm < (dolgu/son) < harf-ek (1.1.1k) < sayı
_K_PRE, _K_END, _K_ALPHA, _K_NUM = 0, 1, 2, 3


def version_key(version: str) -> Tuple[Tuple[int, Any], ...]:
    """Karşılaştırılabilir sürüm anahtarı. ``1.2 == 1.2.0``, ``1.2rc1 < 1.2``,
    ``1.1.1 < 1.1.1k < 1.1.1l`` (OpenSSL), ``v2`` önekini yok sayar."""
    v = str(version or "").strip().lower()
    if v.startswith("v") and v[1:2].isdigit():
        v = v[1:]
    parts: List[Tuple[int, Any]] = []
    for tok in _VTOKEN_RX.findall(v):
        if tok.isdigit():
            parts.append((_K_NUM, int(tok)))
        elif tok in _PRE_RANK:
            parts.append((_K_PRE, _PRE_RANK[tok]))
        else:
            parts.append((_K_ALPHA, tok))
    while parts and parts[-1] == (_K_NUM, 0):   # 1.2.0 → 1.2
        parts.pop()
    return tuple(parts)


def _vcmp(a: str, b: str) -> int:
    ka, kb = version_key(a), version_key(b)
    pad = (_K_END, 0)
    for i in range(max(len(ka), len(kb))):
        x = ka[i] if i < len(ka) else pad
        y = kb[i] if i < len(kb) else pad
        if x != y:
            return -1 if x < y else 1
    return 0


def version_matches(version: str, exact: str = "", si: str = "", se: str = "",
                    ei: str = "", ee: str = "") -> bool:
    """NVD cpeMatch uygulanabilirliği: tam sürüm ya da [start, end] aralığı.

    ``exact`` "*" / boş ve hiç aralık yoksa ürünün TÜM sürümleri etkilenir
    (NVD'nin kendi ``cpeName`` sorgusu da bunları döndürür). "-" (N/A) eşleşmez.
    """
    if not version:
        return False
    if exact == "-":
        return False
    if exact and exact != "*":
        return _vcmp(version, exact) == 0
    if si and _vcmp(version, si) < 0:
        return False
    if se and _vcmp(version, se) <= 0:
        return False
    if ei and _vcmp(version, ei) > 0:
        return False
    if ee and _vcmp(version, ee) >= 0:
        return False
    return True


def osv_version_affected(version: str, affected: Iterable[Dict[str, Any]]) -> bool:
    """OSV ``affected`` girdilerinde sürüm etkileniyor mu (açık liste + SEMVER/ECOSYSTEM aralıkları)."""
    for aff in affected or []:
        if not isinstance(aff, dict):
            continue
        if any(_vcmp(version, str(v)) == 0 for v in (aff.get("versions") or [])):
            return True
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict) or rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            intro: Optional[str] = None
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                elif "fixed" in ev and intro is not None:
                    if _vcmp(version, intro) >= 0 and _vcmp(version, str(ev["fixed"])) < 0:
                        return True
                    intro = None
                elif "last_affected" in ev and intro is not None:
                    if _vcmp(version, intro) >= 0 and _vcmp(version, str(ev["last_affected"])) <= 0:
                        return True
                    intro = None
            if intro is not None and _vcmp(version, intro) >= 0:   # açık uçlu: düzeltme yok
                return True
    return False


# ---------------------------------------------------------------------------
# Akışlı JSON dizi ayrıştırıcı
# ---------------------------------------------------------------------------

def iter_json_array(read_text: Callable[[], str], key: str) -> Iterator[Dict[str, Any]]:
    """``{"…": …, "<key>": [ {...}, {...} ]}`` gövdesindeki dizi öğelerini tek tek verir.

    ``read_text()`` her çağrıda bir sonraki metin parçasını, bitince "" döndürür.
    Bellekte yalnız işlenmemiş kuyruk + tek öğe tutulur.
    """
    dec = json.JSONDecoder()
    buf, pos, eof = "", 0, False

    def fill() -> None:
        nonlocal buf, pos, eof
        data = read_text()
        if not data:
            eof = True
        buf, pos = buf[pos:] + data, 0

    marker = f'"{key}"'
    while True:                                    # dizinin başlangıcını bul
        i = buf.find(marker)
        j = buf.find("[", i + len(marker)) if i >= 0 else -1
        if j >= 0:
            pos = j + 1
            break
        if eof:
            return
        keep = buf[-(len(marker) + 8):] if i < 0 else buf[i:]
        buf, pos = keep, 0
        fill()
    while True:
        while True:                                # boşluk ve virgülleri atla
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf):
                break
            if eof:
                return
            fill()
        if buf[pos] == "]":
            return
        try:
            obj, end = dec.raw_decode(buf, pos)
        except json.JSONDecodeError:
            if eof:
                raise
            fill()
            continue
        pos = end
        if isinstance(obj, dict):
            yield obj


class _HashingGzipText:
    """gzip akışını UTF-8 metin parçaları olarak verir; açık baytların sha256'sını tutar."""

    def __init__(self, path: str, chunk: int = 1 << 20) -> None:
        self._fh = gzip.open(path, "rb")
        self._dec = codecs.getincrementaldecoder("utf-8")()
        self._chunk = chunk
        self.sha256 = hashlib.sha256()

    def read(self) -> str:
        b = self._fh.read(self._chunk)
        self.sha256.update(b)
        return self._dec.decode(b, final=not b)

    def drain(self) -> None:
        while self.read():
            pass

    def close(self) -> None:
        self._fh.close()


# ---------------------------------------------------------------------------
# Kayıt sıkıştırma (NVD/OSV biçimi korunur → _to_cve aynen çalışır)
# ---------------------------------------------------------------------------

def _compact_nvd(cve: Dict[str, Any]) -> Dict[str, Any]:
    desc = next((d for d in (cve.get("descriptions") or [])
                 if isinstance(d, dict) and d.get("lang") == "en"), None)
    metrics: Dict[str, Any] = {}
    for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        arr = (cve.get("metrics") or {}).get(k)
        if arr and isinstance(arr, list):
            m = arr[0] or {}
            data = m.get("cvssData") or {}
            metrics[k] = [{"baseSeverity": m.get("baseSeverity"),
                           "cvssData": {"baseScore": data.get("baseScore"),
                                        "baseSeverity": data.get("baseSeverity")}}]
            break
    return {"id": cve.get("id"),
            "descriptions": ([{"lang": "en", "value": str(desc.get("value", ""))[:_SUMMARY_MAX]}]
                             if desc else []),
            "metrics": metrics,
            "references": [{"url": r.get("url")} for r in (cve.get("references") or [])[:_REFS_MAX]
                           if isinstance(r, dict) and r.get("url")]}


def _nvd_matches(cve: Dict[str, Any]) -> Iterator[Tuple[str, str, str, str, str, str, str]]:
    """Savunmasız (vulnerable=true) cpeMatch girdileri → (vendor, product, version, si, se, ei, ee)."""
    for conf in cve.get("configurations") or []:
        for node in (conf or {}).get("nodes") or []:
            for m in (node or {}).get("cpeMatch") or []:
                if not isinstance(m, dict) or not m.get("vulnerable"):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                if len(parts) < 6 or parts[0] != "cpe" or parts[2] not in ("a", "o"):
                    continue
                yield (parts[3].lower(), parts[4].lower(), parts[5],
                       m.get("versionStartIncluding") or "", m.get("versionStartExcluding") or "",
                       m.get("versionEndIncluding") or "", m.get("versionEndExcluding") or "")


def _compact_osv(rec: Dict[str, Any], pkg: str) -> Dict[str, Any]:
    affected = [a for a in (rec.get("affected") or [])
                if isinstance(a, dict) and ((a.get("package") or {}).get("name") == pkg)]
    dbs = rec.get("database_specific") or {}
    return {"id": rec.get("id"), "aliases": rec.get("aliases") or [],
            "summary": str(rec.get("summary") or rec.get("details") or "")[:_SUMMARY_MAX],
            "database_specific": {"severity": dbs.get("severity")} if isinstance(dbs, dict) else {},
            "references": [{"url": r.get("url")} for r in (rec.get("references") or [])[:_REFS_MAX]
                           if isinstance(r, dict) and r.get("url")],
            "affected": [{"versions": a.get("versions") or [], "ranges": a.get("ranges") or []}
                         for a in affected]}


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)",
    "CREATE TABLE IF NOT EXISTS nvd_cve(id TEXT PRIMARY KEY, blob TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS nvd_match(cve_id TEXT NOT NULL, vendor TEXT NOT NULL,"
    " product TEXT NOT NULL, version TEXT, vsi TEXT, vse TEXT, vei TEXT, vee TEXT)",
    "CREATE INDEX IF NOT EXISTS ix_match_vp ON nvd_match(vendor, product)",
    "CREATE INDEX IF NOT EXISTS ix_match_cve ON nvd_match(cve_id)",
    "CREATE TABLE IF NOT EXISTS osv(pkg TEXT NOT NULL, id TEXT NOT NULL, blob TEXT NOT NULL,"
    " PRIMARY KEY(pkg, id))",
)


def default_db_path(config: Optional[Dict[str, Any]] = None) -> str:
    """Öncelik: ``offensive.cve.offline_db`` → ``WS_CVE_DB`` env → kullanıcı veri dizini."""
    cve_cfg = ((((config or {}).get("offensive") or {}).get("cve")) or {}) \
        if isinstance(config, dict) else {}
    explicit = str(cve_cfg.get("offline_db") or os.environ.get("WS_CVE_DB", "") or "")
    if explicit:
        return os.path.expanduser(explicit)
    from websecure.core.paths import cve_db_path
    return str(cve_db_path())


# ---------------------------------------------------------------------------
# Sorgu katmanı + CVESource
# ---------------------------------------------------------------------------

class OfflineCVEDB:
    """Salt-okunur SQLite sorgu katmanı. Dosya yoksa/bozuksa ``open`` None döndürür."""

    def __init__(self, conn: sqlite3.Connection, path: str) -> None:
        self._conn = conn
        self._lock = threading.Lock()
        self.path = path

    @classmethod
    def open(cls, path: str) -> Optional["OfflineCVEDB"]:
        if not path or not os.path.isfile(path):
            return None
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
            if conn.execute("SELECT v FROM meta WHERE k='schema'").fetchone() is None:
                conn.close()
                return None
            return cls(conn, path)
        except sqlite3.Error as exc:
            _logger.warning("[CVE-offline] veritabanı açılamadı (%s): %r", path, exc)
            return None

    def meta(self, key: str) -> str:
        with self._lock:
            row = self._conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return str(row[0]) if row else ""

    def age_days(self) -> Optional[float]:
        try:
            return (time.time() - float(self.meta("built_at"))) / 86400.0
        except ValueError:
            return None

    def nvd_for(self, vendor: str, product: str, version: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cve_id, version, vsi, vse, vei, vee FROM nvd_match WHERE vendor=? AND product=?",
                (vendor.lower(), product.lower())).fetchall()
            ids = sorted({r[0] for r in rows if version_matches(version, *[c or "" for c in r[1:]])})
            blobs: List[Dict[str, Any]] = []
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                q = f"SELECT blob FROM nvd_cve WHERE id IN ({','.join('?' * len(chunk))})"
                blobs.extend(json.loads(b) for (b,) in self._conn.execute(q, chunk))
        return blobs

    def osv_for(self, pkg: str, version: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT blob FROM osv WHERE pkg=?", (pkg,)).fetchall()
        recs = (json.loads(b) for (b,) in rows)
        return [r for r in recs if osv_version_affected(version, r.get("affected") or [])]

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            n_cve = self._conn.execute("SELECT COUNT(*) FROM nvd_cve").fetchone()[0]
            n_match = self._conn.execute("SELECT COUNT(*) FROM nvd_match").fetchone()[0]
            n_osv = self._conn.execute("SELECT COUNT(*) FROM osv").fetchone()[0]
        return {"path": self.path, "nvd_cves": n_cve, "cpe_matches": n_match, "osv_advisories": n_osv,
                "age_days": self.age_days(), "years": self.meta("years")}


class OfflineCVEProvider(CVESource):
    """Yerel veritabanından NVD (CPE/sürüm aralığı) + OSV (npm) eşleştirmesi — ağ yok.

    ``supersedes``: veritabanı tazeyse aynı ürün için çevrimiçi ``nvd``/``osv``
    sorgusu ATLANIR (anahtarsız NVD ürün başına ~6 sn bekletiyordu).
    """
    name = "offline"

    def __init__(self, db: OfflineCVEDB, max_cves: int = 25, fresh: bool = True) -> None:
        self.db = db
        self.max_cves = max_cves
        self.supersedes: Tuple[str, ...] = ("nvd", "osv") if fresh else ()

    @staticmethod
    def _nvd_ok(p: DetectedProduct) -> bool:
        return bool(p.cpe) and bool(p.version) and p.category != CAT_CMS_PLUGIN

    @staticmethod
    def _osv_ok(p: DetectedProduct) -> bool:
        return (p.category == CAT_JS_LIBRARY and bool(p.version)
                and normalize_name(p.name) in _OSV_NPM_NAMES)

    def can_handle(self, product: DetectedProduct) -> bool:
        return self._nvd_ok(product) or self._osv_ok(product)

    def query(self, product: DetectedProduct) -> List[CVE]:
        out: List[CVE] = []
        if self._nvd_ok(product):
            parts = str(product.cpe).split(":")
            if len(parts) >= 6:
                for blob in self.db.nvd_for(parts[3], parts[4], product.version or ""):
                    c = NVDProvider._to_cve(blob, product)
                    if c is not None:
                        c.source = "nvd-offline"
                        out.append(_apply_provenance(c, product, db_precise=True))
                out.sort(key=lambda c: (c.cvss if c.cvss is not None else -1.0, c.id), reverse=True)
                out = out[:self.max_cves]
        if self._osv_ok(product):
            pkg = _OSV_NPM_NAMES[normalize_name(product.name)]
            for rec in self.db.osv_for(pkg, product.version or ""):
                c = OSVProvider._to_cve(rec, product)
                c.source = "osv-offline"
                out.append(c)
        return out


# ---------------------------------------------------------------------------
# Kurucu (indir + doğrula + kur)
# ---------------------------------------------------------------------------

class OfflineCVEBuilder:
    """NVD yıllık beslemeleri + OSV npm arşivinden SQLite veritabanını kurar/günceller.

    Artımlı: her yılın ``.meta`` sha256'sı saklanır; değişmeyen yıl atlanır. Bir
    yıl tek transaction'da yazılır — indirme/sha256 hatasında o yıl ESKİ hâliyle kalır.
    """

    def __init__(self, db_path: str, timeout: float = 60.0,
                 progress: Optional[Callable[[str], None]] = None) -> None:
        self.db_path = db_path
        self.timeout = timeout
        self.progress = progress or (lambda msg: _logger.info("[CVE-offline] %s", msg))

    # -- ağ -------------------------------------------------------------------
    def _get(self, url: str, **kw: Any) -> Any:
        import requests                      # soket-seviyesi Tor zorlamasına uyar
        return requests.get(url, timeout=self.timeout, headers={"User-Agent": _USER_AGENT}, **kw)

    def _download(self, url: str, dest: str) -> None:
        with self._get(url, stream=True) as r:
            r.raise_for_status()
            with open(dest, "wb") as fh:
                for chunk in r.iter_content(chunk_size=1 << 20):
                    if chunk:
                        fh.write(chunk)

    def _meta(self, year: str) -> Dict[str, str]:
        r = self._get(NVD_META_URL.format(year=year))
        r.raise_for_status()
        out: Dict[str, str] = {}
        for line in (r.text or "").splitlines():
            k, _, v = line.partition(":")
            if k.strip():
                out[k.strip()] = v.strip()
        return out

    # -- kurulum --------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        for stmt in _SCHEMA:
            conn.execute(stmt)
        conn.execute("INSERT OR REPLACE INTO meta VALUES('schema', ?)", (SCHEMA_VERSION,))
        conn.commit()
        return conn

    @staticmethod
    def _get_meta(conn: sqlite3.Connection, key: str) -> str:
        row = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return str(row[0]) if row else ""

    def update(self, years: Optional[Iterable[int]] = None, include_osv: bool = True,
               force: bool = False) -> Dict[str, Any]:
        """Veritabanını günceller; özet sözlük döndürür (yıllar: güncellendi/atlandı/hata)."""
        this_year = time.gmtime().tm_year
        year_list = sorted(set(years or range(NVD_FIRST_YEAR, this_year + 1)))
        summary: Dict[str, Any] = {"updated": [], "skipped": [], "failed": [], "osv": None}
        conn = self._connect()
        try:
            for y in year_list:
                try:
                    if self._update_year(conn, str(y), force):
                        summary["updated"].append(y)
                    else:
                        summary["skipped"].append(y)
                except Exception as exc:  # tek yıl başarısız → diğerleri sürer
                    _logger.debug("%s yutuldu: %r", "core.cve_offline.update", exc)
                    conn.rollback()
                    summary["failed"].append(y)
                    self.progress(f"{y}: HATA {type(exc).__name__}: {exc}")
            if include_osv:
                try:
                    summary["osv"] = self._update_osv(conn)
                except Exception as exc:
                    _logger.debug("%s yutuldu: %r", "core.cve_offline.update", exc)
                    conn.rollback()
                    summary["osv"] = f"hata: {type(exc).__name__}"
                    self.progress(f"OSV npm: HATA {type(exc).__name__}: {exc}")
            have = sorted({int(y) for y in self._get_meta(conn, "years").split(",") if y}
                          | set(summary["updated"]) | set(summary["skipped"]))
            conn.execute("INSERT OR REPLACE INTO meta VALUES('years', ?)", (",".join(map(str, have)),))
            conn.execute("INSERT OR REPLACE INTO meta VALUES('built_at', ?)", (str(time.time()),))
            conn.commit()
        finally:
            conn.close()
        return summary

    def _update_year(self, conn: sqlite3.Connection, year: str, force: bool) -> bool:
        meta = self._meta(year)
        want_sha = meta.get("sha256", "").lower()
        if not force and want_sha and self._get_meta(conn, f"nvd_sha_{year}") == want_sha:
            self.progress(f"{year}: değişmemiş — atlandı")
            return False
        self.progress(f"{year}: indiriliyor (~{int(meta.get('gzSize', '0') or 0) // 1_000_000} MB)")
        with tempfile.TemporaryDirectory(prefix="ws_nvd_") as tmp:
            gz_path = os.path.join(tmp, f"nvd-{year}.json.gz")
            self._download(NVD_FEED_URL.format(year=year), gz_path)
            reader = _HashingGzipText(gz_path)
            try:
                conn.execute("DELETE FROM nvd_match WHERE cve_id LIKE ?", (f"CVE-{year}-%",))
                conn.execute("DELETE FROM nvd_cve WHERE id LIKE ?", (f"CVE-{year}-%",))
                n = 0
                for item in iter_json_array(reader.read, "vulnerabilities"):
                    n += self._store_nvd(conn, item.get("cve") or {})
                reader.drain()
                got_sha = reader.sha256.hexdigest().lower()
            finally:
                reader.close()
        if want_sha and got_sha != want_sha:
            raise ValueError(f"sha256 uyuşmuyor ({year}): bozuk/eksik indirme")
        conn.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (f"nvd_sha_{year}", want_sha))
        conn.commit()
        self.progress(f"{year}: {n} CPE-eşlemeli CVE yazıldı")
        return True

    @staticmethod
    def _store_nvd(conn: sqlite3.Connection, cve: Dict[str, Any]) -> int:
        cid = cve.get("id")
        if not cid or str(cve.get("vulnStatus", "")).lower() == "rejected":
            return 0
        matches = list(_nvd_matches(cve))
        if not matches:
            return 0                          # CPE'siz CVE çevrimdışı eşleştirilemez
        conn.execute("INSERT OR REPLACE INTO nvd_cve VALUES(?, ?)",
                     (cid, json.dumps(_compact_nvd(cve), separators=(",", ":"))))
        conn.executemany("INSERT INTO nvd_match VALUES(?,?,?,?,?,?,?,?)",
                         [(cid, *m) for m in matches])
        return 1

    def _update_osv(self, conn: sqlite3.Connection) -> int:
        pkgs = set(_OSV_NPM_NAMES.values())
        name_rx = re.compile(rb'"name"\s*:\s*"(' + b"|".join(re.escape(p.encode()) for p in pkgs) + rb')"')
        self.progress("OSV npm arşivi indiriliyor (~225 MB)")
        with tempfile.TemporaryDirectory(prefix="ws_osv_") as tmp:
            zpath = os.path.join(tmp, "npm.zip")
            self._download(OSV_NPM_ZIP_URL, zpath)
            conn.execute("DELETE FROM osv")
            n = 0
            with zipfile.ZipFile(zpath) as zf:
                for info in zf.infolist():
                    base = os.path.basename(info.filename)
                    if not base.endswith(".json") or base.startswith("MAL-"):
                        continue                 # MAL- = kötü amaçlı paket bildirimi, CVE değil
                    raw = zf.read(info)
                    found = {m.group(1).decode() for m in name_rx.finditer(raw)}
                    if not found:
                        continue
                    rec = json.loads(raw)
                    for pkg in found:
                        conn.execute("INSERT OR REPLACE INTO osv VALUES(?,?,?)",
                                     (pkg, rec.get("id", ""),
                                      json.dumps(_compact_osv(rec, pkg), separators=(",", ":"))))
                        n += 1
        conn.commit()
        self.progress(f"OSV npm: {n} danışma kaydı yazıldı ({len(pkgs)} paket)")
        return n


__all__ = [
    "version_key", "version_matches", "osv_version_affected", "iter_json_array",
    "OfflineCVEDB", "OfflineCVEProvider", "OfflineCVEBuilder", "default_db_path",
    "NVD_FEED_URL", "NVD_META_URL", "OSV_NPM_ZIP_URL",
]
