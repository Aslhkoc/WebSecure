from __future__ import annotations
import os
import re
import time
import json
import logging
import hashlib
import threading
import tempfile
import shutil
import warnings as _bs4_warnings
import importlib.util as _iu
from pathlib import Path
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Pattern, Set, Tuple
from urllib.parse import urljoin, urlparse, urlsplit, parse_qs
from xml.etree import ElementTree as ET

import requests

# WebSecure Imports
from websecure.core.utils import canonicalize_url, same_origin
from websecure.core.http import verify_for_phase
from websecure.core.analysis import html_input_name as _html_input_name
from websecure.core.reporting import (
    counters_inc, counters_add_bytes, add_result
)

# Optional dependencies
if _iu.find_spec("bs4") is not None:
    from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning  # type: ignore
    _bs4_warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
else:
    BeautifulSoup = None  # type: ignore

logger = logging.getLogger(__name__)

# ============================================================================
# CONSTANTS & CONFIG
# ============================================================================

_DISALLOWED_EXTS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz",
    ".mp4", ".webm", ".avi", ".mov",
    ".mp3", ".wav", ".flac",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".iso", ".dmg", ".bin", ".exe", ".dll", ".so", ".apk", ".msi", ".pkg",
    ".sql", ".bak", ".db", ".sqlite"
}

_MAX_BYTES = int(os.getenv("CRAWL_MAX_CONTENT_BYTES", "2500000"))  # 2.5 MiB
_CACHE_MAX = int(os.getenv("CRAWL_REQ_CACHE_MAX", "512"))
_CACHE_TTL = int(os.getenv("CRAWL_REQ_CACHE_TTL", "900"))

SEC_DEFAULT_DENY_REGEX = [
    r"(?i)/api/.*/(delete|drop|purge)",
    r"(?i)/(bulk|mass)(_)?(delete|remove)",
    r"(?i)/(delete|destroy)\b",
    r"(?i)\b(upload|putObject|put_file)\b",
]

# Browser / Dynamic Constants
_WS_PER_BUCKET_MAX = int(os.getenv("WS_PER_BUCKET_MAX", "5"))
_WS_MAX_PAGE_PARAM = int(os.getenv("WS_MAX_PAGE_PARAM", "5"))
_NUMERIC_ID_MINLEN = 5
_EPISODE_KEYS = ("bolum","bölüm","episode","sezon","season","fragman","part","ep")
_DENY_RE = re.compile(r"/(logout|signout|cikis|exit)/?", re.I) # Minimal deny list for aggressive scan

# Yerel fallback — kanonik js_analyzer._SECRET_PATTERNS yüklenemezse kullanılır.
_JS_KEY_PATTERNS = [
    ("AWS", r"AKIA[0-9A-Z]{16}"),
    ("GoogleAPI", r"AIza[0-9A-Za-z\-_]{35}"),
    ("Mapbox", r"sk\.[0-9a-zA-Z]{60,}"),
    ("StripePub", r"pk_(test|live)_[0-9a-zA-Z]{24,}"),
    ("SentryDSN", r"https://[0-9a-zA-Z]+@o\d+\.ingest\.sentry\.io/\d+"),
    ("Algolia", r"[A-Z0-9]{32}"),
]

# Sır/secret tarama TEK KAYNAĞI = scanners.js_analyzer._SECRET_PATTERNS (34 pattern,
# capture-grup'lu; passive_recon + browser_crawler de buna bağlı — T1#3/T4#8).
# js_analyzer leaf (yalnız core.reporting import eder) → cycle yok; yine de guard'lı.
try:
    from websecure.scanners.js_analyzer import _SECRET_PATTERNS as _CANON_SECRET_PATTERNS
except Exception as _swallowed:
    logger.debug("%s yutuldu: %r", "crawler.<module>", _swallowed)
    _CANON_SECRET_PATTERNS = None


# ============================================================================
# UTILITIES
# ============================================================================

def _mask_secret(val: str) -> str:
    return (val[:6] + "…" + val[-4:]) if isinstance(val, str) and len(val) > 12 else val

def _should_skip_by_ext(url: str) -> bool:
    path = (urlsplit(url).path or "").lower()
    return any(path.endswith(ext) for ext in _DISALLOWED_EXTS)


def _same_host(a: str, b: str) -> bool:
    an = (urlparse(a).netloc or "").lower()
    bn = (urlparse(b).netloc or "").lower()
    return bool(an) and an == bn

def _strip_fragment(u: str) -> str:
    # [SPA FIX] Do not strip fragments. 
    # Modern apps use fragments for routing (e.g. /#/login).
    # We must treat them as distinct URLs.
    return u

# ============================================================================
# LRU CACHE & FETCHER
# ============================================================================

class _LRUCache:
    def __init__(self, max_entries: int = 512, ttl_seconds: int = 900):
        self.max = int(max_entries)
        self.ttl = int(ttl_seconds)
        self._data: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self._lock = threading.RLock()

    def get(self, key: str):
        now = time.time()
        with self._lock:
            ent = self._data.get(key)
            if not ent:
                return None
            ts, val = ent
            if self.ttl > 0 and now - ts > self.ttl:
                if key in self._data:
                    del self._data[key]
                return None
            self._data.move_to_end(key, last=True)
            return val

    def put(self, key: str, value: dict):
        with self._lock:
            self._data[key] = (time.time(), value)
            self._data.move_to_end(key, last=True)
            while len(self._data) > self.max:
                self._data.popitem(last=False)

_fetch_cache = _LRUCache(_CACHE_MAX, _CACHE_TTL)

_MAX_REDIRECT_HOPS = 5


def _get_in_scope(session, url: str, timeout: int, verify):
    """GET + yönlendirmeleri ELLE, yalnız aynı host içinde izle.

    O7b tur-2: requests'in otomatik yönlendirme izlemesi /redirect?to=https://github.com/…
    ucunda GitHub'a (kapsam dışı) gidiyor, gelen GitHub HTML'i istenen URL'e göre
    çözülüp hedefte /signup?ref_cta=…, /juice-shop/juice-shop/commits… çöp uçları ve
    formları doğuruyordu. Kapsam dışına giden 3xx olduğu gibi döner (uç gerçektir;
    open_redirect fazı onu ayrıca dener) → dış siteye istek gitmez.
    Dönüş: (response, yönlendirildi_mi)."""
    redirected = False
    r = session.get(url, timeout=timeout, allow_redirects=False, verify=verify, stream=True)
    for _ in range(_MAX_REDIRECT_HOPS):
        loc = (getattr(r, "headers", None) or {}).get("Location")
        if not (300 <= int(getattr(r, "status_code", 0) or 0) < 400 and loc):
            break
        nxt = urljoin(getattr(r, "url", None) or url, loc)
        if not _same_host(nxt, url):
            break
        redirected = True
        r.close()
        r = session.get(nxt, timeout=timeout, allow_redirects=False, verify=verify, stream=True)
    return r, redirected


def _fetch_resp(session, url: str, timeout: int = 10):
    if _should_skip_by_ext(url):
        counters_inc("skipped_by_extension", 1)
        return None

    ckey = f"resp::{url}"
    cached = _fetch_cache.get(ckey)
    if cached is not None:
        counters_inc("cache_hits", 1)
        class _Fake: pass
        fake = _Fake()
        fake.status_code = cached.get("status", 0)
        fake.headers = dict(cached.get("headers", {}))
        fake.text = cached.get("text", "")
        fake.content = cached.get("content", b"")
        fake.url = url
        fake.ok = bool(fake.status_code) and fake.status_code < 400
        # İstenen URL yönlendirdiyse (_process_url gerçek-uç kararı için) koru.
        fake.history = [None] if cached.get("redirected") else []
        # P6/P11 fix: fake object lacked a json() method; _analyze_content calls
        # resp.json() for application/json responses. Without it, the call raised
        # AttributeError that was silently swallowed — JSON API keys never extracted
        # from cached responses. Capture text in closure to avoid late-binding issues.
        _cached_text = fake.text
        fake.json = lambda: json.loads(_cached_text)
        return fake

    counters_inc("cache_misses", 1)

    try:
        hr = session.head(url, timeout=min(timeout, 8), allow_redirects=False, verify=getattr(session, "verify", True))
        clen = int(hr.headers.get("Content-Length", "0") or 0)
        if 200 <= getattr(hr, "status_code", 0) < 400 and clen and clen > _MAX_BYTES:
            counters_inc("skipped_by_size", 1)
            add_result("http_skipped", {"url": url, "method": "GET", "reason": "too_large(head)"})
            return None
    except Exception as e:
        add_result("http_skipped", {"url": url, "method": "HEAD", "reason": "head_error", "error": str(e)[:120]})

    try:
        r, _redirected = _get_in_scope(session, url, timeout, verify_for_phase(session, 'discovery', url))
    except Exception as e:
        add_result("http_skipped", {"url": url, "method": "GET", "reason": "get_error", "error": str(e)[:120]})
        return None

    buf = bytearray()
    limit = _MAX_BYTES
    for chunk in r.iter_content(chunk_size=65536):
        if not chunk: break
        if len(buf) + len(chunk) > limit:
            counters_inc("skipped_by_size", 1)
            add_result("http_skipped", {"url": url, "method": "GET", "reason": "too_large(stream)"})
            r.close()
            return None
        buf.extend(chunk)

    encoding = r.encoding or "utf-8"
    text = bytes(buf).decode(encoding, "ignore")
    _fetch_cache.put(ckey, {
        "status": r.status_code,
        "headers": dict(r.headers or {}),
        "text": text,
        "content": bytes(buf),
        "redirected": _redirected,
    })
    if _redirected and not getattr(r, "history", None):
        r.history = [None]  # _process_url: istenen URL yönlendirdi → uç gerçektir
    counters_add_bytes(len(buf))
    r._content = bytes(buf)
    if not r.encoding: r.encoding = "utf-8"
    return r

def _fetch_text(session, url: str, timeout=10) -> tuple[int, str, dict]:
    r = _fetch_resp(session, url, timeout)
    if not r:
        return 0, "", {}
    return r.status_code, r.text, r.headers


# ============================================================================
# CRAWLER CONFIG
# ============================================================================

@dataclass
class CrawlerConfig:
    # Basic Limits
    max_depth: int = 4
    max_pages: int = 1000
    # Wall-clock ceiling for the whole crawl. max_pages alone is NOT a safe
    # bound: over a slow path (Tor) a 1000-page crawl of a large site (e.g.
    # salesforce.com) runs for HOURS. 0 = derive a sane default at runtime
    # (see start()); any positive value is honoured verbatim.
    max_seconds: int = 0
    timeout_http: int = 12
    strict_same_origin: bool = True
    ignore_robots: bool = False

    # Hardening
    unauthenticated: bool = False

    # Policy (kapsam): allow_* boş değilse YALNIZ eşleşenler taranır; deny_*/blocklist her zaman dışarıda
    allow_paths: Optional[Set[str]] = None
    deny_paths: Optional[Set[str]] = None
    blocklist_urls: Optional[Set[str]] = None
    allow_regex: Optional[List[str]] = None
    deny_regex: Optional[List[str]] = None

    # Browser / Dynamic
    browser_js_discovery: bool = False
    browser_max_pages: int = 200
    browser_timeout_ms: int = 15000
    browser_record_dir: Optional[str] = None
    browser_prefer: str = "playwright"  # "playwright" | "uc"  (daima headless)
    proxy_url: Optional[str] = None

    # Persistence
    record_dir: str | None = None
    resume: bool = True
    checkpoint_every_pages: int = 15
    checkpoint_ttl_seconds: int = 86400

    _allow_re_compiled: List[Pattern[str]] = field(default_factory=list, init=False, repr=False)
    _deny_re_compiled: List[Pattern[str]] = field(default_factory=list, init=False, repr=False)

    def compile_regexes(self) -> None:
        self._allow_re_compiled = []
        self._deny_re_compiled = []
        for pat in (self.allow_regex or []):
            if p := (pat or "").strip():
                self._allow_re_compiled.append(re.compile(p, re.IGNORECASE))
        for pat in (self.deny_regex or []):
            if p := (pat or "").strip():
                self._deny_re_compiled.append(re.compile(p, re.IGNORECASE))


# ============================================================================
# WEBCRAWLER CLASS
# ============================================================================

class WebCrawler:
    def __init__(
        self,
        session: requests.Session,
        start_url: str,
        driver=None,
        config: Optional["CrawlerConfig"] = None,
        debug: bool = False,
    ):
        self.sess = session
        self.root = canonicalize_url(start_url)
        self.driver = driver
        self.cfg = config or CrawlerConfig()
        
        # ENV overrides
        if os.getenv("CRAWL_IGNORE_ROBOTS", "0").lower() in {"1", "true", "yes"}:
            self.cfg.ignore_robots = True
        if os.getenv("CRAWL_STRICT_ORIGIN", "1").lower() in {"0", "false", "no"}:
            self.cfg.strict_same_origin = False
        if os.getenv("CRAWL_BROWSER_DISCOVERY", "").lower() in {"1", "true", "yes"}:
            self.cfg.browser_js_discovery = True
        
        if self.cfg.blocklist_urls:
            self.cfg.blocklist_urls = {canonicalize_url(x) for x in self.cfg.blocklist_urls if x}
        self.cfg.compile_regexes()
        self.debug = debug
        
        self.results: Dict[str, Any] = {
            "endpoint_counts": {},
            "crawl_map": {},
            "endpoints": set(),
            "api_endpoints": set(),
            "assets": set(),
            "forms_meta": [],
            "js_endpoints": set(),
            "sse_endpoints": set(),
            "ws_endpoints": set(),
            "endpoint_fingerprints": [],
            "param_candidates": set(),
            "json_keys": set(),
            "graphql_hints": set(),
            "secrets": [],
        }

    def _checkpoint_dir(self) -> Path:
        root_dir = (self.cfg.record_dir or (getattr(self.cfg, "browser_record_dir", None)) or "records")
        p = Path(root_dir) / "crawl_state"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _checkpoint_file(self) -> Path:
        h = hashlib.sha256(self.root.encode("utf-8")).hexdigest()[:12]
        host = (urlparse(self.root).hostname or "target").replace(":", "_")
        return self._checkpoint_dir() / f"{host}_{h}.json"

    def _save_checkpoint(self, *, queue, seen_set, queued_set, pages_crawled: int) -> None:
        try:
            data = {
                "version": 1,
                "root": self.root,
                "ts": int(time.time()),
                "cfg": {
                    "strict_same_origin": bool(self.cfg.strict_same_origin),
                },
                "queue": list(queue),
                "seen": list(seen_set),
                "queued": list(queued_set),
                "pages_crawled": int(pages_crawled),
            }
            fp = self._checkpoint_file()
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            logger.warning(f"Checkpoint save failed: {e}")

    def _load_checkpoint(self):
        try:
            fp = self._checkpoint_file()
            if not fp.exists(): return None
            data = json.loads(fp.read_text(encoding="utf-8"))
            if data.get("root") != self.root: return None
            ttl = int(getattr(self.cfg, "checkpoint_ttl_seconds", 0) or 0)
            if ttl > 0 and (time.time() - float(data.get("ts") or 0)) > ttl:
                logger.debug("[Crawler] Checkpoint TTL aşıldı — sıfırdan taranıyor")
                return None
            return {
                "queue": [(u, int(d)) for (u, d) in (data.get("queue") or [])],
                "seen": set(data.get("seen") or []),
                "queued": set(data.get("queued") or []),
                "pages_crawled": int(data.get("pages_crawled") or 0),
            }
        except Exception as exc:
            # P11 fix: exception was silently swallowed — a corrupted checkpoint
            # file restarted the crawl from scratch with no indication of why.
            logger.debug(f"[Crawler] Checkpoint load failed: {exc!r}")
            return None

    def _resolve_deadline(self) -> float:
        """Wall-clock deadline (monotonic) for the whole crawl, or 0 = none.

        Honours an explicit cfg.max_seconds. When unset, derive a finite default
        so a large site over a slow path can never run for hours: budget grows
        with max_pages but is hard-capped (tighter when going through a proxy/Tor,
        since each page costs several seconds there)."""
        explicit = int(getattr(self.cfg, "max_seconds", 0) or 0)
        if explicit > 0:
            return time.monotonic() + explicit
        proxied = bool(getattr(self.cfg, "proxy_url", None))
        # ~per-page allowance × page budget, clamped to a firm ceiling.
        per_page = 8.0 if proxied else 3.0
        cap = 1200.0 if proxied else 1800.0  # 20 min on Tor / 30 min direct
        derived = min(cap, max(120.0, per_page * float(self.cfg.max_pages)))
        return time.monotonic() + derived

    @staticmethod
    def _scan_over_probe():
        """Return a callable -> bool reporting whether the scan was finished or
        cancelled (Ctrl+C / global kill-switch). Best-effort: if the signal
        modules can't be imported, the crawl simply relies on its deadline."""
        try:
            from websecure.core.http import scan_is_over as _over
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "crawler._scan_over_probe", _swallowed)
            def _over() -> bool:  # type: ignore[misc]
                return False
        try:
            from websecure.core.phases import _SCAN_CANCEL as _cancel
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "crawler._scan_over_probe", _swallowed)
            _cancel = None

        def _probe() -> bool:
            try:
                if _over():
                    return True
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "crawler._probe", _swallowed)
            return bool(_cancel is not None and _cancel.is_set())

        return _probe

    def start(self) -> Dict[str, Any]:
        """Main crawl loop."""
        queue: Deque[Tuple[str, int]] = deque()
        queue.append((self.root, 0))
        seen: Set[str] = set()
        queued: Set[str] = {self.root}
        pages_crawled = 0
        
        # Resume?
        if self.cfg.resume:
            cp = self._load_checkpoint()
            if cp:
                queue = deque(cp["queue"])
                seen = cp["seen"]
                queued = cp["queued"]
                pages_crawled = cp["pages_crawled"]
                if self.debug: print(f"[Crawler] Resumed from checkpoint: {pages_crawled} pages.")
                try:
                    from websecure.core.reporting import get_live_monitor
                    first_url = cp["queue"][0][0] if cp["queue"] else self.root
                    get_live_monitor().log_resume(pages_crawled, first_url)
                except Exception as exc:
                    logger.debug(f"[crawler] {type(exc).__name__}: {exc!r}")

        # Robots & Sitemap
        if not self.cfg.ignore_robots:
            seeds, sitemaps = _parse_robots(self.sess, self.root)
            for sm in sitemaps:
                for u in _parse_sitemap_xml(self.sess, sm, self.root):
                    if u not in queued:
                        queued.add(u)
                        queue.append((u, 0))
            for s in seeds:
                if s not in queued:
                    queued.add(s)
                    queue.append((s, 0))
        
        # [WS3] Smart Governor (Anti-Infinite Loop)
        # Prevents getting stuck on /product/1, /product/2 ...
        governor = make_queue_governor(self.root)

        # Wall-clock budget + cooperative cancellation. max_pages alone let a
        # large site over Tor crawl for hours and (when launched via _safe_call
        # and orphaned) keep running long after the scan reported "Tamamlandı".
        _deadline = self._resolve_deadline()
        _scan_over = self._scan_over_probe()

        while queue:
            if pages_crawled >= self.cfg.max_pages:
                break
            if _deadline and time.monotonic() > _deadline:
                logger.info(
                    "[Crawler] Süre bütçesi doldu (%ss) — %d sayfada durduruldu.",
                    self.cfg.max_seconds or "auto", pages_crawled,
                )
                break
            if _scan_over():
                logger.info("[Crawler] Tarama bitti/iptal — crawl durduruldu (%d sayfa).",
                            pages_crawled)
                break

            url, depth = queue.popleft()
            if url in seen: continue
            
            # [WS3] Smart Limit Check
            if not governor(url):
                if self.debug: logger.debug(f"[Governor] Skipped repetitive/limited URL: {url}")
                continue

            seen.add(url)
            
            # Policy Check
            if not self._allowed_by_policy(url):
                continue

            # Fetch
            try:
                self._process_url(url, depth, queue, queued)
                pages_crawled += 1
                
                # Checkpoint
                if pages_crawled % self.cfg.checkpoint_every_pages == 0:
                    self._save_checkpoint(queue=queue, seen_set=seen, queued_set=queued, pages_crawled=pages_crawled)
                    
            except Exception as e:
                logger.debug(f"Error processing {url}: {e}")

        # Browser Discovery (Optional)
        if self.cfg.browser_js_discovery:
            self._run_browser_discovery()

        self._finalize_results(seen)
        return self.results

    def _allowed_by_policy(self, u: str) -> bool:
        # Simple policy checks: domain, max depth, hardening headers
        if self.cfg.strict_same_origin and not same_origin(u, self.root):
            return False
        
        p = urlparse(u).path or "/"
        if self.cfg.allow_paths and not any(p.startswith(a) for a in self.cfg.allow_paths):
            return False
        if self.cfg.deny_paths and any(p.startswith(d) for d in self.cfg.deny_paths):
            return False
        if self.cfg.blocklist_urls and canonicalize_url(u) in self.cfg.blocklist_urls:
            return False
        if self.cfg._allow_re_compiled and not any(rx.search(u) for rx in self.cfg._allow_re_compiled):
            return False
        if any(rx.search(u) for rx in self.cfg._deny_re_compiled):
            return False
        if self.cfg.unauthenticated and self._is_dangerous_url(u):
            return False
            
        return True

    def _is_dangerous_url(self, u: str) -> bool:
        for rx in SEC_DEFAULT_DENY_REGEX:
            if re.search(rx, u): return True
        return False

    def _process_url(self, url: str, depth: int, queue: Deque, queued: Set[str]):
        resp = _fetch_resp(self.sess, url, timeout=self.cfg.timeout_http)
        # `if not resp` YANLIŞTI: requests.Response.__bool__ == .ok → yönlendirme
        # zinciri 4xx'te biten GERÇEK bir uç (/redirect?url=/home → 302 → /home 404)
        # sessizce düşüyordu → open_redirect fazı o ucu hiç görmüyordu. İstenen URL'in
        # kendisi yanıt verdiyse (<400 ya da yönlendirdiyse) uç gerçektir.
        if resp is None:
            return
        _status = int(getattr(resp, "status_code", 0) or 0)
        if not (0 < _status < 400 or getattr(resp, "history", None)):
            return

        # Harvest content
        self._analyze_content(url, resp)
        
        # Extract links if depth < max
        if depth < self.cfg.max_depth:
            links = self._extract_links(resp.text, url)
            for link in links:
                if link not in queued:
                    queued.add(link)
                    queue.append((link, depth + 1))

    def _extract_links(self, html: str, base_url: str) -> Set[str]:
        out = set()
        if not html: return out
        
        if BeautifulSoup:
            soup = BeautifulSoup(html, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a.get("href")
                if href:
                    full = urljoin(base_url, href)
                    out.add(_strip_fragment(full))
            for f in soup.find_all("form", action=True):
                 act = f.get("action")
                 if act:
                     full = urljoin(base_url, act)
                     out.add(_strip_fragment(full))
        else:
            # Regex fallback
            for m in re.finditer(r'href=["\']([^"\']+)["\']', html, re.I):
                out.add(_strip_fragment(urljoin(base_url, m.group(1))))
        return out

    def _analyze_content(self, url: str, resp):
        # Basic collection
        self.results["endpoints"].add(url)
        content_type = (resp.headers.get("Content-Type") or "").lower()
        
        # JS Keys & Endpoints (Smart System 100x)
        if "javascript" in content_type or url.endswith(".js"):
            # 1. Secrets
            keys = harvest_js_keys(self.sess, None, [url])
            if keys:
                self.results["secrets"].extend(keys)
            
            # 2. Endpoints Mining (Regex)
            # Look for strings starting with / or http inside quotes
            # Regex: (['"])(/(?:api|v[0-9]|auth|user|admin)[^'"]*)['"]
            try:
                patterns = [
                    r'["\'](/[a-zA-Z0-9_\-/]+)["\']',  # Generic paths
                    r'["\'](https?://[^"\']+)["\']',     # Absolute URLs
                ]
                text = resp.text
                for pat in patterns:
                    for m in re.finditer(pat, text):
                        candidate = m.group(1)
                        if len(candidate) > 2 and len(candidate) < 150:
                            # Filter junk
                            if not any(c in candidate for c in " \t\n\r"):
                                full_cand = urljoin(url, candidate)
                                self.results["endpoints"].add(full_cand)
                                # Log discovery
                                if self.debug: print(f"[JS-Miner] Found endpoint in JS: {candidate}")
            except Exception as e:
                if self.debug:
                    logger.debug(f"[JS-Miner] Regex error on {url}: {e}")

        # P7 fix: form and loose-input extraction was inside the "javascript"
        # content-type block above, so it only ran for .js files. HTML pages
        # (text/html) never had their forms or inputs extracted. Moved outside
        # to its own "html" content-type guard at the correct indentation level.
        if BeautifulSoup and "html" in content_type:
            try:
                soup = BeautifulSoup(resp.text, "html.parser")
            except Exception as e:
                soup = None
                if self.debug:
                    logger.debug(f"HTML parse error on {url}: {e}")
            if soup is not None:
                try:
                    forms = soup.find_all("form")
                    if forms:
                        forms_data = []
                        for f in forms:
                            inputs = []
                            for tag in f.find_all(["input", "textarea", "select"]):
                                _fname = _html_input_name(tag)
                                if _fname:
                                    inputs.append({
                                        "name": _fname,
                                        "type": tag.get("type", "text"),
                                        "value": tag.get("value", "")
                                    })
                            # action'i MUTLAK URL'e cevir: ham HTML 'action' relatif
                            # ("/contact") olabilir; scanner'lar submit_form_variants ile
                            # dogrudan session.post(action) yapar → relatif URL istegi
                            # BASARISIZ olur → form-alani enjeksiyonu HIC calismaz (sadece
                            # URL query test edilirdi). urljoin ile page-url'e gore coz.
                            _raw_action = f.get("action")
                            _form_action = urljoin(url, _raw_action) if _raw_action else url
                            # method ATTRIBUTE'u yoksa (SPA auth/register formlari) GET
                            # sanilmasin: infer_form_method password/email/auth-action'da
                            # POST'a cevirir (yoksa scanner GET gonderir, POST endpoint 404 doner).
                            _raw_method = f.get("method")
                            try:
                                from websecure.core.analysis import infer_form_method as _ifm
                                _form_method = _ifm(_form_action, inputs, _raw_method or "GET")
                            except Exception as _swallowed:
                                logger.debug("%s yutuldu: %r", "crawler._analyze_content", _swallowed)
                                _form_method = _raw_method or "GET"
                            forms_data.append({
                                "action": _form_action,
                                "method": _form_method,
                                "inputs": inputs
                            })
                        self.results["forms_meta"].append({
                            "url": url,
                            "count": len(forms),
                            "forms": forms_data
                        })
                        if len(forms) > 0:
                            print(f"       +[Form Detected] {url} ({len(forms)} forms, {len([i for f in forms_data for i in f['inputs']])} inputs)")
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Form parsing error on {url}: {e}")

                # [SPA FIX] Detect loose inputs (Angular/React often lack dict-forms)
                try:
                    inputs = soup.find_all("input")
                    if inputs:
                        loose_inputs = []
                        for i in inputs:
                            # Yalnız GERÇEKTEN serbest (form DIŞI) girdiler: <form>
                            # içindekiler zaten forms_data'da action/method'larıyla
                            # var; onları sayfa URL'ine POST'lanan sentetik ikinci bir
                            # "form" yapmak her enjeksiyon fazının form işini ikiye
                            # katlıyordu (SSTI/SQLi watchdog aşımı).
                            if i.find_parent("form") is not None:
                                continue
                            name = _html_input_name(i)
                            if name:
                                loose_inputs.append({
                                    "name": name,
                                    "type": i.get("type", "text"),
                                    "value": i.get("value", "")
                                })
                        if loose_inputs:
                            self.results["param_candidates"].update(
                                [i["name"] for i in loose_inputs]
                            )
                            self.results["forms_meta"].append({
                                "url": url,
                                "method": "POST",
                                "action": url,
                                "inputs": loose_inputs,
                                "synthetic": True
                            })
                            self.results["endpoint_counts"][url] = self.results["endpoint_counts"].get(url, 0) + len(inputs)
                            print(f"       +[Loose/SPA Inputs] {url} ({len(loose_inputs)} inputs detected & queued for attack)")
                except Exception as e:
                    if self.debug:
                        logger.debug(f"SPA input parsing error on {url}: {e}")

        # [API FIX] Parse JSON keys as potential parameters
        if "json" in content_type:
            try:
                data = resp.json()
                if isinstance(data, dict):
                    self.results["param_candidates"].update(data.keys())
                elif isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
                    self.results["param_candidates"].update(data[0].keys())
            except Exception as e:
                if self.debug:
                    logger.debug(f"JSON parsing error on {url}: {e}")

    def _run_browser_discovery(self):
        if self.debug: print("[Crawler] Starting browser-based discovery...")
        d_eps, d_arts = discover_dynamic_endpoints(
            start_url=self.root,
            timeout_ms=self.cfg.browser_timeout_ms,
            max_pages=self.cfg.browser_max_pages,
            prefer=self.cfg.browser_prefer,
            proxy=self.cfg.proxy_url
        )
        for ep in d_eps:
             u = ep.get("url")
             if u: self.results["endpoints"].add(u)
             if ep.get("src") == "ws": self.results["ws_endpoints"].add(u)
        
        # [SPA FIX] Ingest discovered forms
        if d_arts and "discovered_forms" in d_arts:
             new_forms = d_arts["discovered_forms"]
             if new_forms:
                 self.results["forms_meta"].extend(new_forms)
                 total_inputs = sum(len([i for f in page["forms"] for i in f["inputs"]]) for page in new_forms)
                 print(f"[Browser] Entegre edilen form sayısı: {len(new_forms)} (Toplam Girdi: {total_inputs})")


    def _finalize_results(self, seen_urls):
        self.results["crawl_map"]["count"] = len(seen_urls)
        self.results["endpoints"] = list(self.results["endpoints"])
        self.results["ws_endpoints"] = list(self.results["ws_endpoints"])
        self.results["secrets"] = list({(s["value"], s["provider"]): s for s in self.results["secrets"]}.values())


# ============================================================================
# HELPER FUNCTIONS (Legacy Support)
# ============================================================================

def _parse_robots(session, base_url: str):
    seeds, sitemaps = [], []
    rob = urljoin(base_url.rstrip("/") + "/", "robots.txt")
    r = _fetch_resp(session, rob)
    if not r or r.status_code >= 500:
        return seeds, sitemaps
    for line in (r.text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        if line.lower().startswith("sitemap:"):
            sm = line.split(":", 1)[1].strip()
            if sm and same_origin(base_url, sm): sitemaps.append(sm)
        # Allow VE Disallow: Disallow satırı sitenin "gizli" yolunu ilan eder — güvenlik
        # taramasında en değerli tohumlardandır (O7b: juice-shop robots.txt
        # "Disallow: /ftp" → açık dizin listesi hiç ziyaret edilmiyordu). Joker
        # içeren desenler (*, $) somut yol değildir → atlanır.
        if line.lower().startswith(("allow:", "disallow:")):
            path = line.split(":", 1)[1].strip() or "/"
            if path and path != "/" and "*" not in path and "$" not in path:
                seeds.append(urljoin(base_url.rstrip("/") + "/", path.lstrip("/")))
    return list(dict.fromkeys(seeds)), list(dict.fromkeys(sitemaps))

def _parse_sitemap_xml(session, url: str, base_url: str, limit: int = 500):
    r = _fetch_resp(session, url, timeout=12)
    if not r or r.status_code >= 500: return []
    content = r.content or b""
    if not content.lstrip().startswith(b"<"): return []
    
    try:
        root = ET.fromstring(content)
        ns = root.tag.split("}", 1)[0].strip("{") if root.tag.startswith("{") else ""
        loc_tag = f"{{{ns}}}loc" if ns else "loc"
        urls = []
        for loc in root.iter(loc_tag):
            u = (loc.text or "").strip()
            if u and same_origin(u, base_url):
                urls.append(u)
                if len(urls) >= limit: break
        return urls
    except Exception as exc:
        logger.debug(f"[Crawler] Sitemap parse error for {url}: {exc!r}")
        return []

def harvest_js_keys(session, cfg: Optional[dict], urls: list[str]) -> list[dict]:
    out = []
    seen = set()
    for u in (urls or []):
        if not u or u in seen: continue
        seen.add(u)
        sc, txt, _ = _fetch_text(session, u)
        if not sc or sc >= 400 or len(txt) > 1_000_000: continue

        if _CANON_SECRET_PATTERNS:
            # Kanonik havuz: (name, compiled). capture-grup varsa gerçek sırrı al
            # (browser_crawler/passive_recon ile aynı çıkarım), sonra maskele.
            for name, pat in _CANON_SECRET_PATTERNS:
                for m in pat.finditer(txt):
                    val = m.group(m.lastindex) if m.lastindex else m.group(0)
                    out.append({"provider": name, "value": _mask_secret(val), "source": u})
        else:
            for name, pattern in _JS_KEY_PATTERNS:
                for m in re.finditer(pattern, txt):
                    val = m.group(0)
                    out.append({"provider": name, "value": _mask_secret(val), "source": u})
    return out


# ============================================================================
# BROWSER CRAWLER / DYNAMIC DISCOVERY
# ============================================================================

def _looks_numeric(seg: str) -> bool:
    s = (seg or "").strip().strip("/")
    return s.isdigit() and len(s) >= _NUMERIC_ID_MINLEN

def _exceeds_page_param(u: str) -> bool:
    q = parse_qs(urlparse(u).query or "")
    for k in ("page","sayfa","p"):
        v = q.get(k)
        if v:
            raw = str(v[-1])
            if raw.isdigit() and int(raw) > _WS_MAX_PAGE_PARAM:
                return True
    return False

def _episode_like(u: str) -> bool:
    path = (urlparse(u).path or "").lower()
    return any(k in path for k in _EPISODE_KEYS)

def _bucket_key(u: str) -> str:
    p = urlparse(u)
    parts = [s for s in (p.path or "/").split("/") if s]
    head = "/".join(parts[:2]) if parts else "/"
    return f"{p.hostname or ''}:{head}"

def make_queue_governor(start_url: str):
    buckets: dict[str,int] = {}
    def _allow(u: str) -> bool:
        if not u.startswith(("http://","https://","ws://","wss://")): return False
        comp = u.replace("wss://","https://").replace("ws://","http://")
        if not _same_host(comp, start_url): return False
        pu = urlparse(u)
        if _DENY_RE.search(pu.path or ""): return False
        if _exceeds_page_param(u): return False
        parts = [s for s in (pu.path or "/").split("/") if s]
        leaf = parts[-1] if parts else ""
        # Bucket anahtarı: numeric/episode (/product/1) VEYA dinamik template
        # ({handle}/{slug}/{id}/...). Eskiden yalnız NUMERIC leaf sınırlanıyordu,
        # bu yüzden Kick/Twitch kullanıcı adları (kick.com/gugucan — numeric değil)
        # SINIRSIZ geçip her yayıncıya giriliyordu. Artık _url_template ile dinamik
        # segmentler de bucket başına _WS_PER_BUCKET_MAX (vars. 5) ile sınırlanır.
        key = None
        cap = _WS_PER_BUCKET_MAX
        if _episode_like(u) or _looks_numeric(leaf):
            key = _bucket_key(u)
        else:
            try:
                from websecure.core.crawler import _url_template, template_sample_cap
                tm = _url_template(u)
                if "{" in tm:  # dinamik placeholder içeriyor → bucketle
                    key = tm
                    cap = template_sample_cap(tm, _WS_PER_BUCKET_MAX)
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "crawler._allow", _swallowed)
                key = None
        if key is not None:
            cur = buckets.get(key, 0)
            if cur >= cap:
                return False
            buckets[key] = cur + 1
        return True
    return _allow

class _BrowserDiscoveryStrategy:
    def discover(self, start_url: str, timeout_ms: int, max_pages: int, record_dir: Optional[str] = None, return_artifacts: bool = False, proxy: Optional[str] = None):
        raise NotImplementedError

def _chrome_proxy_for_browser(proxy: Optional[str]) -> tuple[Optional[str], List[str]]:
    """
    Tor/SOCKS proxy'sini Chromium'un anlayacağı biçime çevirir ve IP-sızıntısını
    kapatan bayrakları döndürür. Tarayıcı trafiğini Tor üzerinden geçirip gerçek
    IP'yi gizlemek için kullanılır.

    - Chrome `socks5h://` şemasını ANLAMAZ → `socks5://`'e çevrilir. SOCKS5'te
      Chrome zaten DNS'i proxy üzerinden çözer (uzak DNS) → DNS sızıntısı olmaz.
    - WebRTC, proxy'yi atlayıp gerçek IP'yi sızdırabilir → disable_non_proxied_udp
      ile kapatılır.
    Returns: (normalized_proxy_or_None, anti_leak_args)
    """
    # Tek kaynak: core.egress.browser_launch_options (proxy yoksa global Tor adresi).
    from websecure.core.egress import browser_launch_options
    opts = browser_launch_options(proxy)
    server = (opts.get("proxy") or {}).get("server")
    return (server, list(opts.get("args") or [])) if server else (None, [])


def _install_sync_scope_guard(page, start_url: str) -> None:
    """Senkron Playwright sayfası için kapsam kalkanı (core.browser_crawler.
    _install_scope_guard'ın sync eşi): ana çerçeve site dışına gezinemez; 302
    hedefini route görmediği için kapsam içi gezinme yönlendirme izlenmeden çekilir,
    Location site dışıysa 204 ile kesilir → dış siteye istek gitmez."""
    def _guard(route, request):
        try:
            if request.is_navigation_request() and request.frame == page.main_frame:
                if not _same_host(request.url, start_url):
                    route.abort("blockedbyclient")
                    return
                resp = route.fetch(max_redirects=0)
                loc = (resp.headers or {}).get("location", "")
                if 300 <= resp.status < 400 and loc and not _same_host(urljoin(request.url, loc), start_url):
                    logger.info("[Playwright] Kapsam dışı yönlendirme kesildi: %s", request.url[:140])
                    route.fulfill(status=204, body="")
                    return
                route.fulfill(response=resp)
                return
        except Exception as exc:
            logger.debug("[Playwright] scope guard: %r", exc)
        try:
            route.continue_()
        except Exception as exc:
            logger.debug("[Playwright] scope guard continue: %r", exc)

    try:
        page.route("**/*", _guard)
    except Exception as exc:
        logger.debug("[Playwright] scope guard kurulamadı: %r", exc)


class _PlaywrightStrategy(_BrowserDiscoveryStrategy):
    def discover(self, start_url, timeout_ms, max_pages, record_dir=None, return_artifacts=False, proxy=None):
        endpoints = []
        artifacts = {}
        try:
            from playwright.sync_api import sync_playwright
            visited, queue = set(), []
            allow = make_queue_governor(start_url)
            # Template-bazlı budget: Kick/Twitch/e-ticaret gibi sitelerde her
            # kanal/ürün AYRI URL. Browser crawler her birine girip (sayfa başına
            # ~3-5sn render) taramayı saatlerce uzatıyordu. Aynı URL template'inden
            # (örn. kick.com/{handle}) en fazla _MAX_PER_TMPL örnek gez → "her
            # yayıncıya/ürüne girme" sorunu kökten çözülür, gerçek route'lar korunur.
            try:
                from websecure.core.crawler import _url_template as _tmpl
            except Exception as _swallowed:
                logger.debug("%s yutuldu: %r", "crawler.discover", _swallowed)
                _tmpl = lambda u: u  # noqa: E731
            _tmpl_counts: dict = {}
            _queued_set: set = set()
            _MAX_PER_TMPL = 3
            _MAX_TMPLS = 40

            def _enqueue(u):
                u = _strip_fragment(u or "")
                if (not u or u in visited or u in _queued_set
                        or len(visited) >= max_pages or not allow(u)):
                    return
                tm = _tmpl(u)
                if _tmpl_counts.get(tm, 0) >= _MAX_PER_TMPL:
                    return  # bu template doygun (örn. 3 kanal yeter)
                if len(_tmpl_counts) >= _MAX_TMPLS and tm not in _tmpl_counts:
                    return  # template çeşitliliği sınırı
                _tmpl_counts[tm] = _tmpl_counts.get(tm, 0) + 1
                _queued_set.add(u)
                queue.append(u)

            with sync_playwright() as p:
                logger.info("[Playwright] Launching browser...")
                l_args = ['--disable-webgl', '--disable-extensions']
                _norm_proxy, _anti_leak = _chrome_proxy_for_browser(proxy)
                p_cfg = {"server": _norm_proxy} if _norm_proxy else None
                if _norm_proxy:
                    l_args.extend(_anti_leak)
                    logger.info(f"[Playwright] Proxy/Tor üzerinden (IP gizli): {_norm_proxy}")
                browser = p.chromium.launch(headless=True, args=l_args, proxy=p_cfg)
                ctx = browser.new_context(ignore_https_errors=True)
                page = ctx.new_page()
                
                # Setup events
                def on_request(req):
                    u = _strip_fragment(req.url)
                    if allow(u):
                        endpoints.append({"url": u, "method": req.method, "src": "xhr"})
                page.on("request", on_request)
                _install_sync_scope_guard(page, start_url)

                _enqueue(start_url)

                while queue and len(visited) < max_pages:
                    target = queue.pop(0)
                    if target in visited: continue
                    visited.add(target)
                    try:
                        page.goto(target, timeout=timeout_ms)
                        # [SPA IMPROVEMENT] Wait for network idle (essential for Juice Shop)
                        try:
                            page.wait_for_load_state("networkidle", timeout=timeout_ms)
                            time.sleep(3) # Explicit fallback for heavy SPAs
                        except Exception as _swallowed:
                            logger.debug("%s yutuldu: %r", "crawler.discover", _swallowed)
                            time.sleep(5) # Hard wait if state fails
                            page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
                        if not _same_host(page.url, start_url):
                            continue  # site dışına çıkıldı: o sayfanın link/formu hedefe ait değil
                        target = page.url  # göreli linkler gerçek sayfa adresine göre çözülür

                        # Collect links
                        for a in page.query_selector_all("a[href]"):
                            href = a.get_attribute("href")
                            if href:
                                full = urljoin(target, href)
                                _enqueue(full)
                        
                        # [SPA FORM DISCOVERY] Modal-arkası formları aç + form-dışı
                        # input'ları (arama kutusu, React alanları) yakala.
                        #
                        # Buton METNİNE GÜVENMEZ (her site farklı: login/sign in/
                        # giriş/iniciar sesión/anmelden/ikon-only...). Asıl sinyal:
                        # bir öğeye tıklayınca yeni input alanları BELİRİYOR mu?
                        # ("tıkla-ve-ölç" — dil/yazım bağımsız). Kelime listesi
                        # yalnızca DENEME SIRASINI önceliklendirir, KARARI vermez.
                        try:
                            _EXTRACT_JS = r"""() => {
                                const idOf = (e) => e.name || e.id ||
                                    e.getAttribute('placeholder') ||
                                    e.getAttribute('aria-label') || '';
                                const skip = ['hidden','submit','button','image','reset','file','checkbox','radio'];
                                const mapIn = (e) => ({ name: idOf(e), type: e.type || 'text', value: e.value || '' });
                                const out = [];
                                for (const f of Array.from(document.forms)) {
                                    const inputs = Array.from(f.elements)
                                        .filter(e => ['INPUT','TEXTAREA','SELECT'].includes(e.tagName) && idOf(e))
                                        .map(mapIn);
                                    if (inputs.length) out.push({
                                        action: f.action || location.href,
                                        method: (f.method || 'GET').toUpperCase(),
                                        inputs, kind: 'form'
                                    });
                                }
                                const loose = Array.from(document.querySelectorAll('input, textarea, select'))
                                    .filter(e => !e.closest('form') && idOf(e) && !skip.includes(e.type || 'text'))
                                    .map(mapIn);
                                if (loose.length) out.push({
                                    action: location.href, method: 'GET',
                                    inputs: loose.slice(0, 25), kind: 'loose'
                                });
                                return out;
                            }"""
                            _N_INPUTS_JS = "() => document.querySelectorAll('input,textarea,select').length"

                            def _dedup_forms(forms):
                                seen, uniq = set(), []
                                for f in forms or []:
                                    key = (f.get("action", ""),
                                           tuple(sorted(i.get("name", "") for i in f.get("inputs", []))))
                                    if key in seen:
                                        continue
                                    seen.add(key)
                                    uniq.append(f)
                                return uniq

                            # Çok-dilli + yaygın terimler — yalnızca ÖNCELİK için
                            _TRIGGER_KW = (
                                "login", "log in", "sign in", "signin", "sign up", "signup",
                                "register", "log on", "logon", "account", "auth", "sign",
                                "search", "cash", "subscribe", "checkout", "cart", "pay",
                                "giriş", "giris", "kaydol", "kayıt", "kayit", "ara", "abone",
                                "ödeme", "odeme", "sepet", "üye", "uye",
                                "iniciar", "sesión", "sesion", "entrar", "acceder", "registr",
                                "connexion", "connecter", "inscription", "anmelden", "registr",
                                "accedi", "войти", "регист", "登录", "登入", "تسجيل", "로그인",
                            )

                            collected = list(page.evaluate(_EXTRACT_JS))  # baseline (DOM'daki mevcut formlar)

                            # Aday tetikleyicileri topla + kelime eşleşmesine göre skorla
                            try:
                                cands = page.query_selector_all("button, [role=button], a")
                                scored = []
                                for el in cands[:80]:
                                    try:
                                        if not el.is_visible():
                                            continue
                                        blob = " ".join(filter(None, [
                                            (el.inner_text() or "")[:60],
                                            el.get_attribute("aria-label") or "",
                                            el.get_attribute("data-testid") or "",
                                            el.get_attribute("title") or "",
                                            el.get_attribute("class") or "",
                                            el.get_attribute("href") or "",
                                        ])).lower()
                                    except Exception as _swallowed:
                                        logger.debug("%s yutuldu: %r", "crawler.discover", _swallowed)
                                        continue
                                    score = 2 if any(k in blob for k in _TRIGGER_KW) else 1
                                    scored.append((score, el))
                                scored.sort(key=lambda x: -x[0])

                                revealed = 0
                                for _score, el in scored:
                                    if revealed >= 6:
                                        break
                                    try:
                                        before = page.evaluate(_N_INPUTS_JS)
                                        el.click(timeout=1500)
                                        time.sleep(1.0)  # modal/animasyon render
                                        after = page.evaluate(_N_INPUTS_JS)
                                        if after > before:
                                            # Tıklama yeni input açtı = form-tetikleyici
                                            collected += page.evaluate(_EXTRACT_JS)
                                            revealed += 1
                                            try:
                                                page.keyboard.press("Escape")  # modali kapat
                                                time.sleep(0.3)
                                            except Exception as _swallowed:
                                                logger.debug("%s yutuldu: %r", "crawler.discover", _swallowed)
                                    except Exception as _swallowed:
                                        logger.debug("%s yutuldu: %r", "crawler.discover", _swallowed)
                                        continue
                                if revealed:
                                    logger.info(
                                        f"[Playwright] {revealed} gizli form/modal "
                                        f"açığa çıkarıldı (tıkla-ve-ölç) @ {target}"
                                    )
                            except Exception as _click_e:
                                logger.debug(f"[Playwright] trigger-probe skipped: {_click_e!r}")

                            page_forms = _dedup_forms(collected)
                            if page_forms:
                                artifacts.setdefault("discovered_forms", []).append({
                                    "url": target,
                                    "count": len(page_forms),
                                    "forms": page_forms,
                                })
                                _ni = sum(len(f.get("inputs", [])) for f in page_forms)
                                logger.info(
                                    f"[Playwright] {len(page_forms)} form/grup, "
                                    f"{_ni} input çıkarıldı @ {target}"
                                )
                        except Exception as e:
                            logger.debug(f"[Playwright] Form extraction failed on {target}: {e}")

                    except Exception as e:
                        logger.debug(f"[Playwright] Page error {target}: {e}")
                browser.close()
        except Exception as e:
            logger.error(f"[Playwright] Strategy failed: {e}", exc_info=True)
            
        return endpoints, (artifacts if return_artifacts else None)

class _UCStrategy(_BrowserDiscoveryStrategy):
    def discover(self, start_url, timeout_ms, max_pages, record_dir=None, return_artifacts=False, proxy=None):
        endpoints = []
        if _iu.find_spec("undetected_chromedriver") is None:
            logger.warning("[UC] undetected_chromedriver module not found.")
            return [], None
        
        driver = None
        tmp_profile = None
        try:
            import undetected_chromedriver as uc
            options = uc.ChromeOptions()
            options.add_argument("--headless=new")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-gpu")
            options.add_argument("--disable-dev-shm-usage")
            options.add_argument("--disable-popup-blocking")
            
            # Use temp profile to avoid locking main profile
            tmp_profile = tempfile.mkdtemp(prefix="ws_uc_profile_")
            options.add_argument(f"--user-data-dir={tmp_profile}")
            _norm_proxy, _anti_leak = _chrome_proxy_for_browser(proxy)
            if _norm_proxy:
                options.add_argument(f'--proxy-server={_norm_proxy}')
                for _a in _anti_leak:
                    options.add_argument(_a)
                logger.info(f"[UC] Proxy/Tor üzerinden (IP gizli): {_norm_proxy}")

            # Check for local driver
            driver_path = None
            # Prioritize drivers/chromedriver.exe in project root
            from websecure.core.platform_compat import binary_name as _bn
            local_driver = Path(__file__).parent.parent / "drivers" / _bn("chromedriver")
            if local_driver.exists():
                driver_path = str(local_driver)
                logger.info(f"[UC] Using local driver: {driver_path}")
            
            logger.info("[UC] Starting browser (headless)...")
            driver = uc.Chrome(options=options, driver_executable_path=driver_path) if driver_path else uc.Chrome(options=options)
            driver.set_page_load_timeout(timeout_ms/1000)
            
            queue, visited = [start_url], set()
            while queue and len(visited) < max_pages:
                target = queue.pop(0)
                if target in visited: continue
                visited.add(target)
                try:
                    logger.info(f"[UC] Navigating to: {target}")
                    driver.get(target)
                    
                    # [WS3] XSS Kill-Cam: Capture Alerts
                    # Selenium handles alerts by blocking, we need to check explicitly
                    try:
                        from selenium.common.exceptions import NoAlertPresentException
                        try:
                            alert = driver.switch_to.alert
                            text = alert.text
                            logger.critical(f"XSS ALERT DETECTED: {text}")
                            # Record evidence
                            from websecure.core.reporting import add_result
                            add_result("xss", {
                                "url": target,
                                "type": "Reflected XSS (Verified)",
                                "severity": "Critical",
                                "evidence": {
                                    "alert_text": text,
                                    "mechanism": "browser_dialog"
                                }
                            })
                            alert.accept()
                        except NoAlertPresentException as _fix_e:
                            logger.debug(f"[crawler] {type(_fix_e).__name__}: {_fix_e!r}")
                    except Exception as e:
                        logger.debug(f"[crawler] {type(e).__name__}: {e!r}")
                        
                    time.sleep(1)

                    # Site dışına yönlendirildiyse (/redirect?to=https://github.com/...)
                    # o sayfanın linkleri hedefe ait değil — atla (O7b tur-2).
                    _cur = getattr(driver, "current_url", "") or target
                    if not _same_host(_cur, start_url):
                        continue
                    target = _cur

                    # Capture nav
                    if _same_host(target, start_url):
                        endpoints.append({"url": target, "method": "GET", "src": "nav"})
                    
                    for a in driver.find_elements("css selector", "a[href]"):
                        href = a.get_attribute("href")
                        if href:
                            full = urljoin(target, href)
                            # Only queue internal links
                            if _same_host(full, start_url): 
                                queue.append(full)
                            # But record all found links if robust
                            endpoints.append({"url": full, "method": "GET", "src": "nav"})
                            
                except Exception as e:
                    logger.debug(f"[UC] Page visit error {target}: {e}")
                    pass
            
        except Exception as e:
             logger.error(f"[UC] Strategy failed: {e}", exc_info=True)
        finally:
            if driver:
                try:
                    driver.quit()
                except Exception as exc:
                    logger.debug(f"[crawler] {type(exc).__name__}: {exc!r}")
            if tmp_profile and os.path.exists(tmp_profile):
                shutil.rmtree(tmp_profile, ignore_errors=True)

        return endpoints, None

def discover_dynamic_endpoints(
    start_url: str,
    trace_id: str | None = None,
    timeout_ms: int = 15000,
    max_pages: int = 200,
    record_dir: Optional[str] = None,
    prefer: str = "playwright",
    return_artifacts: bool = True,
    proxy: str | None = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any] | None]:
    
    # Determine strategy
    # 1. If prefer is UC and UC is available -> UC
    # 2. If prefer is Playwright (default) -> Playwright
    # 3. Fallback to the other if one fails/missing? For now, sticky.
    
    logger.info(f"[Browser] Discover starting. Prefer={prefer} (headless)")
    results = []
    artifacts = {}

    # UC Check
    has_uc = _iu.find_spec("undetected_chromedriver") is not None
    
    strategy = None
    if prefer == "uc":
        if has_uc:
            strategy = _UCStrategy()
        else:
            logger.warning("[Browser] 'uc' preferred but not installed. Falling back to Playwright.")
            strategy = _PlaywrightStrategy()
    else:
        # Default to Playwright
        strategy = _PlaywrightStrategy()
        
    if strategy:
        try:
            logger.info(f"[Browser] Using strategy: {type(strategy).__name__} Proxy={proxy}")
            # P9 fix: return_artifacts was never forwarded to strategy.discover(),
            # so the Playwright strategy always ran with return_artifacts=False and
            # returned None for artifacts — browser-discovered forms were silently lost.
            eps, arts = strategy.discover(start_url, timeout_ms, max_pages,
                                          return_artifacts=return_artifacts, proxy=proxy)
            if eps: results.extend(eps)
            if arts: artifacts.update(arts)
        except Exception as e:
            logger.error(f"[Browser] Strategy execution failed: {e}", exc_info=True)
            
    return results, artifacts


