"""
websecure.core.fp_reducer
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Soft-404 / catch-all baseline (SoftNotFoundBaseline) — tarayıcılar arası paylaşılan
"bu yol gerçekten var mı" kapısı. (Eski yeniden-üretilebilirlik/global-dedup
motoru hiçbir tarayıcıya bağlanmamıştı; tekilleştirme BaseScanner slot
birleştirmesinde, doğrulama her tarayıcının kendi kanıt kapısındadır.)
"""
from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

_logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Soft-404 / catch-all baseline — shared across scanners
# ---------------------------------------------------------------------------

@dataclass
class _NotFoundSample:
    """One observed 'response for a path that cannot exist'."""
    status: int
    length: int
    prefix: str
    location: str = ""


class SoftNotFoundBaseline:
    """Per-target soft-404 / catch-all detector — compute ONCE, reuse everywhere.

    Many targets (Angular/React SPAs, parked domains, catch-all CDNs/load balancers)
    return HTTP 200 (or a 3xx redirect) with the SAME page for EVERY path — including
    paths that cannot exist. Scanners that infer "endpoint exists" from
    ``status_code not in (404, 410)`` then fire on hundreds of phantom paths
    (this is exactly what flooded the karekod.com parked-domain scan). This class
    probes a few random impossible paths ONCE per origin to learn what the server's
    "not found" answer looks like, then lets callers ask whether a real response is
    a GENUINE hit or just the catch-all page.

    Safety contract (so this is a strict no-op on normal servers and test stubs):
      * ``is_catch_all`` is True ONLY when random impossible paths come back as
        *non-trivial* successes — body >= ``_MIN_BODY`` bytes, or a redirect with a
        Location. Empty/short responses (e.g. unit-test mocks returning empty 200)
        never count → callers behave exactly like the old status check.
      * When not catch-all, ``is_genuine_hit`` returns True for any non-404 — i.e.
        identical to the legacy ``status_code not in (404, 410)`` behaviour.
      * Any probing failure leaves ``samples`` empty → not catch-all → no-op.

    Cached per origin (thread-safe) and cleared per scan session via ``reset()``.

    DIRECTORY-AWARE (O7b, 2026-12-09): a server's "not found" answer often depends
    on the first path segment — Juice Shop serves the SPA shell (200) for ``/x`` but
    a 500 "Unexpected path" page for ``/api/x`` and ``/rest/x``. Root probes alone
    let every guessed ``/api/*`` path look real (thousands of phantom targets that
    also exhausted the target's memory). For a response under ``/<seg>/…`` one random
    sibling ``/<seg>/ws-nonexistent-…`` is probed lazily (once per segment, cached)
    and its sample joins the comparison. Same safety contract: a normal 404 sibling
    adds nothing.
    """

    _MIN_BODY = 50
    _PROBE_EXTS = (".env", ".txt", ".json", ".bak")

    _cache: Dict[str, "SoftNotFoundBaseline"] = {}
    _cache_lock = threading.Lock()
    _origin_locks: Dict[str, threading.Lock] = {}

    def __init__(self, session: Any = None, origin: str = "", *,
                 timeout: int = 5, _probe: bool = True) -> None:
        self.origin = origin
        self.samples: List[_NotFoundSample] = []
        # Lazily-probed per-first-segment samples (see class docstring).
        self._session = session if _probe else None
        self._timeout = timeout
        self._seg_samples: Dict[str, List[_NotFoundSample]] = {}
        self._seg_lock = threading.Lock()
        if _probe and session is not None and origin:
            self._probe(session, timeout)

    def _probe(self, session: Any, timeout: int) -> None:
        for ext in self._PROBE_EXTS:
            sample = self._probe_one(session, "ws-nonexistent-" + os.urandom(8).hex() + ext, timeout)
            if sample is not None:
                self.samples.append(sample)

    def _probe_one(self, session: Any, rel_path: str, timeout: int):
        """GET one impossible path; its sample, or None (404/410/network error)."""
        try:
            r = session.get(urljoin(self.origin + "/", rel_path),
                            timeout=timeout, allow_redirects=False)
        except Exception as exc:  # network error → just skip this probe
            _logger.debug("[SoftNotFound] probe failed (%s): %r", rel_path, exc)
            return None
        try:
            st = int(getattr(r, "status_code", 0) or 0)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer._probe_one", _swallowed)
            return None
        if st in (0, 404, 410):
            return None
        body = getattr(r, "text", "") or ""
        loc = ""
        try:
            loc = (getattr(r, "headers", {}) or {}).get("Location", "") or ""
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer._probe_one", _swallowed)
            loc = ""
        return _NotFoundSample(st, len(body), body[:512], loc)

    @staticmethod
    def _first_segment(url: str) -> str:
        """First path segment when the path is UNDER it (``/api/x`` → ``api``), else ''."""
        try:
            segs = [s for s in (urlparse(url or "").path or "").split("/") if s]
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer._first_segment", _swallowed)
            return ""
        return segs[0] if len(segs) >= 2 else ""

    def _segment_samples(self, url: str) -> List[_NotFoundSample]:
        seg = self._first_segment(url)
        if not seg or self._session is None or not self.origin:
            return []
        with self._seg_lock:
            cached = self._seg_samples.get(seg)
            if cached is not None:
                return cached
            sample = self._probe_one(
                self._session, f"{seg}/ws-nonexistent-{os.urandom(8).hex()}", self._timeout)
            got = [sample] if sample is not None else []
            self._seg_samples[seg] = got
            return got

    @classmethod
    def _catch_all(cls, samples: List[_NotFoundSample]) -> bool:
        return any(
            (s.length >= cls._MIN_BODY) or (300 <= s.status < 400 and bool(s.location))
            for s in samples
        )

    @property
    def is_catch_all(self) -> bool:
        return self._catch_all(self.samples)

    def may_mask(self, url: str) -> bool:
        """True if a catch-all answer exists for ``url``'s root or directory — a
        bodyless check (HEAD / status only) cannot tell a real hit there; GET it and
        ask ``is_genuine_hit``."""
        return self.is_catch_all or self._catch_all(self._segment_samples(url))

    def _baseline_samples(self, resp: Any) -> List[_NotFoundSample]:
        """Root samples + the lazily-probed sibling sample of ``resp``'s directory,
        keeping only those that describe a catch-all answer."""
        out = list(self.samples) if self.is_catch_all else []
        seg = self._segment_samples(str(getattr(resp, "url", "") or ""))
        if self._catch_all(seg):
            out.extend(seg)
        return out

    def matches_baseline(self, resp: Any) -> bool:
        """True if ``resp`` is (near-)identical to the catch-all not-found page."""
        samples = self._baseline_samples(resp)
        if not samples:
            return False
        try:
            st = int(getattr(resp, "status_code", 0) or 0)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer.matches_baseline", _swallowed)
            return False
        body = getattr(resp, "text", "") or ""
        ln = len(body)
        prefix = body[:512]
        loc = ""
        try:
            loc = (getattr(resp, "headers", {}) or {}).get("Location", "") or ""
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer.matches_baseline", _swallowed)
            loc = ""
        for s in samples:
            if st != s.status:
                continue
            if 300 <= st < 400:
                if loc and s.location and loc == s.location:
                    return True
                continue
            tol = max(64, int(s.length * 0.05))
            if abs(ln - s.length) <= tol:
                return True
            if prefix and prefix == s.prefix:
                return True
        return False

    def matches_status_length(self, url: str, status: Any, length: Any) -> bool:
        """``matches_baseline``'ın gövdesiz eşi: harici araç (ffuf/feroxbuster) yalnız
        durum + boyut bildirir. Kök ya da dizin catch-all "yok" yanıtıyla aynı durum ve
        tolerans içinde aynı boyuttaysa True (sahte isabet). Yeniden istek atılmaz
        (dizin örneği dizin başına bir kez, önbellekli)."""
        try:
            st, ln = int(status or 0), int(length or 0)
        except (TypeError, ValueError):
            return False

        class _U:  # _baseline_samples yalnız .url okur
            pass
        probe = _U()
        probe.url = url
        for s in self._baseline_samples(probe):
            if st == s.status and not (300 <= st < 400) and abs(ln - s.length) <= max(64, int(s.length * 0.05)):
                return True
        return False

    def is_genuine_hit(self, resp: Any) -> bool:
        """True if ``resp`` represents a real resource (not 404/soft-404/catch-all)."""
        try:
            st = int(getattr(resp, "status_code", 0) or 0)
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer.is_genuine_hit", _swallowed)
            return False
        if st in (0, 404, 410):
            return False
        # normal server (root AND the response's directory 404 cleanly) → legacy
        # behaviour (any non-404 = exists); matches_baseline returns False there.
        return not self.matches_baseline(resp)

    @staticmethod
    def _origin(url: str) -> str:
        try:
            p = urlparse(url or "")
            if p.scheme and p.netloc:
                return f"{p.scheme}://{p.netloc}"
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.fp_reducer._origin", _swallowed)
        return ""

    @classmethod
    def for_target(cls, session: Any, url: str) -> "SoftNotFoundBaseline":
        """Return the cached baseline for ``url``'s origin, computing it once.

        Thread-safe; only same-origin computations serialise (different origins
        never block each other). On an unparseable URL returns an empty (no-op)
        baseline so callers can use the result unconditionally.
        """
        origin = cls._origin(url)
        if not origin:
            return cls(_probe=False)
        with cls._cache_lock:
            inst = cls._cache.get(origin)
            if inst is not None:
                return inst
            olock = cls._origin_locks.setdefault(origin, threading.Lock())
        with olock:
            with cls._cache_lock:
                inst = cls._cache.get(origin)
                if inst is not None:
                    return inst
            inst = cls(session, origin)
            with cls._cache_lock:
                cls._cache[origin] = inst
            return inst

    @classmethod
    def reset(cls) -> None:
        """Clear the per-origin cache (call at the start of every scan session)."""
        with cls._cache_lock:
            cls._cache.clear()
            cls._origin_locks.clear()


__all__ = [
    "SoftNotFoundBaseline",
]
