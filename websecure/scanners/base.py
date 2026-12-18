from __future__ import annotations

import json as _json
import re
import threading
import time
import logging
from collections import OrderedDict
from concurrent.futures import as_completed
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

import requests as _requests

from ..core.http import hardened_session
from ..core.reporting import add_result, redact_sensitive
from ..core.payloads import get_payloads
from ..core.form_parser import benign_form_data as _benign_form_data
from ..core import evidence_policy as _evidence_policy
from websecure.core.concurrency import ContextThreadPoolExecutor
from websecure.core.utils.net import injection_point

# Circuit breaker — when the global breaker is OPEN (e.g. WAF returning a
# storm of 403s), every further request raises CircuitBreakerTripped. This is
# an *expected* operational condition, not a bug, so probe loops must treat it
# as a stop-signal rather than logging a full traceback per payload.
from ..core.circuit_breaker import CircuitBreakerTripped as _CircuitBreakerTripped

# PhaseAbandoned — raised by the HTTP layer when this phase was skipped by the
# watchdog; treated exactly like a tripped breaker (abort the batch quietly).
from ..core.http import PhaseAbandoned as _PhaseAbandoned

# Turkish → English severity normalization (lowercase keys for case-insensitive lookup)
# Canonical values MUST match what the DB layer and reporting use: "Info" not "Informational"
_SEVERITY_NORMALIZE_MAP: Dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
    "info": "Info",
    # Turkish variants
    "kritik": "Critical",
    "yüksek": "High",
    "orta": "Medium",
    "düşük": "Low",
    "bilgi": "Info",
}


# Zaman kanıtı ölçümü — TEK KAYNAK (sqli/cmdi/nosqli). Engel statüleri zaman
# kanıtı olamaz: WAF yanıtı gecikmeyi yükten değil kendi kuyruğundan alır.
TIMING_BLOCK_STATUSES = frozenset({403, 406, 409, 419, 429, 503, 509})


def response_seconds(resp: Any, wall: float) -> Optional[float]:
    """Yanıtın kendi ağ süresi; engel yanıtında None.

    requests ``elapsed`` yalnız SON denemenin istek→başlık süresidir: oturumun
    ban→rotasyon→yeniden deneme döngüsü, hız sınırı uykusu ve eşzamanlılık
    kuyruğu ölçüme girmez. Duvar saati (``time.time() - t0``) bunları da sayıp
    Tor/WAF altında sahte gecikme → sahte zaman-tabanlı Critical üretiyordu."""
    if int(getattr(resp, "status_code", 0) or 0) in TIMING_BLOCK_STATUSES:
        return None
    try:
        secs = resp.elapsed.total_seconds()
        if isinstance(secs, (int, float)) and secs >= 0:
            return float(secs)
    except (AttributeError, TypeError):
        pass
    return wall


class BaseScanner:
    """
    Standard base class for all WebSecure scanners.
    Replaces legacy BaseCheck and standardizes result reporting.

    Shared utilities (FAZ 2):
      - inject_param()       — URL query parameter injection
      - run_parallel_probes() — threaded probe execution
      - fetch_baseline()     — baseline HTTP request with proper error handling
      - report_finding()     — standardised finding emission

    Thread safety (FAZ 3):
      - self._results_lock protects self.results dict across threads
    """

    name: str = "base"

    # Aynı enjeksiyon noktası (tür, url, parametre) için en çok kaç bulgu üretilir.
    # Aynı parametrede çalışan 13 farklı payload 13 AYRI zafiyet değildir; eskiden
    # her biri ayrı Critical olarak raporlanıp risk skorunu/özetleri şişiriyordu
    # (benchmark: tek CMDi açığı → 28 Critical). Daha YÜKSEK önemli bir kanıt
    # gelirse yine raporlanır (yükseltme). Birden çok bulgunun anlamlı olduğu
    # tarayıcılar bu değeri sınıf düzeyinde artırabilir (0 = sınırsız).
    max_findings_per_slot: int = 1

    def __init__(self, session=None, results: Optional[Dict] = None, debug: bool = False):
        self.session = session or hardened_session()
        self.results: Dict = results if results is not None else {}
        self.debug = debug
        self.logger = logging.getLogger(f"websecure.scanners.{self.name}")
        self._results_lock = threading.Lock()
        # Deduplication: prevent identical findings from being reported twice
        self._seen_findings: set = set()
        self._seen_lock = threading.Lock()
        # LRU cache: OrderedDict maps cache_key -> (response, timestamp)
        # Max 100 entries; entries older than _CACHE_TTL seconds are re-fetched.
        self._baseline_cache: OrderedDict[str, Tuple[Optional[_requests.Response], float]] = OrderedDict()
        self._baseline_cache_lock = threading.Lock()
        self._CACHE_TTL: int = 300          # seconds before a cached entry expires
        self._CACHE_MAX_SIZE: int = 100     # max LRU entries
        self._max_workers = self._resolve_max_workers()
        if debug:
            self.logger.setLevel(logging.DEBUG)

    def _resolve_max_workers(self) -> int:
        try:
            from websecure.core.payloads import _load_cfg
            cfg = _load_cfg()
            return int((cfg.get("scan") or {}).get("max_workers", 8))
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._resolve_max_workers", _swallowed)
            return 8

    # ------------------------------------------------------------------
    # Core result methods
    # ------------------------------------------------------------------

    def add(self, bucket: str, entry: Dict[str, Any]) -> None:
        """
        Add a finding to the results bucket.
        Thread-safe: protects self.results with a lock.
        Handles redaction, enrichment (timestamp), and centralized reporting.
        """
        # 1. Enrich
        if "timestamp" not in entry:
            entry["timestamp"] = time.time()

        # 2. Redact
        safe_entry = redact_sensitive(entry)

        # 3. Store — protected by lock
        #
        # BUG FIX (2026-06-21, file_upload çökmesi): scanner'lar global ``ctx.results``
        # dict'ini paylaşır ve orada bazı kovalar LİSTE DEĞİL'dir — ``meta`` bir dict
        # (reporting.build_summary onu metadata nesnesi olarak kullanır), ``*_summary``
        # de dict'tir. Eski kod her kovayı liste varsayıp ``.append()`` çağırıyordu →
        # ``self.add("meta", {...})`` (örn. file_upload "no_endpoints" durumu)
        # ``AttributeError: 'dict' object has no attribute 'append'`` ile TÜM tarayıcıyı
        # çökertiyordu. Artık liste-olmayan rezerve kovaya yerel append YAPMAYIZ; kayıt
        # yine 4. adımda merkezi rapora (add_result, meta'yı doğru ele alır) gider.
        with self._results_lock:
            existing = self.results.get(bucket)
            if existing is None:
                self.results[bucket] = [safe_entry]
            elif isinstance(existing, list):
                existing.append(safe_entry)
            # else: rezerve non-list kova (meta/-summary) — yerel kopyayı bozma,
            #       merkezi rapora yazılması (aşağıda) yeterli.

        # 4. Central Report & Alert (has its own RLock internally)
        add_result(bucket, safe_entry)

        # 5. Log
        sev = safe_entry.get("severity", "Info")
        msg = safe_entry.get("type") or safe_entry.get("status") or safe_entry.get("issue")
        self.logger.debug(f"[{sev.upper()}] {bucket}: {msg}")

    def set_summary(self, bucket: str, count: int) -> None:
        self.results[f"{bucket}_summary"] = {"vulnerabilities": count}

    def create_finding(self, type: str, url: str, severity: str = "Info",
                       details: str = "", evidence: Optional[dict] = None, **kwargs) -> dict:
        """Create a standardised finding dict."""
        finding: Dict[str, Any] = {
            "type": type,
            "url": url,
            "severity": severity,
            "detail": details,
        }
        if evidence:
            finding["evidence"] = evidence
        finding.update(kwargs)
        return finding

    # Statuses that mean an auth/abuse request was actually PROCESSED by the app
    # (credentials evaluated, input validated). 403/423/429/503 = blocked or
    # throttled (a WAF ban IS rate limiting); 404/405/3xx/5xx = the endpoint never
    # handled the attempt. Neither may count as "accepted" in a rate-limit test.
    _PROCESSED_ATTEMPT_STATUSES = frozenset({200, 201, 202, 204, 400, 401, 422})
    RATE_LIMITED_STATUSES = frozenset({403, 423, 429, 503})

    @classmethod
    def attempt_processed(cls, status: Any) -> bool:
        """True when a brute/abuse attempt reached app logic (see the sets above)."""
        try:
            return int(status) in cls._PROCESSED_ATTEMPT_STATUSES
        except (TypeError, ValueError):
            return False

    def path_exists(self, resp: Any) -> bool:
        """Robust replacement for the ``status_code not in (404, 410)`` existence test.

        On a normal server this is identical to the legacy check (any non-404/410
        status ⇒ exists). On a soft-404 / catch-all server (SPA, parked domain,
        catch-all CDN that answers 200/redirect for EVERY path) it additionally
        requires the response to differ from the server's learned "not found" page,
        which kills the phantom-endpoint false-positive class project-wide.

        Fails safe: any error, or an undetermined origin, preserves legacy behaviour
        (returns True for non-404/410) — it never suppresses on uncertainty.
        """
        try:
            st = int(getattr(resp, "status_code", 0) or 0)
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base.path_exists", _swallowed)
            return False
        if st in (404, 410) or st == 0:
            return False
        if self._is_auth_wall(resp):
            return False
        try:
            from websecure.core.fp_reducer import SoftNotFoundBaseline
            url = getattr(resp, "url", "") or ""
            baseline = SoftNotFoundBaseline.for_target(self.session, url)
            return baseline.is_genuine_hit(resp)
        except Exception as exc:  # any failure → legacy behaviour, never over-suppress
            self.logger.debug(f"[{self.name}] path_exists fallback: {exc!r}")
            return True

    _PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password", re.I)
    _LOGIN_PATH_RE = re.compile(r"(?i)(?:log|sign)[-_]?in|auth|giris|oturum")

    @classmethod
    def _is_auth_wall(cls, resp: Any) -> bool:
        """İstenen yol bir GİRİŞ SAYFASINA yönlendirildi mi? (kaynağa erişilmedi)

        Korumalı her adres giriş formuna 302'ler; takip edilen 200 giriş sayfası
        "yol var / erişilebilir" sanılıyordu (kimlikli e2e: 7 sahte Workflow Skip).
        Yönlendirme + farklı son yol + parola alanı + istenen yol giriş yolu değil.
        """
        try:
            history = getattr(resp, "history", None) or []
            if not history:
                return False
            asked = urlparse(str(getattr(history[0], "url", "") or "")).path
            final = urlparse(str(getattr(resp, "url", "") or "")).path
            if not final or final == asked or cls._LOGIN_PATH_RE.search(asked or ""):
                return False
            return bool(cls._PASSWORD_INPUT_RE.search((getattr(resp, "text", "") or "")[:20000]))
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._is_auth_wall", _swallowed)
            return False

    def run(self, target: str, **kwargs) -> Any:
        raise NotImplementedError("Scanners must implement run()")

    # ------------------------------------------------------------------
    # FAZ 2.4 — Standardised finding emission
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_severity(sev: str) -> str:
        """Normalize severity string, including Turkish variants."""
        return _SEVERITY_NORMALIZE_MAP.get((sev or "").lower().strip(), sev or "Info")

    def report_finding(
        self,
        *,
        vuln_type: str = "",
        url: str = "",
        param: str = "",
        payload: str = "",
        severity: str = "",
        evidence: str = "",
        extra: Optional[Dict] = None,
        # legacy alias used by some scanners
        type: str = "",
        **kwargs: Any,
    ) -> None:
        # SAVUNMACI: bazı prober'lar finding dict'ini **spread ile geçiriyor ve
        # dict'te `url`/`severity` olmayabiliyor. Eskiden bunlar zorunlu keyword
        # olduğundan "missing required argument" ile TÜM taramayı çökertiyordu.
        # url'i kwargs/extra/target'tan kurtar; severity yoksa Info varsay;
        # yine de url yoksa bulguyu sessizce atla (çökme yok).
        if not url:
            url = (
                str(kwargs.pop("url", "") or "")
                or str((extra or {}).get("url", "") or "")
                or str(kwargs.pop("target", "") or "")
            )
        if not severity:
            severity = str(kwargs.pop("severity", "") or "") or "Info"
        if not url:
            self.logger.debug(
                f"[{self.name}] report_finding atlandı (url yok): "
                f"{vuln_type or type or 'finding'}"
            )
            return
        """
        Unified finding reporter used by all scanners.
        Replaces the per-scanner _report_vuln / _report_finding methods.
        Calls self.add() once — never call add_result() directly from scanners.
        Severity is determined by CVSS v3.1 scoring; scanner-provided value is a hint.
        Accepts `type=` as a legacy alias for `vuln_type=`.
        Extra keyword arguments are merged into the finding entry.
        """
        resolved_type = vuln_type or type

        # Deduplicate: suppress exact-duplicate findings within this scanner instance
        dedup_key = (resolved_type, url, param, (payload or "")[:80])
        with self._seen_lock:
            if dedup_key in self._seen_findings:
                self.logger.debug(
                    f"[{self.name}] Duplicate finding suppressed: {resolved_type} @ {url}"
                    + (f" param={param}" if param else "")
                )
                return
            if not self._admit_slot(resolved_type, url, param, severity):
                self.logger.debug(
                    f"[{self.name}] Aynı enjeksiyon noktası için ek payload bulgusu "
                    f"birleştirildi: {resolved_type} @ {url} param={param} payload={str(payload)[:60]!r}"
                )
                return
            self._seen_findings.add(dedup_key)

        entry: Dict[str, Any] = {
            "type": resolved_type,
            "severity": self._normalize_severity(severity),
            "url": url,
            "parameter": param,
            "payload": payload,
        }
        if evidence:
            entry["evidence"] = evidence
        if kwargs:
            entry.update(kwargs)
        if extra:
            entry.update(extra)

        # Per-finding exploit evidence — attach exactly WHAT was sent (payload +
        # injection point, reconstructed) and WHAT came back (captured response).
        # Centralised here so every scanner gets it without per-scanner changes.
        self._attach_exchange_evidence(entry, resolved_type, url, param, payload)
        # Kanıt standardı (O6a): confidence tek merkezden; kanıtsız High/Critical
        # bir kademe düşer + manuel doğrulama işareti (bulgu asla silinmez).
        _evidence_policy.apply(entry)

        self.add("offensive", entry)
        self.logger.warning(
            f"[{self.name.upper()}] {resolved_type} FOUND: {url} [{entry['severity']}]"
            + (f" (param={param})" if param else "")
        )
        # extracted_data varsa terminalde okunabilir özet göster
        _ed = entry.get("extracted_data")
        if _ed and isinstance(_ed, dict):
            try:
                from websecure.core.evidence_extractor import format_extracted_data
                _summary = format_extracted_data(entry)
                if _summary:
                    self.logger.warning(
                        f"[{self.name.upper()}] EXTRACTED DATA:\n{_summary}"
                    )
            except Exception as _swallowed:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base.report_finding", _swallowed)

    _SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

    def _admit_slot(self, vuln_type: str, url: str, param: Any, severity: str) -> bool:
        """(tür, url, parametre) slotu için bulguya izin ver/verme (``_seen_lock`` altında).

        Yalnız parametreli (enjeksiyon) bulgulara uygulanır; parametresiz bulgular
        (başlık/yapılandırma kontrolleri) yalnız tam-tekrar kuralına tabidir.
        """
        cap = int(getattr(self, "max_findings_per_slot", 1) or 0)
        if not param or cap <= 0:
            return True
        slots = self.__dict__.setdefault("_finding_slots", {})
        key = (vuln_type, injection_point(url), str(param))
        rank = self._SEV_RANK.get(self._normalize_severity(severity).lower(), 0)
        count, best = slots.get(key, (0, -1))
        if count >= cap and rank <= best:
            return False
        slots[key] = (count + 1, max(best, rank))
        return True

    # ------------------------------------------------------------------
    # Per-finding exploit evidence (request sent + response received)
    # ------------------------------------------------------------------

    def _attach_exchange_evidence(self, entry: Dict[str, Any], vuln_type: str,
                                  url: str, param: str, payload: str) -> None:
        """
        Attach human-readable request/response evidence to a finding so the report
        can show exactly what the scanner did. Best-effort; never raises.

          • ``request``  — reconstructed from the known injection point (method,
                           url, param, payload). Always deterministic.
          • ``response`` — the most recent HTTP exchange captured for this thread
                           (status + headers + body snippet), but only attached if
                           it actually corresponds to this finding (same endpoint
                           or the payload is visible in it) so we never show a
                           misleading baseline response.

        Existing request/response/raw_* fields a scanner already set are preserved.
        """
        try:
            method = str(entry.get("method") or "GET").upper()
            if not entry.get("request") and not entry.get("raw_request"):
                entry["request"] = self._reconstruct_request(method, url, param, payload)

            if not entry.get("response") and not entry.get("raw_response"):
                try:
                    from ..core.http import get_last_exchange
                    ex = get_last_exchange()
                except Exception as _swallowed:
                    logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._attach_exchange_evidence", _swallowed)
                    ex = None
                if isinstance(ex, dict):
                    same_endpoint = False
                    try:
                        fp, ep = urlparse(url), urlparse(str(ex.get("url", "")))
                        same_endpoint = (fp.netloc == ep.netloc and fp.path == ep.path)
                    except Exception as _swallowed:
                        logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._attach_exchange_evidence", _swallowed)
                        same_endpoint = False
                    payload_seen = bool(payload) and (
                        payload in str(ex.get("url", ""))
                        or payload in str(ex.get("req_params", ""))
                        or payload in str(ex.get("req_data", ""))
                    )
                    if same_endpoint or payload_seen:
                        entry["response"] = self._format_response(ex)
                        entry.setdefault("http_status", ex.get("status"))
        except Exception as exc:  # evidence is best-effort, never break reporting
            self.logger.debug(f"[{self.name}] exchange evidence attach failed: {exc!r}")

    @staticmethod
    def _reconstruct_request(method: str, url: str, param: str, payload: str) -> str:
        """Build a readable HTTP request showing the exact injection point."""
        try:
            p = urlparse(url)
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._reconstruct_request", _swallowed)
            return f"{method} {url}"
        path = p.path or "/"
        query = f"?{p.query}" if p.query else ""
        lines = [f"{method} {path}{query} HTTP/1.1"]
        if p.netloc:
            lines.append(f"Host: {p.netloc}")
        if param and payload:
            lines.append("")
            lines.append(f"[*] Enjeksiyon noktası: parametre '{param}'")
            lines.append(f"[*] Gönderilen payload: {payload}")
        elif payload:
            lines.append("")
            lines.append(f"[*] Gönderilen payload: {payload}")
        return "\n".join(lines)

    @staticmethod
    def _format_response(ex: Dict[str, Any]) -> str:
        """Format a captured exchange snapshot into a readable response block."""
        lines = [f"HTTP {ex.get('status', '?')}  ({ex.get('elapsed_ms', '?')} ms)"]
        for k, v in (ex.get("resp_headers") or {}).items():
            lines.append(f"{k}: {v}")
        snippet = (ex.get("resp_snippet") or "").strip()
        if snippet:
            lines.append("")
            lines.append("--- Yanıt gövdesi (ilk 2KB) ---")
            lines.append(snippet)
        return "\n".join(lines)


    def _should_skip_param(self, param_name: str, attack_category: str, value: str = "") -> bool:
        """
        Context-aware param filter.
        Returns True when this param is irrelevant for the given attack category
        (e.g. a CSRF token for SQLi, or a redirect param for NoSQLi).
        Applies tech-stack filtering: if MongoDB detected, SQLi is skipped.
        Falls back to False (don't skip) on any import/analysis error.
        """
        try:
            from ..core.analysis import analyze_input_context, should_skip_payload_category
            tech = set(self.results.get("tech_stack", [])) or None
            ctx = analyze_input_context(name=param_name, value=value, source="param")
            return should_skip_payload_category(ctx.context, attack_category, tech_stack=tech)
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._should_skip_param", _swallowed)
            return False


    # ------------------------------------------------------------------
    # FAZ 2.1 — URL parameter injection (replaces _inject_param duplicates)
    # ------------------------------------------------------------------

    def inject_param(self, url: str, param: str, value: str) -> str:
        """
        Inject *value* into URL query parameter *param*.
        Replaces the identical _inject_param implementations in xss, sqli, open_redirect.
        """
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query))
        params[param] = value
        return urlunparse(parsed._replace(query=urlencode(params)))

    # ------------------------------------------------------------------
    # FAZ 2.2 — Parallel probe execution (replaces ThreadPoolExecutor boilerplate)
    # ------------------------------------------------------------------

    def run_parallel_probes(
        self,
        probe_fn: Callable[[str], Optional[Any]],
        payloads: List[str],
        *,
        max_workers: int = 0,
        stop_on_first: bool = True,
    ) -> List[Any]:
        """
        Execute *probe_fn(payload)* for each payload in a thread pool.
        Returns a list of truthy results from probe_fn.

        If stop_on_first=True (default), cancels remaining futures after the
        first truthy result — equivalent to the early-exit pattern all scanners used.

        Any exception raised by probe_fn is logged at DEBUG and skipped (not swallowed
        silently — the log entry is always emitted).
        """
        if max_workers <= 0:
            max_workers = self._max_workers
        hits: List[Any] = []

        cb_tripped = False
        with ContextThreadPoolExecutor(max_workers=max_workers) as exe:
            # ContextThreadPoolExecutor: işçi, çağıranın ACTIVE_PHASE'ini devralır
            # (aksi halde faz "discovery" görünür ve tüm POST probe'ları
            # idempotent-first politikasınca sessizce engellenir).
            futures = {
                exe.submit(probe_fn, p): p
                for p in payloads
            }
            for fut in as_completed(futures):
                try:
                    result = fut.result()
                except (_CircuitBreakerTripped, _PhaseAbandoned) as exc:
                    # The global circuit breaker is OPEN — every remaining probe in
                    # this batch will instantly trip too. Aborting here avoids both
                    # the 200+ duplicate tracebacks seen in the wild and the wasted
                    # work of churning through payloads that cannot be sent. Logged
                    # once, at WARNING (not ERROR/traceback): this is expected.
                    if not cb_tripped:
                        cb_tripped = True
                        self.logger.warning(
                            f"[{self.name}] Aborting remaining probes in this batch "
                            f"(circuit breaker open or phase abandoned): {exc}"
                        )
                    for f in futures:
                        f.cancel()
                    break
                except _requests.exceptions.RequestException as exc:
                    self.logger.debug(
                        f"[{self.name}] Probe raised network error: {exc!r}"
                    )
                    continue
                except Exception as exc:  # noqa: BLE001 — last-resort catch with full logging
                    self.logger.error(
                        f"[{self.name}] Unexpected error in probe future: {exc!r}",
                        exc_info=True,
                    )
                    continue

                if result:
                    hits.append(result)
                    if stop_on_first:
                        for f in futures:
                            f.cancel()
                        break

        return hits

    # ------------------------------------------------------------------
    # FAZ 2.3 — Baseline response fetch (replaces duplicated baseline logic)
    # ------------------------------------------------------------------


    def fetch_baseline(
        self,
        url: str,
        *,
        method: str = "GET",
        data: Optional[Dict] = None,
        timeout: int = 10,
        form: Optional[Dict[str, Any]] = None,
    ) -> Optional[_requests.Response]:
        """
        Fetch a baseline response with explicit network error handling.
        Returns the Response on success, None on failure (always logs the failure).

        Caching policy (LRU + TTL):
          - Max 100 entries (LRU eviction of least-recently-used when full).
          - Entries expire after 300 seconds (TTL); stale entries are re-fetched.
        """
        cache_key = f"{method}:{url}" + (":captured" if isinstance(form, dict) else "")
        now = time.monotonic()

        with self._baseline_cache_lock:
            if cache_key in self._baseline_cache:
                cached_resp, cached_ts = self._baseline_cache[cache_key]
                if now - cached_ts < self._CACHE_TTL:
                    # Fresh hit — move to end (most-recently-used)
                    self._baseline_cache.move_to_end(cache_key)
                    return cached_resp
                # Stale — remove and re-fetch
                del self._baseline_cache[cache_key]

        resp: Optional[_requests.Response] = None
        try:
            if isinstance(form, dict) and method != "GET":
                # Yakalanmış SPA isteği: baseline da payload'larla AYNI biçimde
                # (JSON + başlıklar) olmalı, yoksa 401/415 baseline ile 400
                # payload yanıtı karşılaştırılıp sahte fark üretilir.
                _h, _json_only, _body = self.captured_form_shape(form, data or {})
                if _json_only:
                    resp = self.session.request(method, url, timeout=timeout,
                                                json=_body, headers=_h or None)
                else:
                    resp = self.session.request(method, url, timeout=timeout,
                                                data=data or {}, headers=_h or None)
            elif method == "POST":
                resp = self.session.post(url, data=data or {}, timeout=timeout)
            else:
                resp = self.session.get(url, timeout=timeout)
        except _requests.exceptions.Timeout as exc:
            self.logger.warning(f"[{self.name}] Baseline timed out for {url}: {exc!r}")
        except _requests.exceptions.ConnectionError as exc:
            self.logger.warning(f"[{self.name}] Baseline connection error for {url}: {exc!r}")
        except _requests.exceptions.RequestException as exc:
            self.logger.warning(f"[{self.name}] Baseline request failed for {url}: {exc!r}")

        with self._baseline_cache_lock:
            # LRU eviction: drop the oldest entry if at capacity
            while len(self._baseline_cache) >= self._CACHE_MAX_SIZE:
                self._baseline_cache.popitem(last=False)
            self._baseline_cache[cache_key] = (resp, time.monotonic())
        return resp

    # ------------------------------------------------------------------
    # Smart payload retrieval (unchanged)
    # ------------------------------------------------------------------

    def get_smart_payloads(self, category: str, param_name: str,
                           tech_stack: Optional[set] = None) -> List[str]:
        """
        Smart Payload Retriever:
        1. Checks if we have context for this parameter (from Crawler).
        2. Adjusts payload list based on context.
        3. Uses technology stack if provided.

        Uses the advanced PayloadEngine (v2) rather than the flat wordlist so every
        scanner gets: the base wordlist + CMS-specific PoCs + score-ranking (highest
        signal payloads first) and, when a WAF is in play, WAF-bypass MUTATION
        variants (case/comment/encoding tricks). This is what turns the engine from
        "generic wordlist spray" into context- and defence-aware attacking. Falls
        back to the flat wordlist if the engine is unavailable, so detection (and the
        100%-recall benchmark) never regresses.
        """
        if tech_stack is None:
            tech_stack = set(self.results.get("tech_stack", []))

        payloads: List[str] = []
        try:
            from websecure.core.payload_engine import get_payloads_v2
            waf_present = self._waf_detected()
            payloads = get_payloads_v2(
                category,
                tech_tags=list(tech_stack) if tech_stack else None,
                apply_mutations=waf_present,   # WAF-bypass mutation variants when a WAF/blocking is seen
                apply_encoding=waf_present,    # URL/double/unicode/hex/utf16 encoding variants too
                limit=600 if waf_present else 250,
            )
            # Escalate with the creative WAF-bypass arsenal (core.mutator.Mutator):
            # MySQL version-comments, boolean equivalents, fullwidth/confusables,
            # base85/zlib, protocol obfuscation, polyglots — the "unexpected"
            # evasions signature WAFs miss. Only when blocking is actually happening
            # so non-WAF scans stay fast and clean.
            if waf_present:
                payloads = self._apply_creative_waf_bypass(category, payloads)
        except Exception as exc:
            self.logger.debug(f"[SmartPayload] PayloadEngine v2 unavailable, flat list: {exc!r}")
            payloads = []
        if not payloads:
            payloads = get_payloads(category, tech_tags=tech_stack)

        if self.debug:
            self.logger.debug(
                f"[SmartPayload] {param_name}: {category} için {len(payloads)} payload."
            )
        return payloads

    def _waf_detected(self) -> bool:
        """Best-effort: has a WAF been fingerprinted / inferred for this target?

        Used to decide whether to spend extra requests on WAF-bypass payload
        mutations. Conservative — returns False on any uncertainty so non-WAF
        scans stay fast and low-noise.
        """
        try:
            r = self.results or {}
            for key in ("waf", "waf_detection", "waf_fingerprint", "waf_detect"):
                v = r.get(key)
                if isinstance(v, dict) and (v.get("detected") or v.get("vendor") or v.get("name")):
                    return True
                if isinstance(v, list) and any(
                    isinstance(x, dict) and (x.get("vendor") or x.get("name") or x.get("detected"))
                    for x in v
                ):
                    return True
            if r.get("waf_present"):
                return True
            # OBSERVED blocking is itself a reason to escalate to bypass payloads —
            # WAF fingerprinting frequently misses edge WAFs (e.g. the wild scan
            # logged "No WAF Detected" while the target was firing a 403 storm).
            if len(r.get("anti_block_event") or []) >= 3:
                return True
            try:
                from websecure.core.http import HTTP_METRICS as _M
                blocked = (int(_M.get("403", 0) or 0)
                           + int(_M.get("429", 0) or 0)
                           + int(_M.get("ban_403", 0) or 0))
                if blocked >= 5:
                    return True
            except Exception as _swallowed:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._waf_detected", _swallowed)
            # Circuit-breaker trips capture BOTH 403/429 floods AND silent blocking
            # (connection resets/timeouts trip it via consecutive errors) — so a
            # target that drops us without a clear 403 still escalates to bypass.
            try:
                from websecure.core.circuit_breaker import get_circuit_breaker
                cb = get_circuit_breaker()
                if hasattr(cb, "get_trip_log") and cb.get_trip_log():
                    return True
            except Exception as _swallowed:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._waf_detected", _swallowed)
            return False
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._waf_detected", _swallowed)
            return False

    def _apply_creative_waf_bypass(self, category: str, payloads: List[str]) -> List[str]:
        """
        Fold the creative WAF-bypass arsenal (core.mutator.Mutator) onto the base
        payloads. These category-specific transforms are exactly the evasions a
        signature WAF normalises/decodes but its regex misses: MySQL inline
        version-comments (/*!50000UNION*/), boolean equivalents (1 IN (1), 1=1e0),
        fullwidth & unicode confusables, base85/zlib/XOR encodings, JS protocol
        obfuscation (java\\tscript:, j&#97;vascript:), and multi-context polyglots.

        Bounded (mutates only the top base payloads) and dedup-preserving so it
        enriches without exploding the request count unboundedly.
        """
        out: List[str] = list(payloads)
        seen: set = set(payloads)
        _CAP = 1000
        # Famous multi-context polyglots first (high-value one-shot bypass) so they
        # are never crowded out by the mutation cap. Bunlar XSS/şablon-merkezli
        # (<svg/onload=…>, {{7*7}}); sqli/cmdi/nosqli/lfi'ye eklemek ALAKASIZ gürültü
        # üretir (ve tam da kaçınmak istediğimiz imzaları taşır) → yalnız XSS-benzeri
        # kategorilerde ekle. Diğerleri saf kategori-özgü mutasyon alır.
        _POLYGLOT_CATEGORIES = {"xss", "dom_xss", "stored_xss", "ssti", "generic", ""}
        if (category or "").lower() in _POLYGLOT_CATEGORIES:
            try:
                from websecure.core.mutator import Mutator
                for pg in Mutator.mutate_polyglot("", max_variants=6):
                    if pg and pg not in seen:
                        seen.add(pg)
                        out.append(pg)
            except Exception as _swallowed:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._apply_creative_waf_bypass", _swallowed)
        # AdaptiveMutationEngine combines the generic tricks (case/comment/whitespace/
        # URL/double-URL/hex/concat) + UNICODE CONFUSABLES (Cyrillic look-alikes that
        # visually match but differ at byte level) + the full core.mutator.Mutator
        # category arsenal — in one call. Strictly richer than calling Mutator alone.
        try:
            from websecure.core.waf_bypass import (
                AdaptiveMutationEngine,
                classify_bypass_strategy as _cbs,
                get_global_scorer as _ggs,
            )
            engine = AdaptiveMutationEngine()
            # Generate variants, grouped by evasion strategy.
            groups: Dict[str, List[str]] = {}
            for base in payloads[:20]:
                if not base:
                    continue
                try:
                    variants = engine.mutate(base, category=category)
                except Exception as _swallowed:
                    logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._apply_creative_waf_bypass", _swallowed)
                    variants = []
                for v in variants:
                    if not v or v in seen:
                        continue
                    seen.add(v)
                    groups.setdefault(_cbs(v) or "_plain", []).append(v)
            # ML-scorer ordering: evasions that have actually been getting THROUGH
            # this target's WAF (epsilon-greedy, learned live from 403/200 outcomes)
            # are emitted first → with stop-on-first probing the working bypass is
            # found sooner and the scorer keeps adapting.
            strat_names = [s for s in groups if s != "_plain"]
            try:
                ranked = _ggs().rank_strategies(strat_names)
            except Exception as _swallowed:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "scanners.base._apply_creative_waf_bypass", _swallowed)
                ranked = strat_names
            ordered = ranked + [s for s in groups if s not in ranked]
            for strat in ordered:
                for v in groups.get(strat, []):
                    if len(out) >= _CAP:
                        break
                    out.append(v)
        except Exception as exc:
            self.logger.debug(f"[SmartPayload] AdaptiveMutationEngine unavailable: {exc!r}")
        self.logger.debug(
            f"[SmartPayload] creative WAF-bypass: {len(payloads)} -> {len(out)} payload ({category})"
        )
        return out

    # ------------------------------------------------------------------
    # Runtime WAF-evasion (gated) — reusable by every injection scanner
    # ------------------------------------------------------------------

    def waf_evade(self, category: str, payloads: List[str]) -> List[str]:
        """
        Bir WAF parmak-izlenmiş/engelleme gözlenmişse `payloads`'ı WAF-bypass
        mutasyon/encoding/yaratıcı varyantlarıyla genişletir — yani imza-içeren
        ham payload'ları (' OR '1'='1, <script>alert(1)</script>) WAF'ın regex'inin
        kaçırdığı kılıklara çevirir. Böylece imza-seli → ban riski düşer ve bypass
        bulunur.

        WAF YOKSA tam no-op: orijinal liste aynen döner → temiz hedefte/benchmark'ta
        davranış ve FP=0/Recall=100% AYNEN korunur. XSS bunu zaten get_smart_payloads
        üzerinden alır; bu yardımcı aynı katmanı diğer enjeksiyon tarayıcılarına
        (sqli/cmdi/nosqli…) get_smart_payloads'ı yeniden yazmadan taşır.
        """
        try:
            if not payloads or not self._waf_detected():
                return payloads
            # OOB token taşıyan payload'ları mutasyona SOKMA — encoding token'ı
            # ({{OOB}}) bozar ve send-time substitute_oob eşleşmesini kaçırır.
            mutable = [p for p in payloads if "{{OOB}}" not in p]
            if not mutable:
                return payloads
            evaded = self._apply_creative_waf_bypass(category, mutable)
            if not evaded:
                return payloads
            # Token'lı (mutasyona girmeyen) payload'ları başta koru.
            keep = [p for p in payloads if "{{OOB}}" in p]
            merged = keep + [e for e in evaded if e not in set(keep)]
            return merged or payloads
        except Exception as exc:
            self.logger.debug(f"[waf_evade] atlandı ({category}): {exc!r}")
            return payloads

    def waf_evade_tagged(self, category: str, tagged: List[tuple]) -> List[tuple]:
        """
        waf_evade'in (payload, tag) demet listeleri için sürümü (cmdi/nosqli/ssti
        gibi her payload'ı bir teknik/regex etiketiyle taşıyan tarayıcılar). Üretilen
        her bypass varyantı, türetildiği orijinal payload'ın ETİKETİNİ devralır →
        tespit mantığı (success regex/technique) bozulmaz. WAF yoksa no-op.
        """
        try:
            if not tagged or not self._waf_detected():
                return tagged
            out: List[tuple] = list(tagged)
            seen = {t[0] for t in tagged if t and t[0]}
            # Yalnız ilk N tabanı mutasyona uğrat (istek sayısı patlamasın).
            for entry in list(tagged)[:25]:
                if not entry or not entry[0]:
                    continue
                base, tag = entry[0], (entry[1] if len(entry) > 1 else "")
                # OOB token taşıyanları atla (encoding token'ı bozar).
                if "{{OOB}}" in str(base):
                    continue
                for v in self._apply_creative_waf_bypass(category, [base]):
                    if v and v not in seen and v != base:
                        seen.add(v)
                        out.append((v, tag))
            return out
        except Exception as exc:
            self.logger.debug(f"[waf_evade_tagged] atlandı ({category}): {exc!r}")
            return tagged

    # ------------------------------------------------------------------
    # Form submission across content types (form-encoded + JSON)
    # ------------------------------------------------------------------

    @staticmethod
    def form_base_data(inputs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Form gövdesinin taban değerleri; boş kullanıcı alanları bağlama uygun
        geçerli değerle dolar (bkz. :func:`core.form_parser.benign_form_data`) →
        bir alana yük atılırken kardeşler sunucu doğrulamasını geçer ve yük
        gerçekten sorguya/komuta ulaşır."""
        return _benign_form_data(inputs)

    @staticmethod
    def captured_form_shape(form: Optional[Dict[str, Any]],
                            data: Dict[str, Any]) -> Tuple[Dict[str, str], bool, Dict[str, Any]]:
        """Tarayıcıda yakalanmış SPA isteğinin tekrar biçimi → (başlıklar, yalnız-JSON mu, JSON gövde).

        Yakalanan istek (``source == "spa_submit_capture"``) zaten JSON'dur: form-
        encoded varyantı boşa istektir ve BaaS uçları ``apikey`` gibi başlıklar
        olmadan 401 döner (payload alana ulaşmaz). Orijinali dize OLMAYAN alanlar
        (``raw_json``: nesne/bool/sayı) — o anda enjekte EDİLMİYORSA — orijinal
        tipine döndürülür ki istek şemadan reddedilmesin."""
        if not isinstance(form, dict):
            return {}, False, dict(data)
        headers = {str(k): str(v) for k, v in (form.get("headers") or {}).items()}
        json_only = str(form.get("enctype") or "").lower() == "application/json"
        body = dict(data)
        for inp in form.get("inputs") or []:
            if not (isinstance(inp, dict) and inp.get("raw_json")):
                continue
            name = inp.get("name")
            if name in body and body[name] == inp.get("value"):
                try:
                    body[name] = _json.loads(str(inp.get("value")))
                except ValueError:
                    pass
        return headers, json_only, body

    def submit_form_variants(self, action: str, data: Dict[str, Any], method: str,
                             timeout: int = 8,
                             form: Optional[Dict[str, Any]] = None) -> List[Tuple[str, Any]]:
        """
        Submit *data* to *action* and return a list of ``(strategy, response)``.

        For POST/PUT/PATCH this sends the body BOTH as
        ``application/x-www-form-urlencoded`` AND as ``application/json`` — because
        SPA auth / registration / payment APIs (React/Next/Vue) very often accept
        ONLY JSON: a classic form-encoded POST there returns 400/415 and the
        injected field (name/email/password/card) never reaches the application.
        GET is sent as a query string. Scanners loop the returned responses and run
        their own detection on each. All network errors are swallowed (debug-logged).

        *form*: tarayıcıda yakalanmış SPA isteği verilirse (bkz.
        :meth:`captured_form_shape`) yalnız JSON, yakalanan başlıklarla gönderilir.
        """
        out: List[Tuple[str, Any]] = []
        m = (method or "GET").upper()
        headers, json_only, json_body = self.captured_form_shape(form, data)
        if m == "GET":
            try:
                out.append(("get", self.session.get(action, params=data, timeout=timeout,
                                                     headers=headers or None)))
            except _requests.exceptions.RequestException as exc:
                self.logger.debug(f"[{self.name}] form GET failed for {action}: {exc!r}")
            return out
        _bodies: Tuple[Tuple[str, Dict[str, Any]], ...] = (
            (("json", {"json": json_body}),) if json_only
            else (("form", {"data": data}), ("json", {"json": json_body})))
        for strat, kw in _bodies:
            if headers:
                kw = {**kw, "headers": headers}
            try:
                out.append((strat, self.session.request(m, action, timeout=timeout, **kw)))
            except _requests.exceptions.RequestException as exc:
                self.logger.debug(f"[{self.name}] form {strat} {m} failed for {action}: {exc!r}")
        return out
