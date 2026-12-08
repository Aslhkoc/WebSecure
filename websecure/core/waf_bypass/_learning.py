"""Öğrenen bypass: WAFBypassMLScorer (epsilon-greedy), strateji sınıflandırma, AdaptiveMutationEngine.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import random
import threading
import time
from collections import defaultdict
from typing import Any
from typing import Dict
from typing import List
from websecure.core.waf_bypass._headers import (
    logger,
)


# ---------------------------------------------------------------------------
# WAFBypassMLScorer — epsilon-greedy scoring for strategy selection
# ---------------------------------------------------------------------------

class WAFBypassMLScorer:
    """
    ML/scoring-based WAF bypass strategy selector.

    Tracks per-strategy success rates across requests. Uses epsilon-greedy
    selection: 80% exploit the best-scoring strategy, 20% explore randomly.

    Feed outcomes via record_attempt(). Retrieve ranked strategies via
    rank_strategies().

    SOLID/SRP: Only responsible for strategy scoring and selection.
    """

    def __init__(self, epsilon: float = 0.20, decay: float = 0.95):
        """
        epsilon: exploration probability (0.20 = 20% random exploration)
        decay:   score decay factor applied over time (0.95 per ranking call)
        """
        self._epsilon = epsilon
        self._decay = decay
        self._stats: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {"attempts": 0, "successes": 0, "score": 0.5, "last_ts": 0.0}
        )
        self._lock = threading.Lock()

    def record_attempt(
        self,
        strategy: str,
        *,
        blocked: bool,
        status_code: int = 200,
        response_time_ms: float = 0.0,
    ) -> None:
        """
        Record the outcome of applying a bypass strategy.

        blocked=False -> request got through (success).
        blocked=True  -> WAF still blocked (failure).
        """
        with self._lock:
            st = self._stats[strategy]
            st["attempts"] += 1
            st["last_ts"] = time.time()
            if not blocked:
                st["successes"] += 1
            # Bayesian-style score: (successes + 1) / (attempts + 2)
            st["score"] = (st["successes"] + 1) / (st["attempts"] + 2)
            # Bonus for fast responses (not causing timeouts)
            if response_time_ms > 0 and not blocked:
                speed_bonus = min(0.05, 500.0 / max(response_time_ms, 1))
                st["score"] = min(1.0, st["score"] + speed_bonus)

    def rank_strategies(self, strategies: List[str]) -> List[str]:
        """
        Return strategies sorted by score (descending).
        Applies time decay to older scores to prefer fresh data.
        """
        now = time.time()
        scored: List[tuple] = []
        with self._lock:
            for name in strategies:
                st = self._stats[name]
                age_s = now - st["last_ts"] if st["last_ts"] else 0
                decay_factor = self._decay ** (age_s / 60.0)  # decay per minute
                effective_score = st["score"] * decay_factor
                scored.append((name, effective_score))
        scored.sort(key=lambda x: x[1], reverse=True)
        ranked = [name for name, _ in scored]
        # Keşif (epsilon-greedy): epsilon olasılıkla en iyi olmayan bir stratejiyi
        # başa al — aksi halde ilk şanslı strateji kalıcı kazanan olur, diğerleri
        # hiç denenmez ve skorları güncellenmez.
        if len(ranked) > 1 and random.random() < self._epsilon:
            ranked.insert(0, ranked.pop(random.randrange(1, len(ranked))))
        return ranked


    def summary(self) -> Dict[str, Any]:
        """Return scoring summary for diagnostics."""
        with self._lock:
            return {
                name: {
                    "attempts": st["attempts"],
                    "successes": st["successes"],
                    "score": round(st["score"], 3),
                }
                for name, st in sorted(
                    self._stats.items(),
                    key=lambda x: x[1]["score"],
                    reverse=True,
                )
            }


# Shared global scorer (used across scan sessions)
_GLOBAL_ML_SCORER = WAFBypassMLScorer()


def get_global_scorer() -> WAFBypassMLScorer:
    """Return the global WAF bypass ML scorer."""
    return _GLOBAL_ML_SCORER


# Status codes that indicate the WAF blocked the request (feeds the scorer).
WAF_BLOCK_STATUS = (403, 406, 419, 429, 501, 503)


def classify_bypass_strategy(text):
    """
    Identify which WAF-bypass evasion family a payload uses, from its surface form.

    Returns a strategy name (str) or None for a plain / un-mutated payload. Pure
    cheap substring checks so it can run on the request hot path. Used on BOTH
    sides of the online-learning loop:
      • LEARN  — http._record_exchange classifies each outgoing payload and feeds
                 block/success to the global WAFBypassMLScorer.
      • USE    — scanners.base._apply_creative_waf_bypass orders creative variants
                 by the scorer's ranking so the strategies that actually get
                 through THIS target's WAF are tried first.
    Most-distinctive signatures are checked first (first match wins).
    """
    if not text:
        return None
    t = str(text)
    tl = t.lower()
    # Cyrillic / confusable look-alike letters (а е о і ѕ с р х …)
    if any(ch in t for ch in ("а", "е", "о", "і", "ѕ",
                              "ӏ", "с", "р", "х")):
        return "cyrillic_confusable"
    # Fullwidth ASCII (U+FF01..U+FF5E)
    if any("！" <= ch <= "～" for ch in t):
        return "fullwidth"
    # Double URL-encoding (%25XX)
    if "%25" in t:
        return "double_url_encode"
    # Inline SQL/comment injection
    if "/**/" in t or "/*!" in t:
        return "comment_injection"
    # Null byte
    if "%00" in t or "\x00" in t:
        return "nullbyte"
    # Polyglot signatures
    if "</script><xss>" in tl or "javascript://%250a" in tl:
        return "polyglot"
    # Whitespace substitution / bash IFS
    if "%09" in tl or "%0a" in tl or "%0d" in tl or "${ifs}" in tl:
        return "whitespace_sub"
    # HTML entity encoding
    if "&#" in t or "&colon;" in tl:
        return "html_entity"
    # Plain URL-encoding of dangerous chars
    if "%3c" in tl or "%3e" in tl or "%27" in t or "%22" in t:
        return "url_encode"
    return None


# ---------------------------------------------------------------------------
# AdaptiveMutationEngine — payload mutation on 403/429 response
# ---------------------------------------------------------------------------

class AdaptiveMutationEngine:
    """
    Generates payload mutations when a WAF blocks a request (403/429).
    Each mutation strategy targets a different WAF detection mechanism.

    SOLID/OCP: Register new mutation strategies without modifying this class.
    """

    def __init__(self):
        self._tried: Dict[str, set] = defaultdict(set)

    # --- Public API ---

    def mutate(self, payload: str, category: str = "generic") -> List[str]:
        """
        Generate payload mutations. Returns list of candidate variants.
        Skips variants already tried for this payload.
        """
        mutations: List[str] = []
        for method in [
            self._case_mutate,
            self._comment_mutate,
            self._whitespace_mutate,
            self._url_encode_mutate,
            self._double_encode_mutate,
            self._unicode_mutate,
            self._hex_mutate,
            self._concat_mutate,
        ]:
            for variant in method(payload):
                key = f"{category}:{variant}"
                if key not in self._tried[payload]:
                    mutations.append(variant)

        # Deep WAF bypass variants from Mutator (fullwidth, null-byte, hex, polyglot)
        try:
            from websecure.core.mutator import Mutator as _Mutator
            cat_lower = (category or "").lower()
            _mutator_variants: list = []
            if "sql" in cat_lower or cat_lower in ("generic", ""):
                _mutator_variants.extend(_Mutator.mutate_sql(payload, max_variants=10))
            if "xss" in cat_lower or cat_lower in ("generic", ""):
                _mutator_variants.extend(_Mutator.mutate_xss(payload, max_variants=10))
            if "rce" in cat_lower or "cmd" in cat_lower:
                _mutator_variants.extend(_Mutator.mutate_rce(payload, max_variants=10))
            if "nosql" in cat_lower:
                _mutator_variants.extend(_Mutator.mutate_nosql(payload, max_variants=10))
            for variant in _mutator_variants:
                if not variant:
                    continue
                key = f"{category}:{variant}"
                if key not in self._tried[payload]:
                    mutations.append(variant)
        except Exception as _fix_e:
            logger.debug(f"[core.waf_bypass] {type(_fix_e).__name__}: {_fix_e!r}")

        return mutations

    def record_tried(self, payload: str, variant: str, category: str = "generic") -> None:
        self._tried[payload].add(f"{category}:{variant}")

    # --- Mutation strategies ---

    def _case_mutate(self, p: str) -> List[str]:
        """Random case: SELECT -> SeLeCt"""
        variants = []
        for _ in range(3):
            variants.append("".join(
                c.upper() if random.random() > 0.5 else c.lower() for c in p
            ))
        return variants

    def _comment_mutate(self, p: str) -> List[str]:
        """SQL comment injection: SELECT -> SE/**/LECT, SELECT -> SE/*!*/LECT"""
        if len(p) < 4:
            return []
        mid = len(p) // 2
        return [
            p[:mid] + "/**/" + p[mid:],
            p[:mid] + "/*!*/" + p[mid:],
            p[:mid] + "/*!" + p[mid:] + "*/",
            p[:mid] + "--\n" + p[mid:],
        ]

    def _whitespace_mutate(self, p: str) -> List[str]:
        """Whitespace substitution: space -> tab, newline, vertical tab"""
        return [
            p.replace(" ", "\t"),
            p.replace(" ", "\n"),
            p.replace(" ", "\r\n"),
            p.replace(" ", "%09"),
            p.replace(" ", "%0a"),
            p.replace(" ", "%0d%0a"),
        ]

    def _url_encode_mutate(self, p: str) -> List[str]:
        """URL-encode suspicious characters."""
        from urllib.parse import quote
        result = []
        for char, enc in [("'", "%27"), ('"', "%22"), ("<", "%3c"), (">", "%3e"), ("=", "%3d")]:
            if char in p:
                result.append(p.replace(char, enc))
        result.append(quote(p, safe="=&?"))
        return result

    def _double_encode_mutate(self, p: str) -> List[str]:
        """Double URL-encode: %27 -> %2527"""
        import re as _re
        return [_re.sub(r'%([0-9A-Fa-f]{2})', lambda m: f'%25{m.group(1)}', p)]

    def _unicode_mutate(self, p: str) -> List[str]:
        """Unicode confusable / fullwidth equivalents for ASCII letters (WAF signature confusion)."""
        # Cyrillic/Latin lookalikes that visual-match but differ at byte level
        _map = {
            'a': 'а',  # Cyrillic а
            'e': 'е',  # Cyrillic е
            'i': 'і',  # Cyrillic і
            'o': 'о',  # Cyrillic о
            's': 'ѕ',  # Cyrillic ѕ
            'l': 'Ӏ',  # Cyrillic Ӏ
            'n': 'ո',  # Armenian ո
            'r': 'г',  # Cyrillic г (approximate)
            'c': 'с',  # Cyrillic с
            'p': 'р',  # Cyrillic р
            'x': 'х',  # Cyrillic х
        }
        return ["".join(_map.get(c.lower(), c) for c in p)]

    def _hex_mutate(self, p: str) -> List[str]:
        """Hex-encode chars for SQL context: a -> 0x61"""
        if len(p) > 20:
            return []
        hex_str = "0x" + p.encode().hex()
        return [hex_str]

    def _concat_mutate(self, p: str) -> List[str]:
        """String concatenation bypass: 'admin' -> 'adm'||'in' (Oracle/Postgres)"""
        if len(p) < 4 or "'" not in p:
            return []
        mid = len(p) // 2
        return [
            p[:mid] + "'||'" + p[mid:],
            p[:mid] + "'+'" + p[mid:],
            p[:mid] + "\" \"+\"" + p[mid:],
        ]
