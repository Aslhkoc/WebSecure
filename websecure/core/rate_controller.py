"""
websecure.core.rate_controller
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
TEK-KAYNAK token-bucket hız sınırlayıcı.

`http.RateLimiter` bu sınıfa delege eder (eski kopyalanmış bucket algoritması
kaldırıldı). Adaptif hız/geri çekilme `core.http` (configure_request_rate,
429/503 backoff) içinde yapılır.
"""
from __future__ import annotations

import threading
import time


class _TokenBucket:
    """
    Standard token-bucket rate limiter.
    Rate is tokens per second; burst is max accumulated tokens.
    """

    def __init__(self, rate: float, burst: int) -> None:
        self._rate = rate
        self._burst = burst
        self._tokens = float(burst)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, block: bool = True) -> bool:
        """
        Consume one token. If block=True, waits until a token is available.
        Returns True when a token was consumed.
        """
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._last_refill
                self._tokens = min(
                    self._burst,
                    self._tokens + elapsed * self._rate,
                )
                self._last_refill = now

                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True

                if not block:
                    return False

                wait = (1.0 - self._tokens) / self._rate

            time.sleep(min(wait, 0.5))


TokenBucket = _TokenBucket

__all__ = ["TokenBucket"]
