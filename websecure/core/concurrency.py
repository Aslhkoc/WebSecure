# -*- coding: utf-8 -*-
"""
websecure.core.concurrency
--------------------------
Eşzamanlılık primitifleri.

Bileşenler (SOLID / OOP):
  AdaptiveConcurrencyCtrl     : AIMD — yanıt süresine göre eşzamanlılığı ayarlar (http kapısı)
  ContextThreadPoolExecutor   : submit anındaki contextvars'ı (ACTIVE_PHASE) işçiye taşır
  ContextThread / bind_context: aynı garanti düz Thread / tekil çağrılabilir için
"""
from __future__ import annotations

import contextvars
import logging
import statistics
import threading
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable, Dict

_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# AdaptiveConcurrencyCtrl — AIMD Concurrency Kontrolü
# ---------------------------------------------------------------------------

class AdaptiveConcurrencyCtrl:
    """
    AIMD (Additive Increase, Multiplicative Decrease) tabanlı adaptive concurrency.

    Kurallar:
      - Response time < LOW_MS  -> concurrency += 1  (additive increase)
      - Response time > HIGH_MS -> concurrency = max(min_c, concurrency // 2) (mult. decrease)
      - Error rate > 30%        -> concurrency = max(min_c, concurrency // 2)
      - 429 / 503 aldı          -> concurrency = min_c (acil düşüş)

    Thread-safe: tüm erişimler _lock ile korunur.
    """

    LOW_MS      = 300    # ms — bu altında hız artır
    HIGH_MS     = 2000   # ms — bu üstünde hızı yavaşlat
    ERROR_RATE  = 0.30   # 30% hata -> yavaşla
    WINDOW      = 30     # son N ölçüm

    def __init__(
        self,
        initial:    int = 10,
        min_c:      int = 1,
        max_c:      int = 50,
        low_ms:     int = 300,
        high_ms:    int = 2000,
    ) -> None:
        self._current   = initial
        self._min_c     = min_c
        self._max_c     = max_c
        self.LOW_MS     = low_ms
        self.HIGH_MS    = high_ms
        self._lock      = threading.Lock()
        self._times:    deque[float] = deque(maxlen=self.WINDOW)
        self._errors:   deque[bool]  = deque(maxlen=self.WINDOW)
        self._adj_count = 0   # kaç kez ayarlandı

    def record(self, response_ms: float, is_error: bool = False,
               status: int = 200) -> None:
        """Bir istek sonucunu kaydet ve gerekirse concurrency ayarla."""
        with self._lock:
            self._times.append(response_ms)
            self._errors.append(is_error)
            self._adjust(status)

    def _adjust(self, status: int) -> None:
        """Mevcut ölçümlere göre concurrency'i güncelle. Lock tutuluyken çağrılır."""
        if not self._times:
            return

        # Acil durum: 429 / 503
        if status in (429, 503):
            new = max(self._min_c, self._current // 2)
            if new != self._current:
                _logger.debug(f"[AdaptiveCC] {status} alındı -> concurrency {self._current} -> {new}")
                self._current = new
                self._adj_count += 1
            return

        # Hata oranı kontrolü
        if self._errors:
            err_rate = sum(self._errors) / len(self._errors)
            if err_rate > self.ERROR_RATE:
                new = max(self._min_c, self._current // 2)
                if new != self._current:
                    _logger.debug(f"[AdaptiveCC] Hata oranı {err_rate:.0%} -> {self._current} -> {new}")
                    self._current = new
                    self._adj_count += 1
                return

        # Yanıt süresi kontrolü
        median_ms = statistics.median(self._times)
        if median_ms > self.HIGH_MS:
            new = max(self._min_c, self._current - max(1, self._current // 4))
            if new != self._current:
                _logger.debug(f"[AdaptiveCC] Yavaş ({median_ms:.0f}ms) -> {self._current} -> {new}")
                self._current = new
                self._adj_count += 1
        elif median_ms < self.LOW_MS:
            new = min(self._max_c, self._current + 1)
            if new != self._current:
                _logger.debug(f"[AdaptiveCC] Hızlı ({median_ms:.0f}ms) -> {self._current} -> {new}")
                self._current = new
                self._adj_count += 1

    @property
    def current(self) -> int:
        with self._lock:
            return self._current

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            median_ms = statistics.median(self._times) if self._times else 0.0
            err_rate  = sum(self._errors) / len(self._errors) if self._errors else 0.0
            return {
                "concurrency":   self._current,
                "min":           self._min_c,
                "max":           self._max_c,
                "median_ms":     round(median_ms, 1),
                "error_rate":    round(err_rate, 3),
                "adjustments":   self._adj_count,
                "window_size":   len(self._times),
            }


# ---------------------------------------------------------------------------
# Context-propagating thread primitives
# ---------------------------------------------------------------------------
# ContextVar'lar (ACTIVE_PHASE, RPS profili…) yeni thread'lere GEÇMEZ: düz bir
# ThreadPoolExecutor/Thread işçisi fazı varsayılan "discovery" görür ve
# idempotent-first politikası işçinin TÜM POST/PUT/PATCH/DELETE isteklerini
# sessizce engeller (gizli false-negative). HTTP isteği atan her havuz/thread
# aşağıdaki primitifleri kullanmalı: gönderen thread'in context'inin anlık
# görüntüsü işçide aynen geçerli olur.

def bind_context(fn: Callable[..., Any]) -> Callable[..., Any]:
    """*fn*'i ÇAĞIRANIN şu anki contextvars anlık görüntüsüne bağlar.

    Dönen çağrılabilir her çağrıda anlık görüntünün taze bir kopyasında koşar —
    aynı bağlı fonksiyon birden çok thread'de eşzamanlı çağrılabilir (tek bir
    Context nesnesine eşzamanlı ``run`` RuntimeError verir) ve işçinin kendi
    ``ContextVar.set`` çağrıları ne gönderene ne kardeş işçilere sızar.
    """
    snapshot = contextvars.copy_context()

    def _bound(*args: Any, **kwargs: Any) -> Any:
        return snapshot.copy().run(fn, *args, **kwargs)

    return _bound


class ContextThreadPoolExecutor(ThreadPoolExecutor):
    """``submit`` anındaki contextvars'ı işçiye taşıyan ThreadPoolExecutor.

    Drop-in: ``map`` da ``submit`` üzerinden geçtiği için aynı garantiyi alır.
    """

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future:  # type: ignore[override]
        return super().submit(bind_context(fn), *args, **kwargs)


class ContextThread(threading.Thread):
    """Oluşturulduğu thread'in contextvars'ını ``run`` içinde uygulayan Thread."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._ctx_snapshot = contextvars.copy_context()

    def run(self) -> None:
        self._ctx_snapshot.run(super().run)



__all__ = [
    "AdaptiveConcurrencyCtrl",
]
