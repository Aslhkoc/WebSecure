"""Executor ortak tabani: paylasilan durum (session, ctx) ve LFI/SSRF/upload executor'larinin ortak
URL yardimcisi _build_inject_url.

websecure.core.chain_reactor paketinin parçası (O3 bölme; ChainExploitRunner bu
mixin'lerden oluşur — metot gövdeleri değişmedi)."""
from __future__ import annotations

from typing import (
    Any,
    Dict,
)


class _ExecutorBase:
    """ChainExploitRunner executor mixin'lerinin ortak tabanı.

    Somut sınıf (ChainExploitRunner.__init__) session ve ctx'i kurar; mixin'ler
    bu durumu ve buradaki ortak yardımcıları paylaşır."""

    session: Any
    ctx: Dict[str, Any]

    # -------------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------------
    @staticmethod
    def _build_inject_url(url: str, param: str, value: str) -> str:
        """Replace the target query parameter with the given value."""
        from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query))
        params[param] = value
        return urlunparse(parsed._replace(query=urlencode(params)))
