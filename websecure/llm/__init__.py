"""
websecure.llm
~~~~~~~~~~~~~
İSTEĞE BAĞLI (opt-in) yapay zeka katmanı.

Bu alt paket, tarama MOTORUNA HİÇ DOKUNMAZ. Yalnızca tarama bittikten sonra
toplanmış bulguları (findings) okur ve bir LLM'den şunları ister:
  * bulguları önceliklendirme (triyaj)
  * birden fazla zayıflığı birleştiren saldırı zincirleri (attack chains)
  * uygulamaya özel saldırı/PoC önerileri
  * yönetici özeti

Tasarım (SOLID)
---------------
- SRP : client.py yalnız LLM ile HTTP konuşur; analyzer.py yalnız bulgu→prompt→
        yapılandırılmış sonuç dönüşümünü yapar.
- DIP : analyzer soyut ``LLMProvider`` arayüzüne bağımlıdır, somut sağlayıcıya değil.
- OCP : yeni sağlayıcı eklemek = yeni ``LLMProvider`` alt sınıfı (mevcut kod değişmez).

Güvenlik / gizlilik
-------------------
- VARSAYILAN KAPALI. Yalnız ``config.llm.enabled = true`` VE bir API anahtarı
  bulunduğunda çalışır.
- API anahtarı asla loglanmaz, rapora yazılmaz.
- Ağ/anahtar/JSON hatası taramayı ETKİLEMEZ — sessizce atlanır (None döner).
"""
from __future__ import annotations

from websecure.llm.client import (
    LLMProvider,
    LLMResponse,
    AnthropicProvider,
    OpenAIProvider,
    OpenAICompatProvider,
    build_provider,
)
from websecure.llm.analyzer import LLMAnalyzer, run_llm_analysis

__all__ = [
    "LLMProvider",
    "LLMResponse",
    "AnthropicProvider",
    "OpenAIProvider",
    "OpenAICompatProvider",
    "build_provider",
    "LLMAnalyzer",
    "run_llm_analysis",
]
