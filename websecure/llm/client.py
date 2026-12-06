"""
websecure.llm.client
~~~~~~~~~~~~~~~~~~~~~
Sağlayıcı-agnostik LLM istemcisi — HARİCİ BAĞIMLILIK YOK (yalnız stdlib urllib).

Desteklenen sağlayıcılar
------------------------
- ``anthropic``       : api.anthropic.com /v1/messages  (varsayılan)
- ``openai``          : api.openai.com  /v1/chat/completions
- ``openai_compat``   : OpenAI-uyumlu herhangi bir uç (Ollama, LM Studio, vLLM,
                        OpenRouter, Together...) — ``base_url`` ile.

Her sağlayıcı ``LLMProvider`` arayüzünü uygular (ISP/DIP). ``complete()`` TEK
bir ``LLMResponse`` döndürür ve ASLA istisna fırlatmaz; hata ``LLMResponse.ok``
ile bildirilir, böylece çağıran taraf (analyzer) taramayı hiçbir koşulda
çökertmez.
"""
from __future__ import annotations

import abc
import json
import logging
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# Varsayılan model kimlikleri — kullanıcı config.llm.model ile ezer.
_DEFAULT_MODELS: Dict[str, str] = {
    "anthropic":     "claude-opus-4-8",
    "openai":        "gpt-4o",
    "openai_compat": "llama3.1",
}

# API anahtarı için sağlayıcıya özel ortam değişkenleri (config'te yoksa).
_ENV_KEYS: Dict[str, tuple] = {
    "anthropic":     ("WEBSECURE_LLM_API_KEY", "ANTHROPIC_API_KEY"),
    "openai":        ("WEBSECURE_LLM_API_KEY", "OPENAI_API_KEY"),
    "openai_compat": ("WEBSECURE_LLM_API_KEY", "OPENAI_API_KEY"),
}

_DEFAULT_BASE_URLS: Dict[str, str] = {
    "anthropic":     "https://api.anthropic.com",
    "openai":        "https://api.openai.com",
    "openai_compat": "http://127.0.0.1:11434",  # Ollama varsayılanı
}


@dataclass
class LLMResponse:
    """Tek bir LLM tamamlama sonucu. ``ok=False`` ise ``text`` boştur."""
    ok: bool
    text: str = ""
    model: str = ""
    provider: str = ""
    usage: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


class LLMProvider(abc.ABC):
    """Soyut LLM sağlayıcı arayüzü (DIP — analyzer buna bağımlıdır)."""

    provider_name: str = "base"

    def __init__(
        self,
        *,
        api_key: str = "",
        model: str = "",
        base_url: str = "",
        timeout: int = 60,
        max_tokens: int = 2048,
        temperature: float = 0.2,
    ) -> None:
        self.api_key = api_key or ""
        self.model = model or _DEFAULT_MODELS.get(self.provider_name, "")
        self.base_url = (base_url or _DEFAULT_BASE_URLS.get(self.provider_name, "")).rstrip("/")
        self.timeout = int(timeout) if timeout else 60
        self.max_tokens = int(max_tokens) if max_tokens else 2048
        self.temperature = float(temperature)

    # ------------------------------------------------------------------ #
    @abc.abstractmethod
    def _build_request(self, system: str, user: str) -> urllib.request.Request:
        """Sağlayıcıya özel HTTP isteğini kur (header + gövde)."""
        raise NotImplementedError

    @abc.abstractmethod
    def _parse_response(self, payload: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
        """Yanıt JSON'undan (metin, kullanım) çıkar."""
        raise NotImplementedError

    # ------------------------------------------------------------------ #
    def is_ready(self) -> bool:
        """Yerel/anahtarsız sağlayıcılar için anahtar şart değildir."""
        if self.provider_name == "openai_compat":
            return bool(self.model and self.base_url)
        return bool(self.api_key and self.model)

    def complete(self, system: str, user: str) -> LLMResponse:
        """İstem gönder, tek yanıt al. ASLA istisna fırlatmaz."""
        if not self.is_ready():
            return LLMResponse(ok=False, provider=self.provider_name,
                               error="sağlayıcı hazır değil (anahtar/model eksik)")
        try:
            req = self._build_request(system, user)
        except Exception as exc:  # pragma: no cover - savunmacı
            return LLMResponse(ok=False, provider=self.provider_name,
                               error=f"istek kurulamadı: {exc!r}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "ignore")
            payload = json.loads(raw)
            text, usage = self._parse_response(payload)
            if not text:
                return LLMResponse(ok=False, provider=self.provider_name,
                                   model=self.model, error="boş yanıt", usage=usage)
            return LLMResponse(ok=True, text=text, model=self.model,
                               provider=self.provider_name, usage=usage)
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", "ignore")[:300]
            except Exception:
                pass
            # Anahtar gövdede yankılanmaz; status + kısa gövde yeterli.
            return LLMResponse(ok=False, provider=self.provider_name, model=self.model,
                               error=f"HTTP {exc.code}: {body}")
        except urllib.error.URLError as exc:
            return LLMResponse(ok=False, provider=self.provider_name, model=self.model,
                               error=f"ağ hatası: {exc.reason!r}")
        except (ValueError, KeyError, TypeError) as exc:
            return LLMResponse(ok=False, provider=self.provider_name, model=self.model,
                               error=f"yanıt ayrıştırılamadı: {exc!r}")
        except Exception as exc:  # pragma: no cover - savunmacı
            return LLMResponse(ok=False, provider=self.provider_name, model=self.model,
                               error=f"beklenmeyen hata: {exc!r}")

    @staticmethod
    def _post(url: str, headers: Dict[str, str], body: Dict[str, Any]) -> urllib.request.Request:
        data = json.dumps(body).encode("utf-8")
        hdr = {"Content-Type": "application/json", **headers}
        return urllib.request.Request(url, data=data, headers=hdr, method="POST")


class AnthropicProvider(LLMProvider):
    """Anthropic Messages API (varsayılan sağlayıcı)."""

    provider_name = "anthropic"

    def _build_request(self, system: str, user: str) -> urllib.request.Request:
        return self._post(
            f"{self.base_url}/v1/messages",
            {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            {
                "model": self.model,
                "max_tokens": self.max_tokens,
                "temperature": self.temperature,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )

    def _parse_response(self, payload: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
        parts = payload.get("content") or []
        text = "".join(
            blk.get("text", "") for blk in parts
            if isinstance(blk, dict) and blk.get("type") == "text"
        )
        usage = payload.get("usage") or {}
        return text.strip(), {
            "input_tokens": usage.get("input_tokens"),
            "output_tokens": usage.get("output_tokens"),
        }


class OpenAIProvider(LLMProvider):
    """OpenAI Chat Completions API."""

    provider_name = "openai"

    def _build_request(self, system: str, user: str) -> urllib.request.Request:
        return self._post(
            f"{self.base_url}/v1/chat/completions",
            {"Authorization": f"Bearer {self.api_key}"},
            {
                "model": self.model,
                "max_tokens": self.max_tokens,
                "temperature": self.temperature,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
        )

    def _parse_response(self, payload: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
        choices = payload.get("choices") or []
        text = ""
        if choices and isinstance(choices[0], dict):
            text = ((choices[0].get("message") or {}).get("content")) or ""
        usage = payload.get("usage") or {}
        return text.strip(), {
            "input_tokens": usage.get("prompt_tokens"),
            "output_tokens": usage.get("completion_tokens"),
        }


class OpenAICompatProvider(OpenAIProvider):
    """OpenAI-uyumlu yerel/3.taraf uç (Ollama, LM Studio, vLLM, OpenRouter...).

    Anahtar isteğe bağlıdır (yerel sunucular anahtarsız çalışır); varsa
    ``Authorization`` yine de gönderilir.
    """

    provider_name = "openai_compat"

    def _build_request(self, system: str, user: str) -> urllib.request.Request:
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return self._post(
            f"{self.base_url}/v1/chat/completions",
            headers,
            {
                "model": self.model,
                "max_tokens": self.max_tokens,
                "temperature": self.temperature,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
        )


_PROVIDERS: Dict[str, type] = {
    "anthropic":     AnthropicProvider,
    "openai":        OpenAIProvider,
    "openai_compat": OpenAICompatProvider,
    # yaygın takma adlar
    "ollama":        OpenAICompatProvider,
    "local":         OpenAICompatProvider,
    "lmstudio":      OpenAICompatProvider,
    "openrouter":    OpenAICompatProvider,
}


def _resolve_api_key(provider_name: str, cfg_key: str) -> str:
    """Anahtarı çöz: config > WEBSECURE_LLM_API_KEY > sağlayıcıya özel env."""
    if cfg_key:
        return cfg_key
    for env_name in _ENV_KEYS.get(provider_name, ("WEBSECURE_LLM_API_KEY",)):
        val = os.environ.get(env_name)
        if val:
            return val
    return ""


def build_provider(llm_cfg: Optional[Dict[str, Any]]) -> Optional[LLMProvider]:
    """Config'ten somut bir ``LLMProvider`` kur. Hazır değilse ``None`` döner.

    Beklenen config.llm alanları (hepsi opsiyonel):
      provider, model, api_key, base_url, timeout, max_tokens, temperature
    """
    if not isinstance(llm_cfg, dict):
        return None

    raw_provider = str(llm_cfg.get("provider") or "anthropic").strip().lower()
    cls = _PROVIDERS.get(raw_provider)
    if cls is None:
        logger.warning(f"[llm] Bilinmeyen sağlayıcı: {raw_provider!r} — anthropic/openai/openai_compat")
        return None

    # openai_compat takma adları doğru provider_name'i taşısın
    canonical = "openai_compat" if cls is OpenAICompatProvider else raw_provider
    api_key = _resolve_api_key(canonical, str(llm_cfg.get("api_key") or ""))

    provider = cls(
        api_key=api_key,
        model=str(llm_cfg.get("model") or ""),
        base_url=str(llm_cfg.get("base_url") or ""),
        timeout=llm_cfg.get("timeout", 60),
        max_tokens=llm_cfg.get("max_tokens", 2048),
        temperature=llm_cfg.get("temperature", 0.2),
    )
    if not provider.is_ready():
        logger.info(
            "[llm] Sağlayıcı hazır değil (API anahtarı/model yok) — AI analizi atlanıyor. "
            "config.llm.api_key veya WEBSECURE_LLM_API_KEY ayarlayın."
        )
        return None
    return provider
