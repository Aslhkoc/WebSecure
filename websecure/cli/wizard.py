"""
websecure.cli.wizard
~~~~~~~~~~~~~~~~~~~~~
İnteraktif config sihirbazı — `websecure init` komutu.

Kullanıcıyı adım adım sorularla yönlendirip config.json üretir.

Cevaplar mevcut config.json'un ÜZERİNE birleştirilir (sorulmayan ayarlar korunur)
ve yalnız tarayıcının okuduğu kanonik yollara yazılır:

1. Hedef URL                     -> target
2. Tarama profili                -> settings.scan_profile (ProfileRegistry listesi)
3. Kimlik doğrulama              -> auth.* (AuthManager; şifre/token WS_PASSWORD/WS_TOKEN)
4. Proxy (opsiyonel)             -> proxy.enabled / proxy.url
5. Rapor formatı + çıktı dizini  -> reporting.formats / reporting.output_dir
6. Bildirimler                   -> notifications.* (slack/teams/pagerduty), integrations.webhook
7. Payload'lar                   -> payloads.sync / payloads.max_per_category
8. HTTP                          -> scan.max_workers, http.timeout_seconds/tls_verify/user_agent
9. Kapsam                        -> crawl.max_depth / crawl.allow_regex / crawl.deny_regex

SOLID
-----
- SRP  : Her soru kendi Question sınıfında — tek sorumluluk.
- OCP  : Yeni soru eklemek mevcut kodu değiştirmez.
- LSP  : Tüm Question tipleri BaseQuestion'dan türer.
"""
from __future__ import annotations

import json
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Soru temel sınıfı
# ---------------------------------------------------------------------------

class BaseQuestion(ABC):
    """Tek bir wizard sorusu."""

    def __init__(
        self,
        key: str,
        prompt: str,
        default: Any = None,
        required: bool = False,
    ) -> None:
        self.key = key
        self.prompt = prompt
        self.default = default
        self.required = required

    @abstractmethod
    def ask(self) -> Any:
        """Kullanıcıya sor ve dönüştürülmüş değeri döndür."""

    def _input(self, prompt: str) -> str:
        try:
            return input(prompt).strip()
        except (KeyboardInterrupt, EOFError):
            print("\n[!] Sihirbaz iptal edildi.")
            sys.exit(0)


class TextQuestion(BaseQuestion):
    """Serbest metin sorusu."""

    def __init__(self, key, prompt, default="", required=False, validator=None):
        super().__init__(key, prompt, default, required)
        self._validator = validator

    def ask(self) -> str:
        default_str = f" [{self.default}]" if self.default else ""
        while True:
            val = self._input(f"  {self.prompt}{default_str}: ")
            if not val:
                val = self.default or ""
            if self.required and not val:
                print("    Bu alan zorunlu.")
                continue
            if self._validator and val:
                err = self._validator(val)
                if err:
                    print(f"    Geçersiz: {err}")
                    continue
            return val


class ChoiceQuestion(BaseQuestion):
    """Seçenekli soru."""

    def __init__(self, key, prompt, choices: List[str], default: str = ""):
        super().__init__(key, prompt, default)
        self.choices = choices

    def ask(self) -> str:
        default_str = f" [{self.default}]" if self.default else ""
        choices_str = " / ".join(self.choices)
        print(f"  {self.prompt} ({choices_str}){default_str}")
        while True:
            val = self._input("    Seçim: ").lower()
            if not val and self.default:
                return self.default
            if val in self.choices:
                return val
            # Kısmi eşleşme
            matches = [c for c in self.choices if c.startswith(val)]
            if len(matches) == 1:
                return matches[0]
            print(f"    Geçerli seçenekler: {choices_str}")


class BoolQuestion(BaseQuestion):
    """Evet/Hayır sorusu."""

    def ask(self) -> bool:
        default_str = "E/h" if self.default else "e/H"
        while True:
            val = self._input(f"  {self.prompt} [{default_str}]: ").lower()
            if not val:
                return bool(self.default)
            if val in ("e", "evet", "y", "yes", "1", "true"):
                return True
            if val in ("h", "hayır", "n", "no", "0", "false"):
                return False
            print("    Lütfen E (evet) veya H (hayır) girin.")


class IntQuestion(BaseQuestion):
    """Tam sayı sorusu."""

    def __init__(self, key, prompt, default=0, min_val=None, max_val=None):
        super().__init__(key, prompt, default)
        self.min_val = min_val
        self.max_val = max_val

    def ask(self) -> int:
        while True:
            val = self._input(f"  {self.prompt} [{self.default}]: ")
            if not val:
                return self.default
            try:
                n = int(val)
                if self.min_val is not None and n < self.min_val:
                    print(f"    Minimum değer: {self.min_val}")
                    continue
                if self.max_val is not None and n > self.max_val:
                    print(f"    Maximum değer: {self.max_val}")
                    continue
                return n
            except ValueError:
                print("    Lütfen geçerli bir tam sayı girin.")


class MultiChoiceQuestion(BaseQuestion):
    """Çoklu seçim sorusu (virgülle ayrılmış)."""

    def __init__(self, key, prompt, choices: List[str], default: List[str] = None):
        super().__init__(key, prompt, default or [])
        self.choices = choices

    def ask(self) -> List[str]:
        default_str = ", ".join(self.default) if self.default else "none"
        choices_str = " / ".join(self.choices)
        print(f"  {self.prompt}")
        print(f"    Seçenekler: {choices_str}  (virgülle ayır, boş=none)")
        val = self._input(f"    [{default_str}]: ")
        if not val:
            return list(self.default)
        selected = [v.strip().lower() for v in val.split(",")]
        return [s for s in selected if s in self.choices]


# ---------------------------------------------------------------------------
# URL validator
# ---------------------------------------------------------------------------

def _validate_url(url: str) -> Optional[str]:
    """URL temel doğrulama."""
    if not url.startswith(("http://", "https://")):
        return "URL http:// veya https:// ile başlamalı"
    return None


def _section(title: str) -> None:
    print("\n" + "=" * 60)
    print(f"  {title}")
    print("=" * 60)


def _available_profiles() -> List[str]:
    """Seçilebilir profiller = ProfileRegistry'de kayıtlı olanlar (tek kaynak)."""
    try:
        from websecure.core.profiles import get_registry
        names = get_registry().list()
    except Exception:
        names = []
    return names or ["aggressive", "stealth"]


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """İç içe dict birleştirme: override kazanır, base'in diğer anahtarları korunur."""
    out = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = val
    return out


# ---------------------------------------------------------------------------
# ConfigWizard
# ---------------------------------------------------------------------------

class ConfigWizard:
    """
    İnteraktif config sihirbazı.

    Kullanım
    --------
    ```python
    wizard = ConfigWizard(output_path="config.json")
    cfg = wizard.run()
    ```
    """

    _AUTH_TYPES = ["none", "form", "cookie", "bearer", "basic"]
    _REPORT_FORMATS = ["json", "md", "html", "sarif", "junit", "pdf"]
    _NOTIFY_CHANNELS = ["none", "slack", "teams", "pagerduty", "webhook"]

    def __init__(self, output_path: str | Path = "config.json") -> None:
        self.output_path = Path(output_path)

    def run(self) -> Dict[str, Any]:
        """Sihirbazı çalıştır, üretilen config dict'i döndür."""
        self._print_header()
        cfg = self._collect_answers()
        self._print_summary(cfg)

        if BoolQuestion("confirm", "Yapılandırmayı kaydet?", default=True).ask():
            self._save(cfg)
            print(f"\n[[OK]] Config kaydedildi: {self.output_path.resolve()}")
        else:
            print("[!] Config kaydedilmedi.")

        return cfg

    # ------------------------------------------------------------------
    # Sorular
    # ------------------------------------------------------------------

    def _collect_answers(self) -> Dict[str, Any]:
        """Cevapları tarayıcının GERÇEKTEN okuduğu (kanonik) config yollarına yazar."""
        cfg: Dict[str, Any] = {}

        _section("1/9 — Hedef")
        cfg["target"] = TextQuestion(
            "target", "Tarama hedefi URL",
            default="http://localhost",
            validator=_validate_url,
        ).ask()

        _section("2/9 — Tarama Profili")
        profiles = _available_profiles()
        cfg["settings"] = {"scan_profile": ChoiceQuestion(
            "profile", "Tarama profili",
            profiles, default="aggressive" if "aggressive" in profiles else profiles[0],
        ).ask()}

        _section("3/9 — Kimlik Doğrulama")
        auth_type = ChoiceQuestion(
            "auth_type", "Kimlik doğrulama tipi",
            self._AUTH_TYPES, default="none",
        ).ask()
        auth: Dict[str, Any] = {"type": auth_type}
        if auth_type == "form":
            auth["login_url"] = TextQuestion("login_url", "Login URL", required=True).ask()
            auth["username_field"] = TextQuestion(
                "username_field", "Kullanıcı adı alanı adı", default="username").ask()
            auth["password_field"] = TextQuestion(
                "password_field", "Şifre alanı adı", default="password").ask()
            auth["username"] = TextQuestion("username", "Kullanıcı adı").ask()
            print("    [i] Şifre config'e yazılmaz — WS_PASSWORD ortam değişkenini kullanın.")
        elif auth_type == "cookie":
            auth["cookie"] = TextQuestion("cookie", "Cookie değeri (name=value; name2=value2)").ask()
        elif auth_type == "bearer":
            print("    [i] Token config'e yazılmaz — WS_TOKEN ortam değişkenini kullanın.")
        elif auth_type == "basic":
            auth["username"] = TextQuestion("username", "Kullanıcı adı").ask()
            print("    [i] Şifre config'e yazılmaz — WS_PASSWORD ortam değişkenini kullanın.")
        cfg["auth"] = auth

        _section("4/9 — Proxy")
        if BoolQuestion("use_proxy", "Proxy kullan?", default=False).ask():
            cfg["proxy"] = {
                "enabled": True,
                "url": TextQuestion("proxy", "Proxy URL", default="http://127.0.0.1:8080").ask(),
            }

        _section("5/9 — Rapor")
        cfg["reporting"] = {
            "formats": MultiChoiceQuestion(
                "report_formats", "Rapor formatları",
                self._REPORT_FORMATS, default=["json", "md", "html"],
            ).ask(),
            "output_dir": TextQuestion("output_dir", "Çıktı dizini", default="output").ask(),
        }

        _section("6/9 — Bildirimler")
        notify_channels = MultiChoiceQuestion(
            "notify", "Bildirim kanalları",
            self._NOTIFY_CHANNELS, default=["none"],
        ).ask()
        if "none" not in notify_channels:
            # core.notification.NotificationConfig.from_dict düz anahtarları okur.
            notif: Dict[str, Any] = {}
            if "slack" in notify_channels:
                notif["slack_webhook_url"] = TextQuestion(
                    "slack_url", "Slack Webhook URL", required=True).ask()
            if "teams" in notify_channels:
                notif["teams_webhook_url"] = TextQuestion(
                    "teams_url", "Teams Webhook URL", required=True).ask()
            if "pagerduty" in notify_channels:
                notif["pagerduty_routing_key"] = TextQuestion(
                    "pd_key", "PagerDuty Routing Key", required=True).ask()
            if notif:
                cfg["notifications"] = notif
            if "webhook" in notify_channels:
                # reporting._pipeline._send_integrations: tarama sonu JSON POST.
                cfg["integrations"] = {"webhook": {
                    "enabled": True,
                    "url": TextQuestion("webhook_url", "Webhook URL", required=True).ask(),
                }}

        _section("7/9 — Payload'lar")
        cfg["payloads"] = {
            "sync": BoolQuestion("sync", "Wordlist'leri otomatik güncelle?", default=False).ask(),
            "max_per_category": IntQuestion(
                "max_payloads", "Kategori başına maksimum payload",
                default=3000, min_val=10, max_val=100000,
            ).ask(),
        }

        _section("8/9 — HTTP")
        cfg["scan"] = {"max_workers": IntQuestion(
            "threads", "Paralel istek (thread) sayısı",
            default=8, min_val=1, max_val=200,
        ).ask()}
        cfg["http"] = {
            "timeout_seconds": IntQuestion(
                "timeout", "Bağlantı timeout (saniye)",
                default=20, min_val=1, max_val=120,
            ).ask(),
            "tls_verify": BoolQuestion("ssl", "SSL sertifikasını doğrula?", default=True).ask(),
        }
        ua = TextQuestion("ua", "Özel User-Agent (boş = varsayılan)", default="").ask()
        if ua:
            cfg["http"]["user_agent"] = ua

        _section("9/9 — Tarama Kapsamı")
        crawl: Dict[str, Any] = {"max_depth": IntQuestion(
            "depth", "Maksimum tarama derinliği",
            default=5, min_val=1, max_val=20,
        ).ask()}
        allow_rx = TextQuestion(
            "inc_paths", "Yalnız bu URL regex'i taransın (boş = tümü)", default="",
        ).ask()
        if allow_rx:
            crawl["allow_regex"] = [allow_rx]
        deny_rx = TextQuestion(
            "exc_paths", "Hariç tutulacak URL regex'i (boş = yok)",
            default="/(logout|signout|delete)",
        ).ask()
        if deny_rx:
            crawl["deny_regex"] = [deny_rx]
        cfg["crawl"] = crawl

        return cfg

    # ------------------------------------------------------------------
    # Özet ve kayıt
    # ------------------------------------------------------------------

    def _print_header(self) -> None:
        print("\n" + "=" * 60)
        print("  WebSecure — İnteraktif Yapılandırma Sihirbazı")
        print("  Ctrl+C ile iptal edilebilir")
        print("=" * 60)

    def _print_summary(self, cfg: Dict[str, Any]) -> None:
        print("\n" + "-" * 60)
        print("  Yapılandırma Özeti")
        print("-" * 60)
        print(f"  Hedef   : {cfg.get('target')}")
        print(f"  Profil  : {cfg.get('settings', {}).get('scan_profile')}")
        print(f"  Auth    : {cfg.get('auth', {}).get('type', 'none')}")
        print(f"  Proxy   : {(cfg.get('proxy') or {}).get('url') or '(yok)'}")
        print(f"  Rapor   : {', '.join(cfg.get('reporting', {}).get('formats', []))}")
        print(f"  Thread  : {cfg.get('scan', {}).get('max_workers')}")
        print(f"  Timeout : {cfg.get('http', {}).get('timeout_seconds')}s")
        print(f"  Çıktı   : {cfg.get('reporting', {}).get('output_dir')}")
        print("-" * 60)

    def _save(self, cfg: Dict[str, Any]) -> None:
        """Mevcut config'in ÜZERİNE birleştirir — sihirbazın sormadığı ayarlar korunur."""
        existing: Dict[str, Any] = {}
        if self.output_path.is_file():
            try:
                loaded = json.loads(self.output_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, ValueError) as exc:
                print(f"[!] Mevcut config okunamadı ({exc}); yalnız sihirbaz cevapları yazılacak.")
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.output_path.write_text(
            json.dumps(deep_merge(existing, cfg), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


# ---------------------------------------------------------------------------
# CLI kısayol
# ---------------------------------------------------------------------------

def run_wizard(output_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Sihirbazı çalıştır; cevapları (kanonik config parçası) döndürür, hedef yoksa None.

    main.py `--wizard` ile çağırır ve dönen parçayı o anki çalışmanın config'ine de
    birleştirir. Varsayılan çıktı, load_config'in okuduğu config.json'dur.
    """
    if output_path is None:
        from websecure.core.utils.config import _resolve_config_path
        output_path = str(_resolve_config_path("config.json"))
    cfg = ConfigWizard(output_path=output_path).run()
    return cfg if cfg.get("target") else None


def run_wizard_cli(args: list) -> int:
    """websecure init komutu."""
    import argparse

    parser = argparse.ArgumentParser(prog="websecure init")
    parser.add_argument(
        "--output", "-o", default="config.json",
        help="Config dosyası çıktı yolu"
    )
    ns = parser.parse_args(args)

    wizard = ConfigWizard(output_path=ns.output)
    wizard.run()
    return 0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "BaseQuestion",
    "TextQuestion",
    "ChoiceQuestion",
    "BoolQuestion",
    "IntQuestion",
    "MultiChoiceQuestion",
    "ConfigWizard",
    "deep_merge",
    "run_wizard",
    "run_wizard_cli",
]
