"""
websecure.core.identity_profiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
TEK KAYNAK — tarayıcı kimliği (fingerprint) havuzu.

Neden tek kaynak?
-----------------
Eskiden User-Agent + client-hint havuzları EN AZ 6 dosyada ayrı ayrı
kopyalanmıştı (``waf_bypass/_headers``, ``session_factory``, ``http/_policy``,
``browser_crawler``, ``business_logic``, ``human_adapter``) ve hepsi 2024
sürümlerinde (Chrome 122-125 / Firefox 124-125) donmuştu. Bu iki sorun doğurur:

1. **Sürüm bayatlığı** — 3 yıl eski bir tarayıcı sürümü (ör. 2026'da Chrome 123)
   tek başına bir anomali sinyalidir; modern WAF/anti-bot fingerprint motorları
   (Cloudflare, Akamai, DataDome) bunu "gerçek kullanıcı değil" olarak işaretler.
2. **Katmanlar arası tutarsızlık** — ``curl_cffi`` TLS katmanı Chrome 145 JA3/JA4
   gönderirken HTTP katmanının ``User-Agent: Chrome/123`` demesi klasik bir bot
   imzasıdır (JA3 ↔ UA uyuşmazlığı).

Bu modül, kurulu ``curl_cffi`` sürümünün GERÇEKTEN taklit edebildiği (JA3/JA4)
tarayıcılarla **aynı sürüm numaralı** User-Agent + istemci ipuçlarını (sec-ch-ua)
tanımlar. Böylece TLS parmak izi ile HTTP başlıkları tek bir tutarlı kimlik oluşturur.

Her kimlik ``cffi_profile`` alanıyla ``curl_cffi`` ``impersonate`` değerine bağlıdır;
``curl_cffi`` kurulu değilse yalnız UA/başlık katmanı kullanılır (TLS taklidi düşer).
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Dict, List, Optional

__all__ = [
    "BrowserIdentity",
    "BROWSER_IDENTITIES",
    "USER_AGENTS",
    "DEFAULT_IDENTITY_NAME",
    "DEFAULT_CFFI_PROFILE",
    "CFFI_PROFILE_MAP",
    "TOR_CFFI_PROFILE",
    "random_identity",
    "random_user_agent",
    "identity_by_name",
    "cffi_profile_for",
    "client_hints_for_ua",
]


@dataclass(frozen=True)
class BrowserIdentity:
    """Tutarlı tek bir tarayıcı parmak izi (TLS + HTTP katmanları aynı sürüm)."""

    name: str
    user_agent: str
    cffi_profile: str  # curl_cffi impersonate değeri (JA3/JA4 taklidi)
    platform: str      # sec-ch-ua-platform değeri (tırnaklı)
    mobile: bool = False
    accept: str = (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    )
    accept_language: str = "en-US,en;q=0.9"
    accept_encoding: str = "gzip, deflate, br, zstd"

    @property
    def sec_ch_ua(self) -> str:
        return client_hints_for_ua(self.user_agent).get("sec-ch-ua", "")

    def as_headers(self) -> Dict[str, str]:
        """Enjeksiyona hazır, UA ile TUTARLI tam başlık sözlüğü."""
        hdrs: Dict[str, str] = {
            "User-Agent": self.user_agent,
            "Accept": self.accept,
            "Accept-Language": self.accept_language,
            "Accept-Encoding": self.accept_encoding,
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
            "Connection": "keep-alive",
        }
        # Chromium ailesi client-hint gönderir; Firefox/Safari göndermez.
        hdrs.update(client_hints_for_ua(self.user_agent))
        return hdrs


# ---------------------------------------------------------------------------
# UA → client-hint türetici (tutarlılık garantisi)
# ---------------------------------------------------------------------------
def client_hints_for_ua(ua: str) -> Dict[str, str]:
    """UA string'inden TUTARLI sec-ch-ua başlıkları türetir.

    Chromium (Chrome/Edge) bu başlıkları gönderir; Firefox/Safari göndermez
    (boş döner). UA ile client-hint'in aynı sürüm/platformu söylemesi şarttır —
    aksi halde WAF için bot sinyalidir.
    """
    import re as _re

    hints: Dict[str, str] = {}
    if "Windows" in ua:
        platform = '"Windows"'
    elif "Macintosh" in ua or "Mac OS X" in ua:
        platform = '"macOS"'
    elif "Android" in ua:
        platform = '"Android"'
    elif "iPhone" in ua or "iPad" in ua:
        platform = '"iOS"'
    elif "Linux" in ua:
        platform = '"Linux"'
    else:
        platform = '"Unknown"'
    mobile = "?1" if any(s in ua for s in ("Mobile", "Android", "iPhone")) else "?0"

    if "Edg/" in ua:
        me = _re.search(r"Edg/(\d+)", ua)
        v = me.group(1) if me else "146"
        hints["sec-ch-ua"] = (
            f'"Chromium";v="{v}", "Microsoft Edge";v="{v}", "Not?A_Brand";v="24"'
        )
        hints["sec-ch-ua-mobile"] = mobile
        hints["sec-ch-ua-platform"] = platform
    else:
        mc = _re.search(r"Chrome/(\d+)", ua)
        if mc and "Firefox" not in ua and "OPR/" not in ua:
            v = mc.group(1)
            hints["sec-ch-ua"] = (
                f'"Chromium";v="{v}", "Google Chrome";v="{v}", "Not?A_Brand";v="24"'
            )
            hints["sec-ch-ua-mobile"] = mobile
            hints["sec-ch-ua-platform"] = platform
    return hints


# ---------------------------------------------------------------------------
# Modern, tutarlı kimlik havuzu
# ---------------------------------------------------------------------------
# NOT: Her ``cffi_profile`` kurulu ``curl_cffi`` sürümünün GERÇEKTEN taklit
# edebildiği bir değerdir ve UA'daki ana sürümle aynıdır (JA3 ↔ UA tutarlı).
# curl_cffi'de modern Edge yok → Edge UA'sı Chromium (chrome146) JA3'üne
# bağlanır; Edge'in TLS parmak izi zaten Chrome ile aynıdır.
BROWSER_IDENTITIES: List[BrowserIdentity] = [
    # --- Chrome / Windows (en yaygın gerçek kullanıcı tabanı) ---
    BrowserIdentity(
        name="chrome_146_win",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
        ),
        cffi_profile="chrome146",
        platform='"Windows"',
    ),
    BrowserIdentity(
        name="chrome_145_win",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
        ),
        cffi_profile="chrome145",
        platform='"Windows"',
    ),
    # --- Chrome / macOS ---
    BrowserIdentity(
        name="chrome_146_mac",
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
        ),
        cffi_profile="chrome146",
        platform='"macOS"',
    ),
    # --- Chrome / Linux ---
    BrowserIdentity(
        name="chrome_145_linux",
        user_agent=(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
        ),
        cffi_profile="chrome145",
        platform='"Linux"',
    ),
    # --- Edge / Windows (Chromium JA3) ---
    BrowserIdentity(
        name="edge_146_win",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0"
        ),
        cffi_profile="chrome146",
        platform='"Windows"',
    ),
    # --- Firefox / Windows ---
    BrowserIdentity(
        name="firefox_147_win",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:147.0) "
            "Gecko/20100101 Firefox/147.0"
        ),
        cffi_profile="firefox147",
        platform='"Windows"',
        accept=(
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8"
        ),
        accept_language="en-US,en;q=0.5",
    ),
    # --- Firefox / Linux ---
    BrowserIdentity(
        name="firefox_144_linux",
        user_agent=(
            "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) "
            "Gecko/20100101 Firefox/144.0"
        ),
        cffi_profile="firefox144",
        platform='"Linux"',
        accept=(
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8"
        ),
        accept_language="en-US,en;q=0.5",
    ),
    # --- Safari / macOS 26 ---
    BrowserIdentity(
        name="safari_26_mac",
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"
        ),
        cffi_profile="safari260",
        platform='"macOS"',
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    # --- Safari / iOS ---
    BrowserIdentity(
        name="safari_26_ios",
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
        ),
        cffi_profile="safari260_ios",
        platform='"iOS"',
        mobile=True,
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    # --- Chrome / Android ---
    BrowserIdentity(
        name="chrome_131_android",
        user_agent=(
            "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
        ),
        cffi_profile="chrome131_android",
        platform='"Android"',
        mobile=True,
    ),
]

# Tor Browser (ESR tabanlı) — sadece egress Tor ile birlikte kullanılmalı.
# Tor Browser tüm kullanıcılara AYNI parmak izini verir (anti-fingerprint);
# Tor üzerinden bu profil kalabalığa karışmanın en güçlü yoludur.
TOR_IDENTITY = BrowserIdentity(
    name="tor_browser",
    user_agent="Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
    cffi_profile="tor145",
    platform='"Windows"',
    accept=(
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,*/*;q=0.8"
    ),
    accept_language="en-US,en;q=0.5",
)
TOR_CFFI_PROFILE = TOR_IDENTITY.cffi_profile

# Türetilmiş düz UA listesi (list[str] bekleyen eski tüketiciler için).
USER_AGENTS: List[str] = [bi.user_agent for bi in BROWSER_IDENTITIES]

# Varsayılan kimlik — en yaygın gerçek kullanıcı: güncel Chrome / Windows.
DEFAULT_IDENTITY_NAME = "chrome_146_win"
DEFAULT_CFFI_PROFILE = "chrome146"

# İç ad / takma ad → curl_cffi impersonate değeri. Eski config/kullanım
# adlarını (chrome_120, chrome_124, firefox_128 …) güncel GERÇEK profillere
# eşler ki bayat config bile modern parmak izi üretsin.
CFFI_PROFILE_MAP: Dict[str, str] = {bi.name: bi.cffi_profile for bi in BROWSER_IDENTITIES}
CFFI_PROFILE_MAP.update(
    {
        TOR_IDENTITY.name: TOR_IDENTITY.cffi_profile,
        # Geriye dönük takma adlar → en yakın modern gerçek profil
        "chrome_120": "chrome146",
        "chrome_121": "chrome146",
        "chrome_122": "chrome146",
        "chrome_123": "chrome146",
        "chrome_124": "chrome146",
        "chrome_131": "chrome131",
        "chrome": "chrome146",
        "firefox_115": "firefox144",
        "firefox_120": "firefox144",
        "firefox_128": "firefox147",
        "firefox_133": "firefox147",
        "firefox": "firefox147",
        "safari_17": "safari260",
        "safari_18": "safari260",
        "safari": "safari260",
        "safari_ios": "safari260_ios",
        "safari_ios18": "safari260_ios",
        "edge_122": "chrome146",
        "edge_131": "chrome146",
        "edge": "chrome146",
    }
)

_BY_NAME: Dict[str, BrowserIdentity] = {bi.name: bi for bi in BROWSER_IDENTITIES}
_BY_NAME[TOR_IDENTITY.name] = TOR_IDENTITY


def random_identity(mobile: Optional[bool] = None) -> BrowserIdentity:
    """Havuzdan rastgele bir kimlik. ``mobile=False`` → sadece masaüstü."""
    pool = BROWSER_IDENTITIES
    if mobile is not None:
        pool = [bi for bi in BROWSER_IDENTITIES if bi.mobile == mobile] or BROWSER_IDENTITIES
    return random.choice(pool)


def random_user_agent(mobile: Optional[bool] = None) -> str:
    """Havuzdan rastgele güncel bir User-Agent string'i."""
    return random_identity(mobile=mobile).user_agent


def identity_by_name(name: str) -> Optional[BrowserIdentity]:
    return _BY_NAME.get(str(name or "").lower())


def cffi_profile_for(name: str) -> str:
    """İç profil/takma adı güncel curl_cffi impersonate değerine çevirir.

    Bilinmeyen ad doğrudan geçer (zaten geçerli bir curl_cffi değeri olabilir),
    hiç eşleşme yoksa güncel varsayılana düşer.
    """
    key = str(name or "").lower()
    if key in CFFI_PROFILE_MAP:
        return CFFI_PROFILE_MAP[key]
    return key or DEFAULT_CFFI_PROFILE
