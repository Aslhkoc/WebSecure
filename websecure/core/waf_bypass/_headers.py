"""Başlık/yol yardımcıları: rastgele User-Agent/IP, spoof başlıkları, junk başlık, yol kodlamaları.

websecure.core.waf_bypass paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import logging
import random
import string
from typing import Dict


logger = logging.getLogger("websecure.core.waf_bypass")
_logger = logger  # alias used in merged modules

# --- User-Agents — TEK KAYNAK: core.identity_profiles ---
# Eskiden burada 2024 sürümlü (Chrome 123-124) ayrı bir havuz vardı; tüm
# kopyalar kaldırılıp tek modern kaynağa bağlandı (bkz. identity_profiles).
from websecure.core.identity_profiles import random_user_agent as _random_user_agent


def get_random_user_agent() -> str:
    """Returns a random modern User-Agent string."""
    return _random_user_agent()

def generate_random_ip() -> str:
    """Generates a random public IP address."""
    # Avoid private ranges approx
    first = random.choice([x for x in range(1, 224) if x not in (10, 127, 169, 172, 192)])
    return f"{first}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"

def get_spoof_headers() -> Dict[str, str]:
    """Returns headers to spoof source IP."""
    ip = generate_random_ip()
    return {
        "X-Forwarded-For": ip,
        "X-Real-IP": ip,
        "X-Client-IP": ip,
        "X-Originating-IP": ip,
        "X-Remote-IP": ip,
        "X-Remote-Addr": ip,
        "Client-IP": ip,
        "True-Client-IP": ip,
        "X-Forwarded-Host": "localhost"
    }


def _generate_junk_header() -> tuple[str, str]:
    """Generates a random junk header."""
    key = "X-" + "".join(random.choices(string.ascii_letters, k=random.randint(4, 8)))
    val = "".join(random.choices(string.ascii_letters + string.digits, k=random.randint(4, 12)))
    return key, val

def _double_encode_path(path: str) -> str:
    """Double URL-encode each percent sign: /admin%27 -> /admin%2527"""
    import re
    return re.sub(r'%([0-9A-Fa-f]{2})', lambda m: f'%25{m.group(1)}', path)


def _unicode_encode_path(path: str) -> str:
    """Replace ASCII letters with unicode equivalents to bypass signature matching."""
    # Use unicode fullwidth variants for select chars (WAF signature confusion)
    _map = {
        'a': '\u0430', 'e': '\u0435', 'o': '\u043e',
        'p': '\u0440', 'c': '\u0441', 'x': '\u0445',
    }
    return "".join(_map.get(c, c) if random.random() < 0.3 else c for c in path)


def _case_randomize_path(path: str) -> str:
    """Randomly change ASCII letter case in URL path segments."""
    return "".join(
        c.upper() if c.isalpha() and random.random() < 0.5 else c
        for c in path
    )
