"""
websecure.scanners.idor
------------------------
Insecure Direct Object Reference (IDOR) scanner.
  * iki rol (yüksek güven): B oturumu A'ya ÖZGÜ veriyi okuyor mu,
  * kimliksiz erişim (yüksek güven, yalnız kimlikli taramada): nesne verisi oturumsuz
    da dönüyor mu,
  * sıralı kimlik (orta güven): komşu kimlik YENİ, nesneye özgü hassas veri döndürüyor
    mu (orijinal ve olmayan-kimlik yanıtında bulunmayan).
Değerlerin kendisi rapora yazılmaz; yalnız tür ve adet.
"""
from __future__ import annotations

import hashlib as _hashlib
import logging
import re
from difflib import SequenceMatcher
from typing import Dict, Optional, Set
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse

import requests as _requests

from websecure.scanners.base import BaseScanner
from websecure.core.concurrency import ContextThreadPoolExecutor

from websecure.core.http import hardened_session as _hardened_session

_logger = logging.getLogger(__name__)

# Patterns indicating sensitive data in response
_SENSITIVE_PATTERNS: Dict[str, str] = {
    "email":       r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "password":    r'"password"\s*:\s*"[^"]{4,}"',
    "ssn":         r"\b\d{3}-\d{2}-\d{4}\b",
    "credit_card": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",
    "phone":       r"\b[\+]?[(]?[0-9]{3}[)]?[-\s\.]?[0-9]{3}[-\s\.]?[0-9]{4,6}\b",
    "address":     r'"(?:address|street|city|zipcode)"\s*:\s*"[^"]{5,}"',
    "token":       r'"(?:token|secret|api_key|access_token)"\s*:\s*"[^"]{8,}"',
    "api_key":     r'[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]\s*[=:]\s*["\']?[A-Za-z0-9\-_]{16,}',
}


def _body_hash(text: str) -> str:
    """Boşlukları normalize ederek SHA-256 üretir — aynı içerik farklı whitespace ile eşleşir."""
    normalized = " ".join(text.split())
    return _hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()


def _similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def _sensitive_values(body: str) -> Dict[str, Set[str]]:
    """Gövdedeki kişisel/gizli DEĞERLER (tür → değer kümesi)."""
    out: Dict[str, Set[str]] = {}
    for name, pattern in _SENSITIVE_PATTERNS.items():
        vals = {m.group(0) for m in re.finditer(pattern, body or "", re.I)}
        if vals:
            out[name] = vals
    return out


def new_sensitive(body: str, *known_bodies: str) -> Dict[str, Set[str]]:
    """``body``'de olup ``known_bodies``'in HİÇBİRİNDE olmayan hassas değerler.
    Sayfa iskeletindeki sabit veri (altbilgi iletişim e-postası, destek telefonu)
    her yanıtta bulunduğundan elenir — yalnız bu nesneye ÖZGÜ veri kalır."""
    seen: Set[str] = set()
    for kb in known_bodies:
        for vals in _sensitive_values(kb).values():
            seen |= vals
    return {n: v - seen for n, v in _sensitive_values(body).items() if v - seen}


def describe_sensitive(new: Dict[str, Set[str]]) -> str:
    """Bulgu metni: türler + adet (değerlerin kendisi rapora yazılmaz)."""
    return ", ".join(f"{n}×{len(v)}" for n, v in sorted(new.items()))


_ID_IN_URL_RX = re.compile(
    r"(?:[/=])(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})"
    r"(?:[/?&#]|$)", re.I)



# Sayısal olsa da NESNE KİMLİĞİ olmayan parametreler. Arama terimi "1" → "2" farklı
# sonuç listesi döndürür; bu sahiplik ihlali değildir (O7b: juice-shop
# /rest/products/search?q=2 sahte "IDOR" çıkıyordu).
_NON_OBJECT_PARAM_RX = re.compile(
    r"(?i)^(?:q|s|query|search|keyword|keywords|term|text|filter|sort|order_?by|dir|"
    r"page|per_?page|page_?size|limit|offset|size|count|start|lang|locale|v|ver|version|"
    r"t|ts|timestamp|_)$"
)

class IDORScanner(BaseScanner):
    """
    IDOR scanner with two detection modes:
    1. Dual-role: Compare response with session A vs session B for same resource ID
    2. Sequential: Enumerate adjacent IDs from discovered endpoints, look for data leakage
    """

    name = "idor"
    phase = "offensive"

    def __init__(self, session=None, results: Dict = None, debug: bool = False,
                 timeout: int = 10, session_b=None):
        super().__init__(session, results, debug)
        self.timeout = timeout
        self.session_b = session_b  # Second session for dual-role testing
        self._anon = None           # kimliksiz oturum (yalnız kimlikli taramada ayrı nesne)
        self._public_body = ""      # kimliksiz ana sayfa: sabit veriyi elemek için

    def run(self, target: str, **kwargs):
        endpoints = list(dict.fromkeys(kwargs.get("endpoints") or [target]))
        sessions = kwargs.get("role_sessions") or {}

        # Nesne kimliği taşıyan uçlar önce (sayısal / UUID / ObjectId); hard cap.
        endpoints = sorted(endpoints, key=lambda u: not _ID_IN_URL_RX.search(str(u)))[:15]

        if not self.session_b and sessions:
            sessions_list = list(sessions.values())
            if len(sessions_list) >= 2:
                self.session_b = sessions_list[1]

        # Kimlikli tarama mı? Kimliksiz oturum (paylaşılan oturum değişmez) yalnız
        # oturum kimlik taşıyorsa ayrı bir nesnedir.
        from websecure.core.active_verifier import anonymous_session
        anon = anonymous_session(self.session) if self.session is not None else None
        self._anon = anon if anon is not None and anon is not self.session else None
        self._public_body = (self._fetch(target, self._anon) or "") if self._anon else ""
        try:
            for url in endpoints:
                if self.session_b:
                    self._dual_role_test(url)
                if self._anon is not None and _ID_IN_URL_RX.search(url):
                    self._unauthenticated_test(url)
                self._sequential_enum(url)
        finally:
            if self._anon is not None:
                self._anon.close()

    def _dual_role_test(self, url: str):
        """
        A'nın nesnesini B oturumu okuyabiliyor mu? Kanıt: A'nın yanıtındaki, kimliksiz
        (herkese açık) yanıtta OLMAYAN hassas değerler B'nin yanıtında da var.
        (Eski kural ``body_a != body_b`` şartı koyuyordu → B, A'nın verisini BİREBİR
        gördüğünde — en net IDOR — bulgu düşüyordu.)
        """
        body_a = self._fetch(url, self.session)
        body_b = self._fetch(url, self.session_b)
        if not body_a or not body_b:
            return
        public = (self._fetch(url, self._anon) or "") if self._anon is not None else ""
        owned = new_sensitive(body_a, public, self._public_body)       # A'ya özgü
        leaked = {n: v & _sensitive_values(body_b).get(n, set()) for n, v in owned.items()}
        leaked = {n: v for n, v in leaked.items() if v}
        if not leaked:
            return
        self.report_finding(
            vuln_type="IDOR",
            url=url, param="", payload="", severity="High",
            evidence=(f"Session B reads data specific to session A's object "
                      f"({describe_sensitive(leaked)}) — not present in the anonymous/public response"),
            extra={"confidence": "high", "verified": True,
                   "similarity_score": round(_similarity(body_a, body_b), 3)},
        )

    def _unauthenticated_test(self, url: str):
        """Kimlikli taramada nesne adresi KİMLİKSİZ de okunabiliyor mu? Kanıt: kimlikli
        yanıttaki nesneye özgü hassas değerler (herkese açık ana sayfada olmayan)
        kimliksiz yanıtta da aynen var."""
        body_auth = self._fetch(url, self.session)
        body_anon = self._fetch(url, self._anon)
        if not body_auth or not body_anon:
            return
        owned = new_sensitive(body_auth, self._public_body)
        exposed = {n: v & _sensitive_values(body_anon).get(n, set()) for n, v in owned.items()}
        exposed = {n: v for n, v in exposed.items() if v}
        if not exposed:
            return
        self.report_finding(
            vuln_type="Broken Access Control — Object Readable Without Authentication",
            url=url, param="", payload="", severity="High",
            evidence=(f"Object data ({describe_sensitive(exposed)}) returned to an unauthenticated "
                      "request exactly as to the logged-in session"),
            extra={"confidence": "high", "verified": True},
        )

    def _control_body(self, make_url) -> str:
        """Olmayan bir kimliğin yanıtı (şablon/hata sayfası) — sabit veriyi elemek için."""
        return self._fetch(make_url(987654321), self.session) or ""

    def _sequential_enum(self, url: str):
        """
        URL'deki sayısal kimliğin komşularını dener (sorgu parametresi ve yol).
        Kanıt: komşu kimliğin yanıtında, ne orijinal yanıtta ne de OLMAYAN bir kimliğin
        yanıtında (şablon/hata sayfası) bulunan YENİ hassas değerler. Eskiden yanıtta
        herhangi bir e-posta/telefon (altbilgideki iletişim adresi bile) yetiyordu.
        Orijinal gövde bir kez çekilir; komşular paralel denenir.
        """
        parsed = urlparse(url)
        params = parse_qsl(parsed.query)
        original_body = self._fetch(url, self.session) or ""
        orig_hash = _body_hash(original_body)

        def check(test_url: str, control: str, param: str, base: int, test_id: int,
                  label: str) -> None:
            body = self._fetch(test_url, self.session)
            if not body or _body_hash(body) == orig_hash:
                return
            # Benzerlik eşiği YOK: aynı şablonda başka kullanıcının verisi (yüksek
            # benzerlik) tam da IDOR'dur; kanıt yeni ve nesneye özgü hassas değerlerdir.
            sim = _similarity(original_body, body)
            new = new_sensitive(body, original_body, control, self._public_body)
            if not new:
                return
            self.report_finding(
                vuln_type="IDOR", url=test_url, param=param, payload=str(test_id),
                severity="Medium",
                evidence=(f"{label}: komşu kimlik {test_id} bu nesneye özgü yeni hassas veri "
                          f"döndürdü ({describe_sensitive(new)}); orijinal ve olmayan-kimlik yanıtında yok"),
                extra={"confidence": "medium", "original_id": base, "tested_id": test_id,
                       "similarity_score": round(sim, 3)},
            )

        # --- Sorgu parametresi kimlikleri ---
        for param_name, param_value in params:
            if not re.match(r"^\d+$", param_value) or _NON_OBJECT_PARAM_RX.match(param_name):
                continue  # arama/sayfalama değeri nesne kimliği değil
            base_id = int(param_value)

            def make(tid: int, _p: str = param_name) -> str:
                q = dict(params)
                q[_p] = str(tid)
                return urlunparse(parsed._replace(query=urlencode(q)))

            control = self._control_body(make)
            ids = sorted(t for t in {base_id - 2, base_id - 1, base_id + 1, base_id + 2} if t > 0)
            with ContextThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(lambda t, _m=make, _c=control, _p=param_name, _b=base_id:
                              check(_m(t), _c, _p, _b, t, "Sıralı numaralandırma"), ids))

        # --- Yol kimlikleri: /api/user/123 -> /api/user/124 ---
        path_parts = parsed.path.split("/")
        for i, part in enumerate(path_parts):
            if not re.match(r"^\d+$", part):
                continue
            base_id = int(part)

            def make_path(tid: int, _i: int = i) -> str:
                parts = path_parts[:]
                parts[_i] = str(tid)
                return urlunparse(parsed._replace(path="/".join(parts)))

            control = self._control_body(make_path)
            for test_id in (base_id - 1, base_id + 1):
                if test_id > 0:
                    check(make_path(test_id), control, f"path[{i}]", base_id, test_id,
                          "Yol tabanlı IDOR")

    def _fetch(self, url: str, session) -> Optional[str]:
        try:
            if session:
                resp = session.get(url, timeout=self.timeout, allow_redirects=True)
            else:
                resp = _hardened_session({}).get(url, timeout=self.timeout, allow_redirects=True)
            if resp.status_code < 400:
                return resp.text
        except _requests.exceptions.Timeout as exc:
            _logger.warning(f"[IDOR] Fetch timed out for {url}: {exc!r}")
        except _requests.exceptions.ConnectionError as exc:
            _logger.warning(f"[IDOR] Fetch connection error for {url}: {exc!r}")
        except _requests.exceptions.RequestException as exc:
            _logger.error(f"[IDOR] Fetch failed for {url}: {exc!r}")
        return None


def run(target: str, session=None, results=None, debug=False, **kwargs):
    scanner = IDORScanner(session=session, results=results, debug=debug)
    scanner.run(target, **kwargs)
