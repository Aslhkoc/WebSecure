from __future__ import annotations
import logging
import requests
from concurrent.futures import as_completed
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .base import BaseScanner
from websecure.core.reporting import add_result
from websecure.core.concurrency import ContextThreadPoolExecutor

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SENSITIVE_KEYS: List[str] = [
    # Privilege escalation
    "is_admin", "isAdmin", "admin", "role", "roles",
    "account_type", "accountType", "type", "is_superuser", "isSuperUser",
    "permissions", "perms", "group", "groups", "privilege", "privileges",
    "access_level", "accessLevel", "user_type", "userType", "staff",
    # Financial manipulation
    "balance", "credit", "credits", "discount", "price", "amount",
    # Account status bypass
    "is_verified", "verified", "is_active", "active", "status",
    "email_verified", "emailVerified", "phone_verified", "phoneVerified",
    # Security bypass fields
    "is_banned", "banned", "suspended", "is_locked", "locked",
    "two_factor_enabled", "twoFactorEnabled", "mfa_enabled", "mfaEnabled",
]

_ROLE_HINTS = ("role", "type", "group", "privilege", "perm", "access", "level")
_MONEY_HINTS = ("balance", "credit", "discount", "price", "amount")


def _values_for(key: str) -> List[Any]:
    """Alan adına uygun yükseltme değerleri. Eskiden her anahtar 8 değerle
    deneniyordu (45×8=360 istek/metot) → faz bütçesinde tek uç bile bitmiyordu;
    tipe-uygun 2-3 değer aynı kapsamı ~4 kat daha az istekle sağlar."""
    k = key.lower()
    if any(h in k for h in _MONEY_HINTS):
        return [0, -1, 99999]
    if k == "status":
        return ["active", "admin"]
    if any(h in k for h in _ROLE_HINTS) or k.endswith("roles"):
        return ["admin", "superuser"]
    return [True, "admin"]


_NESTED_WRAPPERS = ["user", "profile", "account", "data", "payload"]
_NESTED_KEYS = ["role", "is_admin", "admin", "permissions", "type", "account_type"]

_COMMON_API_PATHS = [
    "/api/user", "/api/users/me", "/api/v1/user", "/api/v1/users/me",
    "/api/profile", "/api/account", "/api/me",
    "/user/update", "/users/update", "/profile/update",
    "/api/v2/user", "/api/v2/profile",
]


class MassAssignmentScanner(BaseScanner):
    """
    Mass Assignment / Over-Posting Vulnerability Scanner.

    Techniques:
    - Direct field injection in JSON body: {"is_admin": true}
    - Nested field injection: {"user": {"role": "admin"}}
    - Form-based (urlencoded) mass assignment
    - Field discovery via API endpoint probing
    - Two-phase verification: GET after injection to check persistence
    - Tests POST / PUT / PATCH methods
    - Parallel testing with ThreadPoolExecutor
    """

    name = "mass_assignment"
    MAX_WORKERS = 4
    MAX_ENDPOINTS = 12   # uç × 3 metot × ~400 istek — tavan watchdog'u korur

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.sensitive_keys: List[str] = list(SENSITIVE_KEYS)
        self._hits: set = set()
        # Uç başına enjeksiyon ÖNCESİ nesne durumu (GET JSON) + o uçta denenecek
        # alanlar (nesnede GERÇEKTEN bulunan hassas alanlar önce).
        self._state: Dict[str, Any] = {}
        self._ep_keys: List[str] = list(SENSITIVE_KEYS)
        self._persisted: Set[Tuple[str, str]] = set()   # (uç, alan) bir kez raporlanır

    # -------------------------------------------------------------------------
    # Nesne durumu (enjeksiyon öncesi / sonrası)
    # -------------------------------------------------------------------------

    _CONTAINERS = ("data", "user", "profile", "account")

    @classmethod
    def _containers(cls, data: Any) -> Dict[str, Dict]:
        if not isinstance(data, dict):
            return {}
        out: Dict[str, Dict] = {"": data}
        out.update({w: data[w] for w in cls._CONTAINERS if isinstance(data.get(w), dict)})
        return out

    @classmethod
    def _field_value(cls, data: Any, key: str) -> Tuple[bool, Any]:
        """(alan var mı, değeri) — ``wrapper.leaf`` iç içe yolu da çözer."""
        wrapper, _, leaf = key.rpartition(".")
        for name, c in cls._containers(data).items():
            if (not wrapper or name == wrapper) and leaf in c:
                return True, c[leaf]
        return False, None

    def _get_json(self, url: str) -> Optional[Any]:
        try:
            r = self.session.get(url, timeout=5)
        except requests.exceptions.RequestException as exc:
            logger.debug(f"[MassAssign] state GET failed for {url!r}: {exc!r}")
            return None
        if r.status_code != 200:
            return None
        try:
            return r.json()
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _same(a: Any, b: Any) -> bool:
        return str(a).lower() == str(b).lower()

    def _baseline_from_state(self, state: Any) -> Optional[Dict]:
        """Nesnenin kendi zararsız düz alanları (mevcut değerleriyle) taban gövde olur:
        uç kendi şemasıyla geçerli istek alır (uydurma name/email yerine)."""
        sensitive = {k.lower() for k in self.sensitive_keys}
        root = self._containers(state).get("")
        if not root:
            return None
        base = {k: v for k, v in root.items()
                if isinstance(v, (str, int, float)) and not isinstance(v, bool)
                and k.lower() not in sensitive and k.lower() not in ("id", "_id", "uuid")
                and not k.lower().endswith(("_id", "id", "_at", "token", "password"))}
        return dict(list(base.items())[:4]) or None

    def _record(self, bucket: str, result: Dict) -> bool:
        """Uç+alan başına TEK bulgu (metot/değer varyantları aynı açık)."""
        slot = (result.get("url"), result.get("field"))
        with self._results_lock:
            if slot in self._hits:
                return False
            self._hits.add(slot)
        self.add(bucket, result)
        add_result("offensive", result)
        return True

    def run(self, url: str, **kwargs) -> Dict:
        bucket = self.name
        self.results.setdefault(bucket, [])

        # Config'ten ek alanlar (offensive.mass_assignment.fields) önce denenir.
        extra = [str(f) for f in (kwargs.get("extra_fields") or []) if f]
        self.sensitive_keys = list(dict.fromkeys(extra + SENSITIVE_KEYS))

        # Keşfedilen uçlar (runner'dan) + sabit API yolu yoklaması BİRLİKTE:
        # eskiden endpoints verilince yoklama atlanıyor, verilmeyince keşif hiç
        # kullanılmıyordu.
        endpoints: List[str] = list(kwargs.get("endpoints") or [])
        endpoints += self._discover_api_endpoints(url)
        if url not in endpoints:
            endpoints.insert(0, url)
        endpoints = list(dict.fromkeys(endpoints))[: self.MAX_ENDPOINTS]

        logger.info(f"[MassAssign] Scanning {len(endpoints)} endpoints")

        for ep in endpoints:
            self._scan_endpoint(ep, bucket)

        return self.results

    # -------------------------------------------------------------------------
    # Endpoint discovery
    # -------------------------------------------------------------------------

    def _discover_api_endpoints(self, base_url: str) -> List[str]:
        parsed = urlparse(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        found: List[str] = []
        for path in _COMMON_API_PATHS:
            target = base + path
            try:
                r = self.session.get(target, timeout=4)
                if self.path_exists(r) and r.status_code not in (405, 501):
                    found.append(target)
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[MassAssign] Endpoint discovery probe failed for {target!r}: {exc!r}")
        return found

    # -------------------------------------------------------------------------
    # Per-endpoint scan
    # -------------------------------------------------------------------------

    def _scan_endpoint(self, url: str, bucket: str):
        state = self._get_json(url)            # enjeksiyon ÖNCESİ durum (kalıcılık kanıtı)
        self._state[url] = state
        known = [k for k in self.sensitive_keys if self._field_value(state, k)[0]]
        self._ep_keys = known + [k for k in self.sensitive_keys if k not in known]
        if known:
            logger.info(f"[MassAssign] {url}: nesnede gerçek hassas alanlar: {known[:8]}")

        working_methods = self._probe_methods(url)
        if not working_methods:
            return

        baseline = (self._baseline_from_state(state)
                    or {"name": "test", "email": "test@test.com", "username": "testuser"})

        last_method = working_methods[0][1]
        for method_fn, method_name in working_methods:
            last_method = method_name
            self._probe_flat_injection(url, method_fn, method_name, baseline, bucket)
            if not self._confirmed(url):        # kanıtlandıysa nesneye daha fazla yazma
                self._probe_nested_injection(url, method_fn, method_name, baseline, bucket)
            if not self._confirmed(url):
                self._probe_form_injection(url, method_name, baseline, bucket)
            if self._confirmed(url):
                break
        self._restore_all(url, last_method)

    def _confirmed(self, url: str) -> bool:
        return any(u == url for u, _ in self._persisted)

    def _restore_all(self, url: str, method: str) -> None:
        """Uç taraması bitince ÖNCEDEN VAR OLAN ve değişmiş her hassas alanı eski
        değerine döndür (önce JSON, olmazsa form). Önceden olmayan alanlar silinemez
        (JSON ile 'yok' yazılamaz) — bulguda belirtilir."""
        pre = self._state.get(url)
        post = self._get_json(url) if pre is not None else None
        if post is None:
            return
        keys = list(self._ep_keys) + [f"{w}.{k}" for w in _NESTED_WRAPPERS for k in _NESTED_KEYS]
        for key in dict.fromkeys(keys):
            had, before = self._field_value(pre, key)
            has, now = self._field_value(post, key)
            if had and has and not self._same(before, now):
                if not (self._restore(url, method, key, before, form=False)
                        or self._restore(url, method, key, before, form=True)):
                    logger.warning(f"[MassAssign] {url}: '{key}' eski değerine "
                                   f"döndürülemedi ({now!r} → {before!r}) — elle düzeltin")

    def _probe_methods(self, url: str) -> List[Tuple]:
        working = []
        for method_name, method_fn in [
            ("POST",  self.session.post),
            ("PUT",   self.session.put),
            ("PATCH", self.session.patch),
        ]:
            try:
                r = method_fn(url, json={"__probe__": True}, timeout=4)
                if self.path_exists(r) and r.status_code not in (405, 501):
                    working.append((method_fn, method_name))
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[MassAssign] Method probe {method_name} failed for {url!r}: {exc!r}")
        return working

    # -------------------------------------------------------------------------
    # Flat field injection: {"is_admin": true}
    # -------------------------------------------------------------------------

    def _probe_flat_injection(
        self, url: str, method_fn, method_name: str, baseline: Dict, bucket: str
    ):
        try:
            base_resp = method_fn(url, json=baseline, timeout=5)
        except requests.exceptions.RequestException as exc:
            logger.debug(f"[MassAssign] Flat injection baseline request failed for {url!r}: {exc!r}")
            return

        def test_one(key: str, val: Any) -> Optional[Dict]:
            attack = {**baseline, key: val}
            try:
                r = method_fn(url, json=attack, timeout=5)
                return self._analyze(url, method_name, key, val, base_resp, r, "flat")
            except requests.exceptions.RequestException as exc:
                logger.debug(f"[MassAssign] Flat injection request failed for key={key!r}: {exc!r}")
                return None

        with ContextThreadPoolExecutor(max_workers=self.MAX_WORKERS) as pool:
            futures = {
                pool.submit(test_one, k, v): (k, v)
                for k in self._ep_keys
                for v in self._values(url, k)
            }
            for f in as_completed(futures):
                result = f.result()
                if result:
                    self._record(bucket, result)
        self._verify_persistence(url, bucket, method_name)

    # -------------------------------------------------------------------------
    # Nested field injection: {"user": {"role": "admin"}}
    # -------------------------------------------------------------------------

    def _probe_nested_injection(
        self, url: str, method_fn, method_name: str, baseline: Dict, bucket: str
    ):
        try:
            base_resp = method_fn(url, json=baseline, timeout=5)
        except requests.exceptions.RequestException as exc:
            logger.debug(f"[MassAssign] Nested injection baseline request failed for {url!r}: {exc!r}")
            return

        for wrapper in _NESTED_WRAPPERS:
            for key in _NESTED_KEYS:
                for val in self._values(url, f"{wrapper}.{key}"):
                    attack = {**baseline, wrapper: {key: val}}
                    try:
                        r = method_fn(url, json=attack, timeout=5)
                        result = self._analyze(
                            url, method_name, f"{wrapper}.{key}", val, base_resp, r, "nested"
                        )
                        if result:
                            self._record(bucket, result)
                    except requests.exceptions.RequestException as exc:
                        logger.debug(f"[MassAssign] Nested injection request failed for {wrapper}.{key!r}: {exc!r}")
        self._verify_persistence(url, bucket, method_name)

    # -------------------------------------------------------------------------
    # Form-based injection (urlencoded)
    # -------------------------------------------------------------------------

    def _probe_form_injection(
        self, url: str, method_name: str, baseline: Dict, bucket: str
    ):
        try:
            base_resp = self.session.request(method_name, url, data=baseline, timeout=5)
            if base_resp.status_code in (404, 405):
                return
        except requests.exceptions.RequestException as exc:
            logger.debug(f"[MassAssign] Form injection baseline request failed for {url!r}: {exc!r}")
            return

        for key in self._ep_keys[:12]:  # öncelik: nesnede gerçek alanlar, sonra config alanları
            for val in self._values(url, key):
                attack = {**baseline, key: str(val)}
                try:
                    r = self.session.request(method_name, url, data=attack, timeout=5)
                    result = self._analyze(url, method_name, key, val, base_resp, r, "form_urlencoded")
                    if result:
                        self._record(bucket, result)
                except requests.exceptions.RequestException as exc:
                    logger.debug(f"[MassAssign] Form injection request failed for key={key!r}: {exc!r}")
        self._verify_persistence(url, bucket, method_name, form=True)

    # -------------------------------------------------------------------------
    # Response comparison
    # -------------------------------------------------------------------------

    def _analyze(
        self,
        url: str, method: str, key: str, val: Any,
        base_resp, attack_resp,
        injection_type: str,
    ) -> Optional[Dict]:
        if attack_resp.status_code >= 500:
            return None

        try:
            base_json = base_resp.json()
        except (ValueError, TypeError, AttributeError):
            base_json = {}

        try:
            attack_json = attack_resp.json()
        except (ValueError, TypeError, AttributeError):
            attack_json = None

        str_val = str(val).lower()

        # -- Access control bypass ------------------------------------------
        if base_resp.status_code == 403 and attack_resp.status_code == 200:
            return {
                "type": "Mass Assignment — Access Control Bypass",
                "severity": "Critical",
                "url": url, "method": method,
                "injection_type": injection_type,
                "field": key, "injected_value": val,
                "details": f"Injecting '{key}={val}' changed response from 403 to 200",
            }

        # -- JSON key reflection --------------------------------------------
        if isinstance(attack_json, dict):
            # Check top-level and nested under "data", "user", "profile"
            # İç içe enjeksiyonda alan "wrapper.key" — yanıtta da o yolda aranır
            # (eskiden düz "user.role" anahtarı aranıyor, iç içe yansıma hiç
            # tespit edilemiyordu).
            wrapper, _, leaf = key.rpartition(".")
            wrappers = [wrapper] if wrapper else ["data", "user"]
            containers = [attack_json] if not wrapper else []
            containers += [attack_json.get(w) for w in wrappers
                           if isinstance(attack_json.get(w), dict)]
            base_d = base_json if isinstance(base_json, dict) else {}
            if wrapper and isinstance(base_d.get(wrapper), dict):
                base_d = base_d[wrapper]
            for container in containers:
                reflected = (container or {}).get(leaf)
                if reflected is not None and str(reflected).lower() == str_val:
                    baseline_val = base_d.get(leaf)
                    if baseline_val is None or str(baseline_val).lower() != str_val:
                        # Yansıma ≠ atama: gövdeyi geri döndüren (echo/doğrulama) uçlar da
                        # yansıtır. Kanıt kalıcılıktır (_verify_persistence); yansıma tek
                        # başına doğrulanmamış aday. Alan nesnede GERÇEKTEN varsa Medium.
                        real = self._field_value(self._state.get(url), key)[0]
                        return {
                            "type": "Mass Assignment — Field Reflected in Response",
                            "severity": "Medium" if real else "Low",
                            "url": url, "method": method,
                            "injection_type": injection_type,
                            "field": key, "injected_value": val,
                            "needs_manual_verification": True,
                            "severity_locked": True,
                            "details": (
                                f"Field '{key}={val}' injected and reflected back"
                                + (" (field exists on the object)" if real else "")
                                + " — persistence was not observed; reflection alone may be "
                                "a request echo"
                            ),
                        }

        # -- Text-based reflection fallback --------------------------------
        elif (attack_resp.status_code == 200
              and key in (attack_resp.text or "")
              and str_val in (attack_resp.text or "").lower()
              and str_val not in (base_resp.text or "").lower()):
            return {
                "type": "Mass Assignment — Value Reflected (Text)",
                "severity": "Low",
                "needs_manual_verification": True,
                "severity_locked": True,
                "url": url, "method": method,
                "injection_type": injection_type,
                "field": key, "injected_value": val,
                "details": f"Injected value '{val}' appeared in response text",
            }

        return None

    # -------------------------------------------------------------------------
    # Persistence verification (GET after injection)
    # -------------------------------------------------------------------------

    def _values(self, url: str, key: str) -> List[Any]:
        """Denenecek değerler; nesnenin MEVCUT değeri hariç (zaten admin olan hesapta
        'admin' yazmak değişiklik kanıtlamaz)."""
        had, cur = self._field_value(self._state.get(url), key)
        vals = _values_for(key.rpartition(".")[2])
        return [v for v in vals if not (had and self._same(v, cur))] or vals

    @staticmethod
    def _body_for(key: str, val: Any) -> Dict[str, Any]:
        wrapper, _, leaf = key.rpartition(".")
        return {wrapper: {leaf: val}} if wrapper else {leaf: val}

    def _restore(self, url: str, method: str, key: str, before: Any, form: bool) -> bool:
        """Kanıtlandıktan sonra alanı ESKİ değerine geri yaz (hesap/nesne kalıcı
        değişmiş bırakılmaz). Başarı GET ile doğrulanır."""
        body = self._body_for(key, before)
        try:
            if form and not isinstance(before, (dict, list)):
                self.session.request(method, url, data={k: str(v) for k, v in body.items()},
                                     timeout=5)
            else:
                self.session.request(method, url, json=body, timeout=5)
        except requests.exceptions.RequestException as exc:
            logger.debug(f"[MassAssign] restore failed for {url!r}: {exc!r}")
            return False
        has, now = self._field_value(self._get_json(url), key)
        return has and self._same(now, before)

    def _verify_persistence(self, url: str, bucket: str, method: str = "PUT",
                            form: bool = False) -> None:
        """Aşama sonu ÖNCE/SONRA karşılaştırması: enjeksiyon öncesi durumda alan yoktu ya
        da başka değerdeydi; şimdi (GET) denenen değerlerden birinde. Önceki durum
        bilinmiyorsa (GET JSON yok) değişim kanıtlanamaz → doğrulama yok. Yansıma
        görülmese de (204 yanıtlı uçlar) çalışır; paralel denemelerde hangi değerin
        kaldığından bağımsızdır. Kanıtlanınca eski değer geri yazılır."""
        pre = self._state.get(url)
        post = self._get_json(url) if pre is not None else None
        if post is None:
            return
        keys = list(self._ep_keys) + [f"{w}.{k}" for w in _NESTED_WRAPPERS for k in _NESTED_KEYS]
        for key in dict.fromkeys(keys):
            leaf = key.rpartition(".")[2]
            if (url, key) in self._persisted or (url, leaf) in self._persisted:
                continue
            has, now = self._field_value(post, key)
            if not has or not any(self._same(now, v) for v in _values_for(leaf)):
                continue
            had, before = self._field_value(pre, key)
            if had and self._same(before, now):
                continue
            self._persisted.update({(url, key), (url, leaf)})
            restored = self._restore(url, method, key, before, form) if had else False
            privileged = any(h in key.lower() for h in
                             ("admin", "role", "perm", "privilege", "superuser", "staff",
                              "group", "access"))
            severity = ("Critical" if privileged else "High") if had else "Medium"
            finding = {
                "type": "Mass Assignment — Persisted (Confirmed)" if had
                        else "Mass Assignment — Unknown Field Stored",
                "severity": severity,
                "url": url, "method": method, "field": key,
                "persisted_value": now, "verified": had,
                "needs_manual_verification": not had,
                "evidence": {"before": before if had else "(alan yoktu)", "after": now,
                             "restored": restored},
                "details": (
                    (f"'{key}' was {before!r} before the request and {now!r} after it (GET) — "
                     "the server assigned a client-supplied field. "
                     + ("Original value was restored." if restored else
                        "Original value could NOT be restored automatically — reset it manually."))
                    if had else
                    (f"'{key}' did not exist on the object; after the request it is {now!r}. The "
                     "server stores arbitrary client fields — check whether the application "
                     "reads this one (e.g. for authorization).")
                ),
            }
            self.add(bucket, finding)
            add_result("offensive", finding)


# ---------------------------------------------------------------------------
# Module-level adapter (backward-compatible)
# ---------------------------------------------------------------------------

def run(url: str, session=None, results: dict = None, debug: bool = False, **kwargs) -> List[Dict]:
    if session is None:
        from websecure.core.http import hardened_session as _hs
        session = _hs({})
    scanner = MassAssignmentScanner(
        session=session,
        results=results if results is not None else {},
        debug=debug,
    )
    scanner.run(url, endpoints=kwargs.get("endpoints") or [],
                extra_fields=kwargs.get("extra_fields") or [])
    return scanner.results.get("mass_assignment", [])
