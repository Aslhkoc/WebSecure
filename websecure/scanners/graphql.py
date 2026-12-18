from __future__ import annotations
import time as _t
import json
import re
import logging
from dataclasses import dataclass
from typing import Dict, Any, List, Optional, Tuple, Set

from .base import BaseScanner

logger = logging.getLogger(__name__)

# --- Constants ---
DEFAULT_HEADERS = {"Content-Type": "application/json"}
INTROSPECTION_PING = {"query": "query { __schema { queryType { name } } }"}
FUZZ_QUERIES = [
    {"query": "query Q($n:Int!){ user(id:$n){ id name }}", "variables": {"n": 2147483647}},
    {"query": "query Q{ __typename }"},
    {"query": "mutation M($x:ID!){ updateUser(id:$x, name:\"A\"){ id }}", "variables": {"x": "not-an-id"}},
    {"query": "query Q{ nonExistingField }"},
]

# Load external payloads
try:
    from websecure.core.payloads import load_external_payloads
    _ext = load_external_payloads("graphql")
    if _ext:
        for p in _ext:
            if isinstance(p, str) and "{" in p: # Basic validation
                 FUZZ_QUERIES.append({"query": p.strip()})
except ImportError:
    pass

def _is_graphql_response(text: str) -> bool:
    """Gövde GraphQL yanıtı mı: JSON nesnesi + "data" anahtarı ya da "errors" listesi
    (toplu sorguda bunların dizisi). Eskiden `"data" in r.text` ham metinde aranıyordu;
    her HTML sayfasında geçen data-* öznitelikleri SPA kabuğunu GraphQL yaptı (O7b,
    juice-shop: var olmayan /gql'de 7 sahte "Weak Validation")."""
    try:
        doc = json.loads(text or "")
    except (ValueError, TypeError):
        return False
    if isinstance(doc, list) and doc:
        doc = doc[0]
    return isinstance(doc, dict) and ("data" in doc or isinstance(doc.get("errors"), list))


# --- Client ---
class GraphQLClient:
    def __init__(self, session, timeout: int = 20, verify_tls: bool = True, **_kwargs):
        # NOT: verify_tls (ve diğer ileri-uyum kwarg'ları) kabul edilir; çağıran
        # taraf (core.phases._runner_graphql) GraphQLClient'ı bu imzayla kurar.
        # Eskiden yalnız (session, timeout) vardı → verify_tls geçilince TypeError
        # ile tüm "GraphQL Saldırı Seti" fazı düşüyordu.
        self.session = session
        self.timeout = int(timeout)
        self.verify_tls = bool(verify_tls)

    def _maybe_json(self, text: str, headers: Dict[str, Any]) -> Dict[str, Any]:
        ct = (headers.get("Content-Type") or "").lower()
        s = (text or "").lstrip()
        if "json" in ct or s.startswith("{") or s.startswith("["):
            try:
                return json.loads(text)
            except (ValueError, TypeError) as _fix_e:
                logger.debug(f"[scanners.graphql] {type(_fix_e).__name__}: {_fix_e!r}")
        return {}

    def post(self, url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, Any], str, float]:
        t0 = _t.time()
        try:
            r = self.session.post(
                url, json=payload, headers={**DEFAULT_HEADERS, **(headers or {})},
                timeout=self.timeout, allow_redirects=True
            )
            dt = _t.time() - t0
            return r.status_code, self._maybe_json(r.text, r.headers), r.text, dt
        except Exception as exc:
            logger.debug(f"[GraphQL] POST request failed for {url}: {exc!r}")
            return 0, {}, "", 0.0

    def get(self, url: str, query: str, headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, Any], str, float]:
        t0 = _t.time()
        try:
            r = self.session.get(
                url, params={"query": query}, headers={"Accept": "application/json", **(headers or {})},
                timeout=self.timeout, allow_redirects=True
            )
            dt = _t.time() - t0
            return r.status_code, self._maybe_json(r.text, r.headers), r.text, dt
        except Exception as exc:
            logger.debug(f"[GraphQL] GET request failed for {url}: {exc!r}")
            return 0, {}, "", 0.0

@dataclass
class Finding:
    endpoint: str
    issue: str
    severity: str = "Medium"
    payload: Optional[Dict[str, Any]] = None
    code: Optional[int] = None
    latency: Optional[float] = None
    body_hint: Optional[str] = None


# --- Probes ---
class IntrospectionProbe:
    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        code, j, _, dt = client.post(url, INTROSPECTION_PING)
        if code == 200 and (j.get("data") or {}).get("__schema"):
            return [Finding(url, "Introspection Enabled", "Medium", INTROSPECTION_PING, code, dt)]
        # Check GET
        g_code, g_j, _, g_dt = client.get(url, INTROSPECTION_PING["query"])
        if g_code == 200 and (g_j.get("data") or {}).get("__schema"):
            return [Finding(url, "Introspection Enabled (GET)", "Medium", {"method": "GET"}, g_code, g_dt)]
        return []

class WeakValidationProbe:
    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        out = []
        for q in FUZZ_QUERIES:
            code, j, txt, dt = client.post(url, q)
            # Yalnız GraphQL biçimli yanıt değerlendirilir: HTML/boş gövde j={} olur
            # ve eskiden "errors yok" = zayıf doğrulama sayılıyordu (SPA kabuğu FP).
            if not (isinstance(j, dict) and "data" in j):
                continue
            no_errors = "errors" not in j
            nonsensical_ok = bool(j.get("data")) and "nonExistingField" in q["query"]
            if code == 200 and (no_errors or nonsensical_ok):
                out.append(Finding(url, "Weak Validation", "Medium", q, code, dt))
        return out

class BatchProbe:
    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        arr_payload = [{"query": "query A { __typename }"}, {"query": "query B { __typename }"}]
        t0 = _t.time()
        try:
            r = client.session.post(url, json=arr_payload, headers=DEFAULT_HEADERS, timeout=client.timeout)
            dt = _t.time() - t0
            if r.status_code == 200 and (r.text or "").strip().startswith("["):
                return [Finding(url, "Batch Queries Supported", "Medium", {"len": len(arr_payload)}, r.status_code, dt)]
        except Exception as exc:
            logger.debug(f"[GraphQL] Batch probe request failed for {url}: {exc!r}")
        return []

class AliasProbe:
    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        aliases = " ".join([f"a{i}:__typename" for i in range(50)])
        q = {"query": f"query A {{ {aliases} }}"}
        code, j, _, dt = client.post(url, q)
        if code == 200 and "errors" not in (j or {}) and dt > 1.0:
            return [Finding(url, "Excessive Alias processing (DoS risk)", "Medium", q, code, dt)]
        return []


class FieldSuggestionProbe:
    """
    Sends intentionally misspelled field names and extracts server suggestions.
    Suggestions reveal real field/type names — information disclosure.
    Uses parse_suggestions() from the merged graphql_utils section.
    """
    _INVALID_FIELDS = [
        "userss", "profilee", "accountts", "adminnn",
        "queryy", "mutationn", "viewerr", "meee",
    ]

    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        out: List[Finding] = []
        for bad_field in self._INVALID_FIELDS:
            q = {"query": f"{{ {bad_field} }}"}
            code, j, raw, dt = client.post(url, q)
            errors = (j or {}).get("errors") or []
            combined = " ".join(str(e) for e in errors) if errors else (raw or "")
            suggestions = parse_suggestions(combined)
            if suggestions:
                out.append(Finding(
                    url, "GraphQL Field Name Suggestion Disclosure", "Low",
                    q, code, dt,
                    f"Server reveals field names via suggestions: {suggestions[:5]}",
                ))
                break  # one confirmed is sufficient
        return out


class AuthBypassProbe:
    """
    Detects GraphQL auth bypass by comparing authenticated vs. unauthenticated responses.
    If both return non-empty data, the endpoint is accessible without auth.
    """
    _ME_QUERIES = [
        {"query": "query { me { id email } }"},
        {"query": "query { viewer { id login } }"},
        {"query": "query { currentUser { id username } }"},
        {"query": "query { whoami { id name } }"},
    ]

    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        for q in self._ME_QUERIES:
            code_auth, j_auth, _, dt = client.post(url, q)
            if code_auth != 200:
                continue
            data_auth = (j_auth or {}).get("data")
            if not data_auth:
                continue
            # Re-request without auth credentials
            with _DropAuth(client.session):
                code_na, j_na, _, _ = client.post(url, q)
            data_na = (j_na or {}).get("data")
            if code_na == 200 and data_na:
                return [Finding(
                    url, "GraphQL Auth Bypass — Unauthenticated Data Access", "High",
                    q, code_na, dt,
                    f"Query returns data without auth credentials: {list(data_na.keys())[:3]}",
                )]
        return []


class IDORProbe:
    """
    Detects IDOR by fuzzing sequential object IDs.
    If the server returns different objects for sequential IDs without access control,
    that indicates broken object-level authorization.
    """
    _ID_TEMPLATES = [
        "query Q($id:ID!){{ user(id:$id){{ id email username }} }}",
        "query Q($id:Int!){{ user(id:$id){{ id name }} }}",
        "query Q($id:ID!){{ node(id:$id){{ id __typename }} }}",
        "query Q($id:ID!){{ account(id:$id){{ id username }} }}",
        "query Q($id:ID!){{ profile(id:$id){{ id displayName }} }}",
    ]
    _TEST_IDS = ["0", "1", "2", "3", "-1", "admin", "100"]

    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        for tmpl in self._ID_TEMPLATES:
            seen_data: Set[str] = set()
            for test_id in self._TEST_IDS:
                q = {"query": tmpl, "variables": {"id": test_id}}
                code, j, _, dt = client.post(url, q)
                if code != 200 or "errors" in (j or {}):
                    continue
                data = (j or {}).get("data")
                if not data:
                    continue
                fingerprint = json.dumps(data, sort_keys=True)
                if fingerprint not in seen_data:
                    seen_data.add(fingerprint)
                    if len(seen_data) > 1:
                        return [Finding(
                            url, "GraphQL IDOR — Sequential ID Object Enumeration", "High",
                            q, code, dt,
                            f"Distinct objects returned for sequential IDs (template: {tmpl[:60]}...)",
                        )]
        return []


class DepthAbuseProbe:
    """
    Sends a deeply nested query to test for missing query depth limits.
    Deep queries can cause exponential resolver work (DoS).
    """
    DEPTH = 12

    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        nested = "{ id }"
        for _ in range(self.DEPTH):
            nested = f"{{ friends {nested} }}"
        q = {"query": f"query Depth {{ user(id:\"1\") {nested} }}"}
        code, j, _, dt = client.post(url, q)
        if code == 200 and "errors" not in (j or {}):
            severity = "Medium" if dt > 2.0 else "Low"
            return [Finding(
                url, "GraphQL No Query Depth Limit Detected", severity,
                q, code, dt,
                f"Depth-{self.DEPTH} nested query accepted in {dt:.2f}s without depth error",
            )]
        return []


class DirectiveInjectionProbe:
    """
    Tests whether the server accepts unexpected or experimental directives.
    Directive injection can bypass field-level access control or cause errors.
    """
    _PAYLOADS = [
        {"query": "query { __typename @skip(if: false) }"},
        {"query": "query { __typename @include(if: true) }"},
        {"query": "{ __typename @stream }"},
        {"query": "{ __typename @defer }"},
        {"query": "{ __typename @cacheControl(maxAge: 0) }"},
    ]

    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        out: List[Finding] = []
        for q in self._PAYLOADS:
            code, j, _, dt = client.post(url, q)
            if code == 200 and (j or {}).get("data") and "errors" not in (j or {}):
                out.append(Finding(
                    url, "GraphQL Unrecognized Directive Accepted", "Low",
                    q, code, dt,
                    f"Directive accepted without error: {q['query']}",
                ))
        return out


class InfoDisclosureProbe:
    """
    Checks whether error messages reveal stack traces, internal file paths,
    SQL fragments, or other sensitive implementation details.
    """
    _TRIGGER_QUERIES = [
        {"query": "{ nonExistentField }"},
        {"query": "query { user(id: \"' OR 1=1--\") { id } }"},
        {"query": "{ __type(name: \"Query\") { fields { name args { name type { name } } } } }"},
        {"query": "mutation M { nonExistentMutation }"},
    ]
    _SENSITIVE_PATTERNS = [
        (r"(?i)traceback|stack trace|at \w+\.java:\d+", "Stack trace"),
        (r"(?i)/home/\w+|/var/www|/srv/|C:\\\\Users\\\\", "Internal file path"),
        (r"(?i)SELECT\s+\w|INSERT\s+INTO|UPDATE\s+\w+\s+SET", "SQL fragment"),
        (r"(?i)password\s*=|secret\s*=|api_key\s*=|private_key", "Credential key"),
        (r"(?i)mongodb://|mysql://|postgresql://|redis://", "Database connection string"),
    ]

    def run(self, client: GraphQLClient, url: str) -> List[Finding]:
        out: List[Finding] = []
        for q in self._TRIGGER_QUERIES:
            code, j, raw, dt = client.post(url, q)
            text = raw or ""
            for pat, label in self._SENSITIVE_PATTERNS:
                m = re.search(pat, text)
                if m:
                    snippet = text[max(0, m.start() - 40): m.end() + 40].replace("\n", " ")
                    out.append(Finding(
                        url, f"GraphQL Information Disclosure — {label}", "Medium",
                        q, code, dt,
                        f"Pattern '{label}' found in error: ...{snippet}...",
                    ))
                    break
        return out


# =============================================================================
# GraphQLBatchDoSProber — Batch amplification and alias bombing
# =============================================================================

class GraphQLBatchDoSProber(BaseScanner):
    """
    GraphQL Batch DoS via amplification and alias bombing.

    Sends 100 identical operations in a single HTTP request and measures
    response time. Also fires an alias-bomb query (100 aliases in one op).

    Severity:
    - High         if response time > 5 s (amplification possible)
    - Informational if batch accepted but response is fast
    """

    name = "graphql_batch_dos"
    phase = "offensive"

    _BATCH_SIZE = 100
    _ALIAS_COUNT = 100
    _TIMING_THRESHOLD = 5.0  # seconds

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints: List[str] = kwargs.get("endpoints") or [target]
        client = GraphQLClient(self.session)
        for ep in endpoints:
            self._probe_batch(client, ep, bucket)
            self._probe_alias_bomb(client, ep, bucket)
        return self.results

    def _probe_batch(self, client: GraphQLClient, url: str, bucket: str):
        batch = [{"query": "{ __typename }"}] * self._BATCH_SIZE
        t0 = _t.time()
        try:
            r = client.session.post(
                url, json=batch, headers=DEFAULT_HEADERS, timeout=30
            )
            elapsed = _t.time() - t0
            if r.status_code == 200:
                if elapsed > self._TIMING_THRESHOLD:
                    self.add(bucket, {
                        "type": "GraphQL Batch DoS — Amplification (Timing)",
                        "severity": "High",
                        "url": url,
                        "batch_size": self._BATCH_SIZE,
                        "evidence": (
                            f"{self._BATCH_SIZE}-op batch took {elapsed:.2f}s "
                            f"(threshold {self._TIMING_THRESHOLD}s) — amplification possible"
                        ),
                    })
                    logger.warning(f"[GraphQL-BatchDoS] Timing anomaly at {url}: {elapsed:.2f}s")
                elif (r.text or "").strip().startswith("["):
                    self.add(bucket, {
                        "type": "GraphQL Batch Queries Accepted (No Timing Anomaly)",
                        "severity": "Informational",
                        "url": url,
                        "batch_size": self._BATCH_SIZE,
                        "evidence": (
                            f"{self._BATCH_SIZE}-op batch accepted in {elapsed:.2f}s "
                            f"— batch is enabled but no amplification detected"
                        ),
                    })
        except Exception as exc:
            logger.debug(f"[GraphQL-BatchDoS] Batch probe failed for {url}: {exc!r}")

    def _probe_alias_bomb(self, client: GraphQLClient, url: str, bucket: str):
        aliases = " ".join([f"a{i}: __typename" for i in range(self._ALIAS_COUNT)])
        q = {"query": f"{{ {aliases} }}"}
        code, j, _, dt = client.post(url, q)
        if code == 200 and "errors" not in (j or {}):
            severity = "High" if dt > self._TIMING_THRESHOLD else "Informational"
            self.add(bucket, {
                "type": "GraphQL Alias Bombing — Excessive Alias Processing",
                "severity": severity,
                "url": url,
                "alias_count": self._ALIAS_COUNT,
                "latency_s": round(dt, 3),
                "evidence": (
                    f"{self._ALIAS_COUNT}-alias query accepted in {dt:.2f}s — "
                    + ("timing anomaly detected" if severity == "High" else "fast response")
                ),
            })
            logger.info(f"[GraphQL-BatchDoS] Alias bomb at {url}: {dt:.2f}s ({severity})")


# =============================================================================
# GraphQLMutationProber — Discover and probe sensitive mutations
# =============================================================================

class GraphQLMutationProber(BaseScanner):
    """
    Discovers available GraphQL mutations via introspection and probes
    sensitive ones for information disclosure in error responses.

    Severity:
    - Informational for any discovered mutation
    - Medium        if error responses disclose internal details
    """

    name = "graphql_mutation"
    phase = "offensive"

    _SENSITIVE_NAMES = {
        "deleteuser", "updatepassword", "createadmin", "updaterole",
        "deleteaccount", "setadmin", "promoterole", "assignrole",
        "resetpassword", "changepassword", "deleteall", "harddelete",
    }

    _INTROSPECT_MUTATIONS = {
        "query": (
            "{ __schema { mutationType { fields { name args { name type { name } } } } } }"
        )
    }

    _SENSITIVE_PATTERNS = [
        r"(?i)traceback|stack trace|at \w+\.java:\d+",
        r"(?i)/home/\w+|/var/www|/srv/",
        r"(?i)SELECT\s+\w|INSERT\s+INTO|UPDATE\s+\w+\s+SET",
        r"(?i)password\s*=|secret\s*=|api_key\s*=",
    ]

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints: List[str] = kwargs.get("endpoints") or [target]
        client = GraphQLClient(self.session)
        for ep in endpoints:
            self._probe(client, ep, bucket)
        return self.results

    def _probe(self, client: GraphQLClient, url: str, bucket: str):
        code, j, raw, dt = client.post(url, self._INTROSPECT_MUTATIONS)
        if code != 200 or not isinstance(j, dict):
            return

        mutation_type = ((j.get("data") or {}).get("__schema") or {}).get("mutationType")
        if not isinstance(mutation_type, dict):
            return

        fields = mutation_type.get("fields") or []
        if not fields:
            return

        for field in fields:
            name = (field.get("name") or "")
            self.add(bucket, {
                "type": "GraphQL Mutation Discovered",
                "severity": "Informational",
                "url": url,
                "mutation": name,
                "args": [a.get("name") for a in (field.get("args") or [])],
                "evidence": f"Mutation '{name}' exposed via introspection",
            })

            # Probe sensitive mutations with null/empty args
            if name.lower() in self._SENSITIVE_NAMES:
                null_vars = {a.get("name"): None for a in (field.get("args") or [])}
                probe_q = {
                    "query": f"mutation M {{ {name} }}",
                    "variables": null_vars,
                }
                _, _, p_raw, _ = client.post(url, probe_q)
                for pat in self._SENSITIVE_PATTERNS:
                    m = re.search(pat, p_raw or "")
                    if m:
                        snippet = (p_raw or "")[max(0, m.start() - 30): m.end() + 30]
                        self.add(bucket, {
                            "type": "GraphQL Sensitive Mutation — Error Info Disclosure",
                            "severity": "Medium",
                            "url": url,
                            "mutation": name,
                            "evidence": (
                                f"Sensitive pattern in error for mutation '{name}': "
                                f"...{snippet}..."
                            ),
                        })
                        logger.warning(
                            f"[GraphQL-Mutation] Info disclosure in mutation '{name}' at {url}"
                        )
                        break


# =============================================================================
# GraphQLCSRFProber — CSRF via form-encoded and text/plain GraphQL
# =============================================================================

class GraphQLCSRFProber(BaseScanner):
    """
    Tests whether GraphQL endpoints accept non-JSON content types,
    which enables CSRF attacks from arbitrary web origins.

    Severity:
    - High if server returns valid GraphQL data for form-encoded or text/plain body
    """

    name = "graphql_csrf"
    phase = "offensive"

    _FORM_QUERY = "query=%7B__typename%7D"        # URL-encoded: query={__typename}
    _TEXT_BODY = '{"query":"{ __typename }"}'

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints: List[str] = kwargs.get("endpoints") or [target]
        for ep in endpoints:
            self._probe(ep, bucket)
        return self.results

    def _probe(self, url: str, bucket: str):
        # 1. application/x-www-form-urlencoded
        try:
            r = self.session.post(
                url,
                data=self._FORM_QUERY,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=10,
            )
            body = r.text or ""
            if r.status_code == 200 and ('"data"' in body or "__typename" in body):
                if not re.search(r"(?i)content.type.*not.*supported|unsupported.*media", body):
                    self.add(bucket, {
                        "type": "GraphQL CSRF — Form-Encoded Query Accepted",
                        "severity": "High",
                        "url": url,
                        "content_type": "application/x-www-form-urlencoded",
                        "evidence": (
                            "Server returned valid GraphQL response for form-encoded request "
                            f"(no CSRF protection): {body[:200]}"
                        ),
                    })
                    logger.warning(f"[GraphQL-CSRF] Form-encoded accepted at {url}")
        except Exception as exc:
            logger.debug(f"[GraphQL-CSRF] Form-encoded probe failed for {url}: {exc!r}")

        # 2. text/plain
        try:
            r2 = self.session.post(
                url,
                data=self._TEXT_BODY,
                headers={"Content-Type": "text/plain"},
                timeout=10,
            )
            body2 = r2.text or ""
            if r2.status_code == 200 and ('"data"' in body2 or "__typename" in body2):
                if not re.search(r"(?i)content.type.*not.*supported|unsupported.*media", body2):
                    self.add(bucket, {
                        "type": "GraphQL CSRF — text/plain Query Accepted",
                        "severity": "High",
                        "url": url,
                        "content_type": "text/plain",
                        "evidence": (
                            "Server returned valid GraphQL response for text/plain request "
                            f"(no CSRF protection): {body2[:200]}"
                        ),
                    })
                    logger.warning(f"[GraphQL-CSRF] text/plain accepted at {url}")
        except Exception as exc:
            logger.debug(f"[GraphQL-CSRF] text/plain probe failed for {url}: {exc!r}")


# =============================================================================
# GraphQLAuthBypassProber — Auth bypass via null tokens and admin field injection
# =============================================================================

class GraphQLAuthBypassProber(BaseScanner):
    """
    Probes for GraphQL authentication bypass using null/invalid tokens and
    admin-privilege field injection in mutation variables.

    Severity:
    - Critical if admin mutation succeeds without valid auth
    - High     if data is returned with invalid/missing auth (auth bypass)
    - Medium   if introspection is accessible without any auth
    """

    name = "graphql_auth_bypass"
    phase = "offensive"

    _NULL_AUTH_HEADERS = [
        {"Authorization": "null"},
        {"Authorization": "Bearer null"},
        {"Authorization": "Bearer undefined"},
        {"Authorization": "Bearer "},
        {},  # no auth header at all
    ]

    _ADMIN_MUTATIONS = [
        '{"query": "mutation { createAdmin(isAdmin: true) { id } }"}',
        '{"query": "mutation { updateRole(role: \\"admin\\") { id } }"}',
    ]

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints: List[str] = kwargs.get("endpoints") or [target]
        client = GraphQLClient(self.session)
        for ep in endpoints:
            self._probe_introspection_no_auth(client, ep, bucket)
            self._probe_null_auth(client, ep, bucket)
            self._probe_admin_mutations(client, ep, bucket)
        return self.results

    def _probe_introspection_no_auth(self, client: GraphQLClient, url: str, bucket: str):
        """Check if __typename is accessible without any credentials."""
        with _DropAuth(client.session):
            code, j, _, dt = client.post(url, {"query": "{ __typename }"})
        if code == 200 and (j or {}).get("data"):
            self.add(bucket, {
                "type": "GraphQL Introspection Unprotected (No Auth)",
                "severity": "Medium",
                "url": url,
                "evidence": (
                    "__typename returned data without auth credentials — "
                    "introspection endpoint is publicly accessible"
                ),
                "latency_s": round(dt, 3),
            })
            logger.info(f"[GraphQL-AuthBypass] Introspection unprotected at {url}")

    def _probe_null_auth(self, client: GraphQLClient, url: str, bucket: str):
        """Try null/empty/missing auth tokens and check if data is returned."""
        query = {"query": "{ __typename }"}
        original_headers = dict(getattr(client.session, "headers", {}) or {})

        for auth_headers in self._NULL_AUTH_HEADERS:
            session_headers = getattr(client.session, "headers", None)
            if isinstance(session_headers, dict):
                # Set invalid auth
                if "Authorization" in auth_headers:
                    session_headers["Authorization"] = auth_headers["Authorization"]
                else:
                    session_headers.pop("Authorization", None)
            try:
                code, j, _, dt = client.post(url, query)
                if code == 200 and (j or {}).get("data"):
                    self.add(bucket, {
                        "type": "GraphQL Auth Bypass — Null/Missing Token Accepted",
                        "severity": "High",
                        "url": url,
                        "auth_header_used": auth_headers.get("Authorization", "<none>"),
                        "evidence": (
                            f"Server returned data with auth header "
                            f"'{auth_headers.get('Authorization', '<none>')}' — "
                            "authentication is not enforced"
                        ),
                        "latency_s": round(dt, 3),
                    })
                    logger.warning(
                        f"[GraphQL-AuthBypass] Null auth bypass at {url}: "
                        f"auth='{auth_headers.get('Authorization', '<none>')}'"
                    )
            except Exception as exc:
                logger.debug(f"[GraphQL-AuthBypass] Null auth probe failed for {url}: {exc!r}")
            finally:
                # Restore original auth
                if isinstance(session_headers, dict):
                    orig_auth = original_headers.get("Authorization")
                    if orig_auth:
                        session_headers["Authorization"] = orig_auth
                    else:
                        session_headers.pop("Authorization", None)

    def _probe_admin_mutations(self, client: GraphQLClient, url: str, bucket: str):
        """Try admin-privilege mutations with forged variables."""
        for mutation_json in self._ADMIN_MUTATIONS:
            try:
                payload = json.loads(mutation_json)
                code, j, raw, dt = client.post(url, payload)
                if code == 200 and (j or {}).get("data"):
                    self.add(bucket, {
                        "type": "GraphQL Auth Bypass — Admin Mutation Succeeded",
                        "severity": "Critical",
                        "url": url,
                        "mutation": payload.get("query", "")[:100],
                        "evidence": (
                            f"Admin mutation returned data: {raw[:200]}"
                        ),
                        "latency_s": round(dt, 3),
                    })
                    logger.warning(
                        f"[GraphQL-AuthBypass] Admin mutation succeeded at {url}"
                    )
            except Exception as exc:
                logger.debug(
                    f"[GraphQL-AuthBypass] Admin mutation probe failed for {url}: {exc!r}"
                )


# =============================================================================
# GraphQLPersistedQueryBypassProber — APQ bypass and legacy ID-based queries
# =============================================================================

class GraphQLPersistedQueryBypassProber(BaseScanner):
    """
    Probes for persisted query bypass vulnerabilities.

    Attempts APQ (Automatic Persisted Queries) with a fake hash and checks
    if the server executes the query instead of returning PersistedQueryNotFound.
    Also tries legacy numeric ID-based query formats.

    Severity:
    - Medium if server executes the query (persisted query bypass)
    """

    name = "graphql_persisted"
    phase = "offensive"

    _APQ_FAKE_HASH = "a" * 64  # 64-char fake sha256

    _APQ_PAYLOADS = [
        # Standard APQ format (Apollo)
        {
            "extensions": {
                "persistedQuery": {
                    "version": 1,
                    "sha256Hash": "a" * 64,
                }
            },
            "query": "{ __typename }",
        },
        # Hash-only (no query field) — server should reject
        {
            "extensions": {
                "persistedQuery": {
                    "version": 1,
                    "sha256Hash": "b" * 64,
                }
            },
        },
    ]

    # Legacy numeric ID formats
    _ID_PAYLOADS = [
        {"id": 1},
        {"id": "1"},
        {"queryId": "1"},
        {"queryId": 1},
        {"operationId": "1"},
    ]

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        bucket = self.name
        self.results.setdefault(bucket, [])
        endpoints: List[str] = kwargs.get("endpoints") or [target]
        client = GraphQLClient(self.session)
        for ep in endpoints:
            self._probe_apq(client, ep, bucket)
            self._probe_id_formats(client, ep, bucket)
        return self.results

    def _probe_apq(self, client: GraphQLClient, url: str, bucket: str):
        for payload in self._APQ_PAYLOADS:
            code, j, raw, dt = client.post(url, payload)
            if code != 200:
                continue
            body = raw or ""
            # Server should return PersistedQueryNotFound for unknown hash
            is_not_found = re.search(
                r"PersistedQueryNotFound|persisted.*query.*not.*found",
                body, re.I
            )
            has_data = bool((j or {}).get("data"))
            if has_data and not is_not_found:
                self.add(bucket, {
                    "type": "GraphQL Persisted Query Bypass",
                    "severity": "Medium",
                    "url": url,
                    "payload": payload,
                    "evidence": (
                        f"Server returned data for fake APQ hash "
                        f"'{self._APQ_FAKE_HASH[:16]}...' — "
                        "persisted query validation not enforced: "
                        + body[:200]
                    ),
                    "latency_s": round(dt, 3),
                })
                logger.warning(f"[GraphQL-Persisted] APQ bypass at {url}")

    def _probe_id_formats(self, client: GraphQLClient, url: str, bucket: str):
        for payload in self._ID_PAYLOADS:
            code, j, raw, dt = client.post(url, payload)
            if code == 200 and (j or {}).get("data"):
                self.add(bucket, {
                    "type": "GraphQL Legacy Query ID Format Accepted",
                    "severity": "Medium",
                    "url": url,
                    "payload": payload,
                    "evidence": (
                        f"Server returned data for legacy ID payload {payload} — "
                        f"query whitelist bypass possible: {raw[:200]}"
                    ),
                    "latency_s": round(dt, 3),
                })
                logger.warning(f"[GraphQL-Persisted] Legacy ID format accepted at {url}")


# --- GraphQL Argument Injection Probe (SQLi / NoSQLi through GraphQL arguments) ---
class GraphQLInjectionProbe:
    """
    GraphQL argument injection — query argümanlarına SQLi/NoSQLi/SSTI payload enjekte et.
    Introspection'dan field listesi alınır, her field'a payload gönderilir.
    """

    _SQL_PAYLOADS = ["' OR 1=1--", "1 OR 1=1", "' UNION SELECT 1,2,3--", "';SELECT sleep(3);--"]
    _NOSQL_PAYLOADS = ['{"$gt":""}', '{"$ne":null}', '{"$where":"1==1"}']
    _ERROR_SIGS = [
        r"SQL syntax", r"ORA-\d+", r"pg_query", r"mysql_fetch",
        r"Uncaught.*Error", r"operator does not exist",
        r"MongoError", r"BSONTypeError", r"SyntaxError.*\$",
    ]

    def run(self, client: "GraphQLClient", url: str) -> "List[Finding]":  # type: ignore[name-defined]
        import re, json

        findings: list = []

        # Discover queryable fields via introspection
        schema_query = {"query": "{ __schema { queryType { fields { name args { name type { name kind } } } } } }"}
        _, schema_j, _, _ = client.post(url, schema_query)
        fields = []
        try:
            qt = (schema_j.get("data") or {}).get("__schema", {}).get("queryType") or {}
            fields = (qt.get("fields") or [])[:10]
        except Exception as _swallowed:
            logger.debug("%s yutuldu: %r", "scanners.graphql.run", _swallowed)
            fields = []

        if not fields:
            # Fallback: probe with generic field names
            fields = [{"name": "user", "args": [{"name": "id", "type": {"name": "String", "kind": "SCALAR"}}]},
                      {"name": "product", "args": [{"name": "id", "type": {"name": "String", "kind": "SCALAR"}}]}]

        all_payloads = self._SQL_PAYLOADS + self._NOSQL_PAYLOADS

        for field in fields:
            fname = field.get("name", "")
            args = field.get("args") or []
            if not args:
                continue
            arg_name = args[0].get("name", "id")

            for payload in all_payloads:
                gql_query = {"query": f'{{ {fname}({arg_name}: "{payload}") {{ id }} }}'}
                code, resp_j, raw, dt = client.post(url, gql_query)
                text = raw or json.dumps(resp_j or {})

                for sig in self._ERROR_SIGS:
                    if re.search(sig, text, re.IGNORECASE):
                        findings.append(Finding(
                            endpoint=url,
                            issue=f"GraphQL Argument Injection ({fname}.{arg_name})",
                            severity="High",
                            payload=gql_query,
                            code=code,
                            latency=dt,
                            body_hint=f"Error signature: {sig} — {text[:200]}",
                        ))
                        return findings  # Stop on first confirmed

                # NoSQL: successful response with injected operator
                if code == 200 and resp_j.get("data") and "$" in payload:
                    findings.append(Finding(
                        endpoint=url,
                        issue=f"GraphQL NoSQL Injection ({fname}.{arg_name})",
                        severity="High",
                        payload=gql_query,
                        code=code,
                        latency=dt,
                        body_hint=f"Server returned data for NoSQL operator payload: {payload!r}",
                    ))
                    return findings

        return findings


# --- Main Scanner Class ---
class GraphQLScanner(BaseScanner):
    name = "graphql"

    def run(self, url: str, **kwargs) -> Dict[str, Any]:
        """
        Scans a single endpoint or discovers endpoints if url is a base URL.
        Note: The BaseScanner interface expects 'url' to be the target.
        """
        endpoints = self._discover_endpoints(url)
        bucket = self.name
        if not endpoints:
            # GraphQL endpoint KEŞFEDİLEMEDİ. Eskiden buradan `[url]` (base URL) fallback
            # vardı → hedefte GraphQL OLMASA bile 16 prober base URL'ye salınıyor, her 200
            # yanıt sahte "vuln" sayılıyordu (gerçek-hat kapısında tek başına ~180 FP).
            # Artık YALNIZ URL açıkça bir GraphQL endpoint'iyse devam et; aksi halde HİÇ
            # bulgu yok (GraphQL yoksa GraphQL bulgusu da olmaz). Adında graphql/gql geçen
            # URL'yi de _discover_endpoints yalnız GraphQL yanıtı verirse döndürür; adına
            # bakıp yeniden eklemek o doğrulamayı atlatıyordu (O7b: SPA kabuğu /gql).
            self.results[bucket] = []
            self.set_summary(bucket, 0)
            logger.debug("[GraphQL] Endpoint bulunamadı, GraphQL taraması atlandı: %s", url)
            return self.results

        self.results[bucket] = []
        
        client = GraphQLClient(self.session)
        vulns = 0

        probes = [
            IntrospectionProbe(),
            WeakValidationProbe(),
            BatchProbe(),
            AliasProbe(),
            FieldSuggestionProbe(),
            AuthBypassProbe(),
            IDORProbe(),
            DepthAbuseProbe(),
            DirectiveInjectionProbe(),
            InfoDisclosureProbe(),
            GraphQLInjectionProbe(),
        ]

        for ep in endpoints:
            for p in probes:
                for f in p.run(client, ep):
                    self.add(bucket, {
                        # "type" rapor/dedup/kanıt politikasının ortak anahtarı; yoksa
                        # bulgu raporda "None" başlıkla çıkıyordu (O7b).
                        "type": f"GraphQL {f.issue}" if not f.issue.startswith("GraphQL") else f.issue,
                        "url": f.endpoint,
                        "endpoint": f.endpoint,
                        "issue": f.issue,
                        "severity": f.severity,
                        "details": f.body_hint or f.issue,
                        "payload": f.payload,
                        "latency_s": round(f.latency, 3) if f.latency else None,
                    })
                    vulns += 1

        # Extended attack probers — DoS, mutations, CSRF, auth bypass, persisted query bypass
        extended_probers = [
            GraphQLBatchDoSProber(session=self.session, results=self.results),
            GraphQLMutationProber(session=self.session, results=self.results),
            GraphQLCSRFProber(session=self.session, results=self.results),
            GraphQLAuthBypassProber(session=self.session, results=self.results),
            GraphQLPersistedQueryBypassProber(session=self.session, results=self.results),
        ]
        for prober in extended_probers:
            prober.run(url, endpoints=endpoints)
            # Merge counts from extended probers into vulns total
            bucket_results = self.results.get(prober.name, [])
            vulns += len(bucket_results)

        self.set_summary(bucket, vulns)
        return self.results

    def _discover_endpoints(self, base: str) -> List[str]:
        found = []
        if "graphql" in base or "gql" in base:
            return [base] if self._speaks_graphql_at(base) else []

        # [WS3] Enhanced Probing: GET & POST
        common_paths = [
            "/graphql", "/api/graphql", "/v1/graphql", "/graphql/console", "/graphiql",
            "/v1/api/graphql", "/api/v1/graphql", "/gql"
        ]
        
        for p in common_paths:
            target = base.rstrip("/") + p
            try:
                # 1. GET with introspection query
                r = self.session.get(target, params={"query": "{__typename}"}, timeout=5)
                if r.status_code == 200 and _is_graphql_response(r.text):
                    found.append(target)
                    continue

                # 2. POST with empty query or typename
                r_post = self.session.post(target, json={"query": "{__typename}"}, timeout=5)
                if r_post.status_code in (200, 400) and _is_graphql_response(r_post.text):
                    found.append(target)
            except Exception as exc:
                logger.debug(f"[GraphQL] Endpoint discovery request failed for {target}: {exc!r}")
        return list(set(found))

    def _speaks_graphql_at(self, url: str) -> bool:
        """Adında graphql/gql geçen URL de GraphQL yanıtı vermeli (SPA kabuğu değil)."""
        try:
            r = self.session.post(url, json={"query": "{__typename}"}, timeout=5)
            if r.status_code in (200, 400) and _is_graphql_response(r.text):
                return True
            g = self.session.get(url, params={"query": "{__typename}"}, timeout=5)
            return g.status_code == 200 and _is_graphql_response(g.text)
        except Exception as exc:
            logger.debug(f"[GraphQL] endpoint check failed for {url}: {exc!r}")
            return False


def run(target: str, session=None, results: dict = None, debug: bool = False, **kwargs):
    scanner = GraphQLScanner(session=session, results=results or {}, debug=debug)
    return scanner.run(target, **kwargs)


# ===========================================================================
# Saldırı-probe ADAPTÖRLERİ (core.phases._runner_graphql için)
# ---------------------------------------------------------------------------
# 'GraphQL Saldırı Seti' fazı eskiden ayrı bir `graphql_attacks` modülü arıyordu;
# o modül hiç var olmadığı için faz her zaman standart tarayıcıya düşüyor ve
# "Attack module missing" notu basıyordu. Saldırı yetenekleri ZATEN bu dosyada
# (Persisted/Batch-Alias/AuthBypass prober'ları) mevcut — bu adaptörler runner'ın
# beklediği {severity, endpoint, issue, payload, body_hint, extra} sözlük biçimine
# çevirir. Böylece ayrı dosya açmadan faz gerçekten saldırı probe'ları çalıştırır.
# ===========================================================================

def _finding_to_dict(f: "Finding") -> Dict[str, Any]:
    return {
        "severity": getattr(f, "severity", "Informational"),
        "endpoint": getattr(f, "endpoint", None),
        "issue": getattr(f, "issue", None),
        "payload": getattr(f, "payload", None),
        "body_hint": getattr(f, "body_hint", None),
        "extra": {"code": getattr(f, "code", None), "latency": getattr(f, "latency", None)},
    }


def _findings_from_results(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """BaseScanner prober'larının ürettiği {type,severity,url,evidence,...} kayıtlarını
    runner'ın beklediği finding-dict biçimine çevir."""
    out: List[Dict[str, Any]] = []
    _known = ("severity", "url", "endpoint", "type", "issue", "payload", "evidence", "details")
    for items in (results or {}).values():
        if not isinstance(items, list):
            continue
        for d in items:
            if not isinstance(d, dict):
                continue
            out.append({
                "severity": d.get("severity", "Informational"),
                "endpoint": d.get("url") or d.get("endpoint"),
                "issue": d.get("type") or d.get("issue"),
                "payload": d.get("payload"),
                "body_hint": d.get("evidence") or d.get("details"),
                "extra": {k: v for k, v in d.items() if k not in _known},
            })
    return out


def probe_persisted_query_bypass(client: "GraphQLClient", url: str, **_) -> List[Dict[str, Any]]:
    """APQ / legacy persisted-query bypass — GraphQLPersistedQueryBypassProber sarmalı."""
    results: Dict[str, Any] = {}
    GraphQLPersistedQueryBypassProber(session=client.session, results=results).run(url, endpoints=[url])
    return _findings_from_results(results)


def probe_batch_alias_storm(client: "GraphQLClient", url: str, **_) -> List[Dict[str, Any]]:
    """Batch amplification + alias-bomb DoS — GraphQLBatchDoSProber sarmalı."""
    results: Dict[str, Any] = {}
    GraphQLBatchDoSProber(session=client.session, results=results).run(url, endpoints=[url])
    return _findings_from_results(results)


def probe_introspection_bypass(client: "GraphQLClient", url: str, **_) -> List[Dict[str, Any]]:
    """Introspection erişimi + auth'suz introspection/no-auth veri erişimi."""
    out: List[Dict[str, Any]] = []
    try:
        for f in IntrospectionProbe().run(client, url):
            out.append(_finding_to_dict(f))
    except Exception as exc:
        logger.debug(f"[GraphQL] introspection probe failed for {url}: {exc!r}")
    results: Dict[str, Any] = {}
    GraphQLAuthBypassProber(session=client.session, results=results).run(url, endpoints=[url])
    out.extend(_findings_from_results(results))
    return out



# ===========================================================================
# MERGED FROM: websecure/core/graphql_utils.py
# GraphQL helpers: JWT utils, batching, APQ, authz diff matrix, suggestion parser
# ===========================================================================

# ---------------------------------------------------------------------------
# Basit auth yardımcıları (cookie + header snapshot/drop)
# ---------------------------------------------------------------------------

SUSPECT_COOKIE_KEYS = {"session", "sid", "auth", "jwt", "token"}


def extract_auth_snapshot(session) -> Dict[str, Any]:
    """Session üzerindeki Authorization header ve şüpheli cookie'leri yakala."""
    headers = getattr(session, "headers", {}) or {}
    auth = headers.get("Authorization")
    ck: Dict[str, str] = {}

    jar = getattr(session, "cookies", None)
    if jar is not None:
        for c in list(jar):
            name = (getattr(c, "name", "") or "").lower()
            if name in SUSPECT_COOKIE_KEYS:
                ck[getattr(c, "name", "")] = getattr(c, "value", "")

    return {"auth_header": auth, "cookies": ck}


class _DropAuth:
    """Authorization ve şüpheli cookie’leri geçici kaldıran context manager (try/finally yok)."""
    def __init__(self, session):
        self._s = session
        snap = extract_auth_snapshot(session)
        self._prev_auth = snap.get("auth_header")
        self._suspects = list((snap.get("cookies") or {}).keys())

    def __enter__(self):
        headers = getattr(self._s, "headers", None)
        if isinstance(headers, dict) and "Authorization" in headers:
            headers.pop("Authorization")
        jar = getattr(self._s, "cookies", None)
        if jar is not None:
            for name in self._suspects:
                # requests CookieJar set(name, None) temizler
                jar.set(name, None)
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        headers = getattr(self._s, "headers", None)
        if isinstance(headers, dict):
            if self._prev_auth is None:
                headers.pop("Authorization", None)
            else:
                headers["Authorization"] = self._prev_auth
        # Cookie'leri tam restore etmek genelde mümkün değil; üst katman login akışı tekrar ayarlar.
        return False  # istisnaları bastırmaz



# ---------------------------------------------------------------------------
# JWT işlevleri — parse/compose ve varyasyon üretimi
# ---------------------------------------------------------------------------


def bearer(token: str) -> str:
    return f"Bearer {token}"



# ---------------------------------------------------------------------------
# GraphQL batching ve sorgu yardımcıları
# ---------------------------------------------------------------------------

def batch_payload(operations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    GraphQL HTTP batching (array of operations).
    Örnek operasyon:
      {"query": "query A($id:ID!){node(id:$id){id}}", "variables":{"id":"123"}, "operationName":"A"}
    """
    return operations




# ---------------------------------------------------------------------------
# Authz farklarını kıyaslamak için test matrisi
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Basit diff yardımı: JSON gövdeleri/şema hash’i
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# [WS3-ANCHOR] GraphQL helpers (alias set, APQ, introspection detect)
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# APQ helpers: POST/GET payloads
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Suggestion parser consolidator (server-dependent phrasing)
# ---------------------------------------------------------------------------

_SUG_PATTERNS = [
    r'Did you mean\s+"([^"]+)"',
    r'did you mean\s+"([^"]+)"',
    r'Did you mean\s+(\[.*?\])',
    r"Unknown (?:type|argument|field).*?(?:Did you mean|did you mean)[:\s]+([A-Za-z0-9_,\s\"']+)",
    r"Suggestions?:\s*(\[.*?\])",
    r'Perhaps you meant\s+"([^"]+)"',
    r'Known argument.*?Did you mean\s+"([^"]+)"',
]


def _split_list_literal(s: str) -> List[str]:
    """JSON'a başvurmadan [a,b,'c'] benzeri listeleri kaba biçimde ayrıştır."""
    inner = s.strip()
    if not (inner.startswith("[") and inner.endswith("]")):
        return []
    inner = inner[1:-1]
    parts = [p.strip() for p in inner.split(",")]
    out: List[str] = []
    for p in parts:
        # çevreleyen tek/çift tırnakları temizle
        if (p.startswith('"') and p.endswith('"')) or (p.startswith("'") and p.endswith("'")):
            p = p[1:-1]
        p = p.strip()
        if p:
            out.append(p)
    return out


def parse_suggestions(msg: str) -> List[str]:
    raw: List[str] = []
    for pat in _SUG_PATTERNS:
        for m in re.finditer(pat, msg or "", re.IGNORECASE | re.DOTALL):
            raw.append(m.group(1))

    # normalize
    out: List[str] = []
    for s in raw:
        ss = (s or "").strip()
        if not ss:
            continue
        if ss.startswith("[") and ss.endswith("]"):
            out.extend(_split_list_literal(ss))
        else:
            out.append(ss.strip(" '\""))

    # unique preserve order
    uniq: List[str] = []
    for x in out:
        if x and x not in uniq:
            uniq.append(x)
    return uniq


__all__ = [
    # cookie/header helpers
    "extract_auth_snapshot",
    # jwt utils
    "bearer",
    # gql ops
    "batch_payload",
    # authz diff
    # schema fingerprint
    # APQ helpers
    # suggestion helpers
    "parse_suggestions",
]