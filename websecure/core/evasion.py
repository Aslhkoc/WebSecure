"""
websecure.core.evasion
-----------------------
Advanced WAF evasion engine.

Provides self-contained primitives that are used by:
  - WAFBypassAdapter.send()   (waf_bypass.py)
  - BypassStrategyEngine      (waf_bypass.py)
  - Individual scanners       (request_smuggling, crlf_injection, …)

Components
----------
  ChunkedBodyBuilder    — variable-chunk-size body encoding for chunk-boundary
                          payload splitting
  OverlongUTF8Encoder   — generates non-canonical (overlong) UTF-8 byte sequences
                          that legacy parsers accept but WAFs miss
  CRLFInjector          — CRLF injection payload library for header/response
                          splitting tests
  EncodingChain         — multi-technique encoding combinations (url+html, double-url, …)
  PathMutator           — URL path obfuscation (double-slash, dot-segment, semicolon …)
  ParamFragmentor       — HTTP parameter fragmentation to split payloads across keys
  JSONUnicodeEscaper    — unicode-escape JSON string values to bypass keyword signatures
  HTTP2EvasionHelper    — pseudo-header reordering and header-case tricks for HTTP/2
  UnicodeConfuser       — Unicode tag-block encoding (ssti)
  MimeTypeConfuser      — multipart boundary confusion for upload bypass (file_upload)

All classes are stateless (or cheaply re-created); module-level singletons provide
a convenient call-through API.
"""
from __future__ import annotations

import logging
import io
import random
import re
import urllib.parse as _up
from typing import Dict, List, Optional, Tuple

_logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# ChunkedBodyBuilder
# -----------------------------------------------------------------------------

class ChunkedBodyBuilder:
    """
    Build a valid chunked-transfer-encoded body from a payload.

    WAF evasion value
    -----------------
    • Splits payload across arbitrary chunk boundaries — WAFs that only inspect
      the first chunk will miss signatures spanning two chunks.
    • Variable chunk sizes defeat static pattern-matching rules.
    • Optional chunk-extensions (;k=v) confuse some WAF parsers that fail to
      skip the extension field.
    """

    def build(
        self,
        payload: bytes | str,
        *,
        min_chunk: int = 1,
        max_chunk: int = 8,
        add_extensions: bool = False,
    ) -> bytes:
        """
        Encode *payload* as an RFC 7230 chunked body.

        Returns the complete wire-format chunked body ending with ``0\\r\\n\\r\\n``.

        Args:
            payload:        Bytes or str to encode.
            min_chunk:      Minimum random chunk size (bytes).
            max_chunk:      Maximum random chunk size (bytes).
            add_extensions: Append random chunk-extensions to each size line.
        """
        if isinstance(payload, str):
            payload = payload.encode("utf-8", errors="replace")

        # P7 fix: random.randint(a, b) raises ValueError when a > b.
        # waf_bypass.py reads _chunk_min/_chunk_max from session attrs — a mis-
        # configured session with min > max would crash here. Swap if inverted.
        if min_chunk > max_chunk:
            min_chunk, max_chunk = max_chunk, min_chunk

        out = io.BytesIO()
        offset = 0
        while offset < len(payload):
            size  = random.randint(min_chunk, max_chunk)
            chunk = payload[offset : offset + size]
            offset += size

            size_hex = format(len(chunk), "x")
            if add_extensions:
                ext  = f";x{random.randint(0, 0xFFFF):04x}={random.randint(0, 0xFFFF):04x}"
                line = (size_hex + ext + "\r\n").encode()
            else:
                line = (size_hex + "\r\n").encode()

            out.write(line)
            out.write(chunk)
            out.write(b"\r\n")

        out.write(b"0\r\n\r\n")
        return out.getvalue()


# -----------------------------------------------------------------------------
# OverlongUTF8Encoder
# -----------------------------------------------------------------------------

class OverlongUTF8Encoder:
    """
    Generate non-canonical (overlong) UTF-8 byte sequences.

    RFC 3629 §3 forbids overlong encodings, but many legacy parsers accept them.
    WAFs that rely on exact byte patterns will miss overlongly-encoded payloads.

    Encoding examples for ASCII 'a' (U+0061 = 0x61):
        Normal  1-byte : 0x61
        Overlong 2-byte: 0xC1 0xA1
        Overlong 3-byte: 0xE0 0x81 0xA1
    """

    def encode_char_2byte(self, codepoint: int) -> bytes:
        """2-byte overlong for any code point < 0x80."""
        b1 = 0xC0 | ((codepoint >> 6) & 0x1F)
        b2 = 0x80 | (codepoint & 0x3F)
        return bytes([b1, b2])


    def url_encode_overlong(self, text: str) -> str:
        """
        Return a percent-encoded overlong UTF-8 representation.

        Example: '/' (0x2F) -> ``%C0%AF``  (Cloudflare/old IIS bypass)
        """
        result = []
        for ch in text:
            cp = ord(ch)
            if cp < 0x80:
                ob = self.encode_char_2byte(cp)
                result.append("".join(f"%{b:02X}" for b in ob))
            else:
                result.append(_up.quote(ch, safe=""))
        return "".join(result)

    def partial_encode(self, text: str, chars: str = "/<>\"'()") -> str:
        """
        Overlong-encode only the characters in *chars*; leave the rest normal.
        Useful for partial obfuscation that still looks like a valid URL.
        """
        result = []
        for ch in text:
            if ch in chars and ord(ch) < 0x80:
                ob = self.encode_char_2byte(ord(ch))
                result.append("".join(f"%{b:02X}" for b in ob))
            else:
                result.append(ch)
        return "".join(result)


# -----------------------------------------------------------------------------
# CRLFInjector
# -----------------------------------------------------------------------------

class CRLFInjector:
    """
    Generate CRLF injection payload variants.

    Covers URL-encoded, double-encoded, unicode-encoded, Nginx-specific,
    and combined sequences — suitable for both automated injection and
    manual confirmation.

    Attack targets:
      • URL parameter values  (Location redirect injection)
      • HTTP response headers (Set-Cookie, custom header injection)
      • HTTP response body    (response splitting / XSS via header injection)
    """

    # Ordered from most likely to succeed to most exotic
    CRLF_SEQS: List[str] = [
        "%0d%0a",           # Standard URL-encoded CRLF
        "%0a",              # LF only (accepted by many servers)
        "%0d",              # CR only
        "%0a%0d",           # Reversed order
        "%0d%0a%09",        # CRLF + TAB (header folding trick)
        "%23%0d%0a",        # # + CRLF (fragment-based)
        "%E5%98%8A%E5%98%8D",  # Unicode fullwidth CRLF (U+560A U+560D)
        "%C0%8A",           # Overlong LF (Nginx/old Apache)
        "%C0%8D",           # Overlong CR
        "%250d%250a",       # Double-URL-encoded
        "%2F%2F%0d%0a",     # // + CRLF
        "%3F%0d%0a",        # ? + CRLF
        "\\r\\n",           # Escaped literal (template injection contexts)
        "\r\n",             # Literal (raw socket / template contexts)
    ]



# -----------------------------------------------------------------------------
# EncodingChain
# -----------------------------------------------------------------------------

class EncodingChain:
    """
    Multi-technique encoding pipeline.

    Chains multiple passes to create layered payloads that confuse WAFs
    parsing at one encoding layer while backends decode all layers.

    Example::

        EncodingChain().apply("a", ["html_entity", "url"])
        # "a" -> "&#97;" -> "%26%2397%3B"   (every char is encoded at each layer)
    """

    _TECHNIQUES = frozenset([
        "url", "double_url", "html_entity", "html_hex",
        "unicode_escape", "json_unicode", "hex", "base64",
        "overlong_utf8_url", "case_random",
    ])

    def apply(self, payload: str, techniques: List[str]) -> str:
        """Apply *techniques* in sequence to *payload*."""
        result = payload
        for tech in techniques:
            result = self._apply_one(result, tech)
        return result

    def _apply_one(self, s: str, tech: str) -> str:
        if tech == "url":
            return _up.quote(s, safe="")
        if tech == "double_url":
            return _up.quote(_up.quote(s, safe=""), safe="")
        if tech == "html_entity":
            return "".join(f"&#{ord(c)};" for c in s)
        if tech == "html_hex":
            return "".join(f"&#x{ord(c):x};" for c in s)
        if tech == "unicode_escape":
            return "".join(f"\\u{ord(c):04x}" for c in s)
        if tech == "json_unicode":
            return "".join(f"\\u{ord(c):04x}" if ord(c) < 128 else c for c in s)
        if tech == "hex":
            return s.encode("utf-8").hex()
        if tech == "base64":
            import base64 as _b64
            return _b64.b64encode(s.encode("utf-8")).decode("ascii")
        if tech == "overlong_utf8_url":
            return OverlongUTF8Encoder().url_encode_overlong(s)
        if tech == "case_random":
            return "".join(c.upper() if random.random() > 0.5 else c.lower() for c in s)
        return s  # unknown technique -> pass through

    def generate_variants(self, payload: str, depth: int = 2) -> List[str]:
        """
        Generate unique encoding variants up to *depth* encoding layers.
        Returns deduplicated list sorted by length.
        """
        single = [
            "url", "double_url", "html_entity", "html_hex",
            "unicode_escape", "overlong_utf8_url",
        ]
        variants: set[str] = set()

        for t in single:
            try:
                variants.add(self.apply(payload, [t]))
            except Exception as exc:
                _logger.debug(f"[core.evasion] {type(exc).__name__}: {exc!r}")

        if depth >= 2:
            for t1 in single:
                for t2 in single:
                    if t1 != t2:
                        try:
                            variants.add(self.apply(payload, [t1, t2]))
                        except Exception as exc:
                            _logger.debug(f"[core.evasion] {type(exc).__name__}: {exc!r}")

        return sorted(variants, key=len)


# -----------------------------------------------------------------------------
# PathMutator
# -----------------------------------------------------------------------------

class PathMutator:
    """
    URL path obfuscation.

    Generates structural variants that normalize to the same resource
    on the backend while confusing WAF path-normalization rules.
    """

    def mutate(self, path: str) -> List[str]:
        """Return a deduplicated list of obfuscated path variants."""
        variants: List[str] = [path]

        # Double-slash prefix
        variants.append("//" + path.lstrip("/"))

        # Dot-segment insertion (/./ normalizes to /)
        segs   = path.lstrip("/").split("/")
        dotted = "/".join(f"./{s}" if s else s for s in segs)
        variants.append("/" + dotted)

        # Current-dir prefix
        variants.append("/." + path)

        # Semicolon path parameter
        variants.append(path.rstrip("/") + ";websec=1")

        # Null-byte before extension
        last = path.split("/")[-1]
        if "." in last:
            # P7 fix: path.replace(".", "%00.", 1) replaced the first "." in the
            # entire path string, not the extension dot in the last segment.
            # For /api.v2/upload.php it produced /api%00.v2/upload.php instead of
            # /api.v2/upload%00.php. Use rfind to target the last dot in the path.
            last_dot = path.rfind(".")
            variants.append(path[:last_dot] + "%00" + path[last_dot:])

        # Partial slash URL-encoding (%2F)
        slash_count = path.count("/")
        if slash_count > 1:
            variants.append(path.replace("/", "%2F", slash_count - 1))

        # Mixed case
        variants.append(
            "".join(c.upper() if i % 2 == 0 and c.isalpha() else c for i, c in enumerate(path))
        )

        # Tab in path (some WAFs skip; servers normalize)
        variants.append(path.replace("/", "/%09", 1))

        # Trailing-dot segment (Windows IIS normalizes /admin. -> /admin)
        variants.append(path.rstrip("/") + ".")

        # Unicode fullwidth slash
        variants.append(path.replace("/", "\uff0f"))

        return list(dict.fromkeys(variants))  # deduplicate, preserve order


# -----------------------------------------------------------------------------
# ParamFragmentor
# -----------------------------------------------------------------------------

class ParamFragmentor:
    """
    HTTP parameter fragmentation.

    Some WAF parsers inspect only the *first* occurrence of a parameter while
    backend frameworks concatenate (or keep last) duplicates.  Splitting a
    payload across multiple occurrences of the same key confuses signature
    matching.

    Example::

        fragment("cmd", "SELECT+*+FROM+users", n=2)
        -> [("cmd", "SELECT+*"), ("cmd", "+FROM+users")]
    """

    def fragment(self, name: str, payload: str, n: int = 2) -> List[Tuple[str, str]]:
        """Split *payload* into *n* equal parts, each with the same *name* key."""
        # P7 fix: n <= 0 caused ZeroDivisionError in len(payload) // n.
        n = max(1, n)
        size   = max(1, len(payload) // n)
        parts: List[Tuple[str, str]] = []
        for i in range(0, len(payload), size):
            parts.append((name, payload[i : i + size]))
        return parts


# -----------------------------------------------------------------------------
# JSONUnicodeEscaper
# -----------------------------------------------------------------------------

class JSONUnicodeEscaper:
    """
    Escape JSON string values using ``\\uXXXX`` sequences.

    WAFs that perform keyword matching on raw JSON bodies will miss
    ``"\\u0073elect"`` (= ``"select"``), while virtually all JSON parsers
    decode it correctly.
    """

    def escape_value(self, value: str, *, partial: bool = False) -> str:
        """
        Escape ASCII characters in *value* as JSON unicode escapes.

        partial=True escapes every other character (less conspicuous).
        """
        result = []
        for i, ch in enumerate(value):
            if ord(ch) < 128 and (not partial or i % 2 == 0):
                result.append(f"\\u{ord(ch):04x}")
            else:
                result.append(ch)
        return "".join(result)

    def escape_json(self, payload: str, *, partial: bool = False) -> str:
        """
        Given a raw JSON string, unicode-escape the contents of all string values.

        Only string *values* are escaped (not keys) to keep structure valid.
        """
        def _replacer(m: re.Match) -> str:
            inner   = m.group(1)
            escaped = self.escape_value(inner, partial=partial)
            return f'"{escaped}"'

        # Match JSON string values (simple heuristic — does not handle escaped quotes)
        return re.sub(r'"([^"\\]*(?:\\.[^"\\]*)*)"', _replacer, payload)


# -----------------------------------------------------------------------------
# HTTP/2 Evasion Helper
# -----------------------------------------------------------------------------

class HTTP2EvasionHelper:
    """
    HTTP/2 pseudo-header and header-name evasion techniques.

    HTTP/2 WAFs parse pseudo-headers (:method, :path, :scheme, :authority)
    and the header name format (case-folded).  Reordering pseudo-headers or
    injecting unusual header-name casing can bypass pattern rules.

    Note: Actual HTTP/2 frame manipulation requires a low-level HTTP/2
    client (httpx with http2=True, or curl_cffi).  This helper produces
    the configuration dicts / header-name variants needed by those clients.
    """

    # Standard pseudo-header order per HTTP/2 spec
    _STANDARD_ORDER = [":method", ":path", ":scheme", ":authority"]


    def random_pseudo_order(self) -> List[str]:
        """Return a random pseudo-header order."""
        order = list(self._STANDARD_ORDER)
        random.shuffle(order)
        return order


    def build_http2_headers(
        self,
        method: str,
        path: str,
        authority: str,
        extra: Optional[Dict[str, str]] = None,
        *,
        randomize_order: bool = True,
    ) -> List[Tuple[str, str]]:
        """
        Build an ordered list of (header-name, value) tuples for HTTP/2.

        The pseudo-headers are placed first in either standard or random order,
        followed by regular headers.  This list format is suitable for
        low-level HTTP/2 clients that accept explicit header sequences.
        """
        pseudo = {
            ":method":    method.upper(),
            ":path":      path,
            ":scheme":    "https",
            ":authority": authority,
        }
        order = (
            self.random_pseudo_order()
            if randomize_order
            else self._STANDARD_ORDER
        )
        result: List[Tuple[str, str]] = [(h, pseudo[h]) for h in order]

        if extra:
            for k, v in extra.items():
                result.append((k.lower(), v))

        return result


# -----------------------------------------------------------------------------
# UnicodeConfuser
# -----------------------------------------------------------------------------

class UnicodeConfuser:
    """
    Unicode tag block encoding (U+E0000) — renderer'larda görünmez, bazı WAF/filtreler
    metin olarak görmez. (Homoglyph/confusable mutasyonları: payload_engine
    AdaptiveMutationEngine; fullwidth: core.mutator.to_fullwidth.)
    """

    def tag_block_encode(self, text: str) -> str:
        """Encode text using Unicode tag characters (U+E0000 block) — invisible to renderers."""
        return "".join(chr(0xE0000 + ord(c)) for c in text)


# -----------------------------------------------------------------------------
# MimeTypeConfuser
# -----------------------------------------------------------------------------

class MimeTypeConfuser:
    """
    Dosya yükleme WAF atlatması: multipart boundary karışıklığı.
    (MIME/uzantı varyantları ve polyglot dosyalar scanners/file_upload'da.)
    """

    def multipart_boundary_variants(self, boundary: str = "WebSecureBoundary") -> List[Tuple[str, str]]:
        """WAF multipart ayrıştırıcısını şaşırtan ``(header_param, body_boundary)`` çiftleri.

        ``header_param`` Content-Type'a ``multipart/form-data; <header_param>`` olarak
        yazılır; gövde ``body_boundary`` ile bölünür. Sunucu (RFC 2046 ayrıştırıcıları)
        parametreyi normalize edip gövdeyi doğru okur; literal okuyan WAF ise ayraçları
        bulamaz ve dosya alanını denetleyemez:

        * tırnaklı değer (RFC-geçerli; WAF tırnağı ayracın parçası sanır)
        * sondaki boşluk (ayrıştırıcılar kırpar)
        * çift ``boundary=`` parametresi (WAF ilkini, çoğu sunucu sonuncuyu alır)
        * parametre adı büyük harf (ad case-insensitive)
        """
        decoy = boundary + "Decoy"
        return [
            (f'boundary="{boundary}"', boundary),
            (f"boundary={boundary} ", boundary),
            (f"boundary={decoy}; boundary={boundary}", boundary),
            (f"BOUNDARY={boundary}", boundary),
        ]


# -----------------------------------------------------------------------------
# Module-level singletons + convenience functions
# -----------------------------------------------------------------------------

_chain      = EncodingChain()
_path_m     = PathMutator()



def encode_chain(payload: str, techniques: List[str]) -> str:
    """Apply encoding *techniques* in sequence to *payload*."""
    return _chain.apply(payload, techniques)


def encoding_variants(payload: str, depth: int = 2) -> List[str]:
    """Generate unique encoding variants up to *depth* layers."""
    return _chain.generate_variants(payload, depth)


def path_variants(path: str) -> List[str]:
    """Return structural obfuscation variants of *path*."""
    return _path_m.mutate(path)




