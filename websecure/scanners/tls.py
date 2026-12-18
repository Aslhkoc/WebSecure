from __future__ import annotations
import logging
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from websecure.scanners.base import BaseScanner
from .infrastructure import check_ssl_certificate as _get_cert_details
from websecure.scanners.tls_probers import (  # Madde 5: bölünmüş modül
    CDNMisconfigProber,
    CertificateValidationProber,
    HSTSMissingProber,
    HTTP2HTTP3Checker,
    TLSBEASTPoodleProber,
    TLSCRIMEBREACHProber,
    TLSCompressionProber,
    TLSProtocolDowngradeProber,
    TLSROBOTProber,
    WeakCipherSuiteProber,
)

_logger = logging.getLogger(__name__)

def _create_socket(host: str, port: int, timeout: int = 5):
    return socket.create_connection((host, port), timeout=timeout)

def check_protocol_support(host: str, port: int) -> List[str]:
    """
    Checks for support of deprecated/weak protocols.
    Returns a list of weak protocols found (e.g. ['TLS 1.0', 'TLS 1.1']).
    """
    weak_protocols = []
    
    # Map friendly names to SSLContext configuration
    # Note: Modern Python/OpenSSL often completely removes SSLv2/SSLv3 support.
    # We will try to test what we can.
    
    start_tests = []
    
    # Try TLS 1.0
    if hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1"):
        start_tests.append(("TLS 1.0", ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1))
    
    # Try TLS 1.1
    if hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1_1"):
         start_tests.append(("TLS 1.1", ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1))

    for name, min_ver, max_ver in start_tests:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = min_ver
            ctx.maximum_version = max_ver
            
            with _create_socket(host, port) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    # If we handshake successfully, the protocol is supported
                    if ssock.version():
                        weak_protocols.append(name)
        except (ssl.SSLError, socket.error):
            # Handshake failed -> Protocol likely not supported or server requires SNI/Verify
            pass
        except ValueError:
            # OS/Lib might reject the version configuration
            pass

    return weak_protocols

def _is_genuinely_weak_cipher(c_name: str) -> bool:
    """NEGOTIATED cipher adı GERÇEKTEN zayıf mı?

    KRİTİK: `ssl.SSLContext.set_ciphers()` YALNIZCA TLS 1.2 ve altını kısıtlar;
    TLS 1.3 cipher suite'lerini (TLS_AES_*, TLS_CHACHA20_*) ETKİLEMEZ. Bu yüzden
    "NULL"/"aNULL" gibi zayıf cipher istesek bile, TLS 1.3 konuşan modern bir
    sunucu el sıkışmayı GÜÇLÜ bir AEAD cipher'ı (ör. TLS_AES_256_GCM_SHA384) ile
    tamamlar. Eski kod bağlantının kurulmasını "zayıf cipher destekleniyor" sanıp
    `NULL (TLS_AES_256_GCM_SHA384)` gibi SAHTE bir bulgu üretiyordu. Artık yalnız
    görüşülen cipher'ın ADI gerçekten zayıfsa rapor edilir.
    """
    n = (c_name or "").upper()
    if not n:
        return False
    # TLS 1.3 suite'lerinin tamamı güçlü AEAD — ne istersek isteyelim asla zayıf değil
    if n.startswith("TLS_AES_") or n.startswith("TLS_CHACHA20") or n.startswith("TLS_SM4"):
        return False
    _WEAK_TOKENS = (
        "RC4", "NULL", "EXPORT", "EXP-", "-DES-CBC", "DES-CBC3", "3DES",
        "ADH-", "AECDH", "ANON", "-MD5", "IDEA", "SEED", "RC2",
    )
    # "DES" tek başına 3DES'i de yakalar ama 3DES'i ayrıca listeliyoruz; salt "DES-"
    # (tekil DES, gerçekten zayıf) için ayrı kontrol — "DES-CBC" zayıf, "3DES" da zayıf.
    if "DES-CBC-" in n or n.endswith("-DES-CBC-SHA") or "-DES-CBC3-" in n:
        return True
    return any(tok in n for tok in _WEAK_TOKENS)


def check_weak_ciphers(host: str, port: int) -> List[str]:
    """
    Checks for support of weak cipher suites (RC4, NULL, DES).
    """
    weak_ciphers_found = []

    # Cipher strings to test.
    # OpenSSL cipher strings: NULL, RC4, DES, 3DES, EXPORT, ADH
    # We try to force these ciphers.

    bad_suites = [
        ("RC4", "RC4"),
        ("NULL", "NULL"),
        ("DES", "DES"),
        ("Export", "EXPORT"),
        ("Anon", "aNULL")
    ]

    for name, cipher_str in bad_suites:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers(cipher_str)
            except ssl.SSLError:
                # Local OpenSSL might not even support asking for it
                continue

            with _create_socket(host, port) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher = ssock.cipher()
                    if cipher:
                        c_name = cipher[0]
                        # Sadece GÖRÜŞÜLEN cipher gerçekten zayıfsa rapor et.
                        # TLS 1.3 sunucuları set_ciphers'a aldırmadan güçlü cipher
                        # ile el sıkışır → sahte NULL/Anon bulgusunu engelle.
                        if _is_genuinely_weak_cipher(c_name):
                            weak_ciphers_found.append(f"{name} ({c_name})")
        except (ssl.SSLError, socket.error) as _fix_e:
            _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

    return weak_ciphers_found

def scan_tls(url: str, session=None, results=None, debug: bool = False, **kwargs) -> Dict[str, Any]:
    """
    Enhanced TLS Scanner — full orchestrator.
    Performs:
    1. Standard Certificate Analysis (Validity, Dates, Issuer) via infrastructure.py
    2. Protocol Support Check (TLS 1.0, 1.1)
    3. Weak Cipher Check (RC4, NULL, etc.)
    4. Advanced TLS attacks: BEAST/POODLE, CRIME/BREACH, ROBOT, HTTP2/HTTP3, CDN misconfig
    5. Deep cipher/protocol: WeakCipher, HSTS, ProtocolDowngrade, CertValidation, Compression
    """
    if results is None:
        results = kwargs.get("results") or {}
    if session is None:
        session = kwargs.get("session")

    # 1. Base Cert Analysis — guarded: non-HTTPS hosts will fail gracefully
    try:
        base_info = _get_cert_details(url, config=kwargs.get("config"), session=session)
    except Exception as exc:
        _logger.warning(f"[TLS] Certificate analysis failed for {url}: {exc!r}")
        base_info = {}

    if not isinstance(base_info, dict):
        base_info = {}

    host = base_info.get("host")
    port = base_info.get("port", 443)

    if not host:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return {"certificate": base_info, "new_findings": []}

    # Ensure problems list exists
    if "problems" not in base_info:
        base_info["problems"] = []

    findings: List[Dict[str, Any]] = []

    # 2. Protocol Check
    try:
        weak_protos = check_protocol_support(host, port)
    except Exception as exc:
        _logger.debug(f"[TLS] Protocol check error for {host}:{port}: {exc!r}")
        weak_protos = []

    for wp in weak_protos:
        base_info["problems"].append(f"Weak Protocol: {wp}")
        findings.append({
            "type": "Weak TLS Protocol",
            "severity": "Medium",
            "url": url,
            "description": f"Server supports deprecated protocol: {wp}",
            "recommendation": "Disable TLS 1.0 and 1.1. Configure server to use TLS 1.2 or 1.3 only.",
        })

    # 3. Cipher Check
    try:
        weak_ciphers = check_weak_ciphers(host, port)
    except Exception as exc:
        _logger.debug(f"[TLS] Cipher check error for {host}:{port}: {exc!r}")
        weak_ciphers = []

    for wc in weak_ciphers:
        base_info["problems"].append(f"Weak Cipher: {wc}")
        findings.append({
            "type": "Weak Cipher Suite",
            "severity": "Medium",
            "url": url,
            "description": f"Server supports weak cipher suite: {wc}",
            "recommendation": "Disable weak ciphers (RC4, DES, NULL). Use modern AEAD suites.",
        })

    # NOT: TLS bulguları ASLA "final" kovasına yazılmaz. "final" yalnız tarama-sonu
    # konsolidasyon adımının (verify_and_score) ürettiği OTORİTER tam listedir.
    # Bir tarayıcının "final"e doğrudan yazması, rapor katmanının ("final varsa onu
    # otoriter say") küçük bir kısmi listeyi tüm bulguların yerine geçirmesine ve
    # diğer kovalardaki onlarca bulgunun (offensive/cors/dom_xss…) raporda
    # GİZLENMESİNE yol açıyordu. TLS bulguları kendi "tls_findings" kovasına gider;
    # rapor agregasyonu bu kovayı zaten okur, dedup eder.
    results.setdefault("tls_findings", []).extend(findings)

    # 4. Advanced TLS attacks (BEAST/POODLE, CRIME/BREACH, ROBOT, HTTP2/HTTP3, CDN)
    try:
        adim9 = TLSAdim9Scanner(session=session, results=results)
        adim9_results = adim9.run(url, **kwargs)
        findings.extend(adim9_results)
        results.setdefault("tls_findings", []).extend(adim9_results)
        if debug:
            _logger.debug(f"[TLS] Adim9 scanner produced {len(adim9_results)} findings")
    except Exception as exc:
        _logger.debug(f"[TLS] Adim9 scanner error: {exc!r}")

    # 5. Deep cipher/protocol checks (WeakCipher, HSTS, ProtocolDowngrade, CertValidation, Compression)
    try:
        deep = TLSDeepScanner(session=session, results=results)
        deep_results = deep.run(url, **kwargs)
        findings.extend(deep_results)
        results.setdefault("tls_findings", []).extend(deep_results)
        if debug:
            _logger.debug(f"[TLS] Deep scanner produced {len(deep_results)} findings")
    except Exception as exc:
        _logger.debug(f"[TLS] Deep scanner error: {exc!r}")

    return {
        "certificate": base_info,
        "new_findings": findings,
    }


# Plugin registry compat alias
run = scan_tls

# ============================================================================
# ADIM 9 — TLS Gelismis Siniflar
# TLSBEASTPoodleProber, TLSCRIMEBREACHProber, TLSROBOTProber,
# HTTP2HTTP3Checker, CDNMisconfigProber, TLSAdim9Scanner
# ============================================================================

_tls_logger = logging.getLogger(__name__ + ".adim9")


def _raw_socket(host: str, port: int, timeout: int = 8) -> Optional[socket.socket]:
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except Exception as _swallowed:
        _logger.debug("%s yutuldu: %r", "scanners.tls._raw_socket", _swallowed)
        return None


# ===========================================================================
# TLSAdim9Scanner — Orchestrator
# ===========================================================================
class TLSAdim9Scanner(BaseScanner):
    """
    Adim 9 TLS/Network orchestrator:
    BEASTPoodle + CRIMEBREACH + ROBOT + HTTP2HTTP3 + CDNMisconfig
    """
    name = "tls_adim9"

    def run(self, target: str, **kwargs) -> List[Dict]:
        all_results: List[Dict] = []
        probers = [
            TLSBEASTPoodleProber(session=self.session, results=self.results),
            TLSCRIMEBREACHProber(session=self.session, results=self.results),
            TLSROBOTProber(session=self.session, results=self.results),
            HTTP2HTTP3Checker(session=self.session, results=self.results),
            CDNMisconfigProber(session=self.session, results=self.results),
        ]
        for prober in probers:
            try:
                all_results.extend(prober.run(target, **kwargs))
            except Exception as exc:
                _tls_logger.warning("[TLSAdim9] %s: %s", prober.name, exc)
        return all_results


# ============================================================================
# DEEP CIPHER + PROTOCOL ATTACK CLASSES
# WeakCipherSuiteProber, HSTSMissingProber, TLSProtocolDowngradeProber,
# CertificateValidationProber, TLSCompressionProber, TLSDeepScanner
# ============================================================================

_deep_logger = logging.getLogger(__name__ + ".deep")


# ===========================================================================
# TLSDeepScanner — Orchestrator for all 5 deep cipher/protocol probers
# ===========================================================================
class TLSDeepScanner(BaseScanner):
    """
    Deep TLS attack orchestrator:
    WeakCipherSuiteProber + HSTSMissingProber + TLSProtocolDowngradeProber +
    CertificateValidationProber + TLSCompressionProber
    """
    name = "tls_deep"

    def run(self, target: str, **kwargs) -> List[Dict]:
        all_results: List[Dict] = []
        probers = [
            WeakCipherSuiteProber(session=self.session, results=self.results),
            HSTSMissingProber(session=self.session, results=self.results),
            TLSProtocolDowngradeProber(session=self.session, results=self.results),
            CertificateValidationProber(session=self.session, results=self.results),
            TLSCompressionProber(session=self.session, results=self.results),
        ]
        for prober in probers:
            try:
                all_results.extend(prober.run(target, **kwargs))
            except Exception as exc:
                _deep_logger.warning("[TLSDeep] %s failed: %s", prober.name, exc)

        # sslyze entegrasyonu — kuruluysa derin analiz yap
        try:
            sslyze_results = _run_sslyze(target)
            all_results.extend(sslyze_results)
        except Exception as exc:
            _deep_logger.debug("[TLSDeep] sslyze skipped: %s", exc)

        return all_results


# ===========================================================================
# SSlyze entegrasyon fonksiyonu — Heartbleed, ROBOT, OCSP, cipher enum
# ===========================================================================

def _run_sslyze(target: str) -> List[Dict]:
    """
    sslyze ile tam TLS analizi:
    - Heartbleed, ROBOT, OpenSSL CCS Injection
    - Session renegotiation
    - OCSP stapling
    - Certificate bilgileri (issuer, expiry, SAN)
    - Zayıf cipher suite enumeration
    """
    try:
        from sslyze import (
            Scanner, ServerNetworkLocation, ServerScanRequest,
            ScanCommand,
        )
        from sslyze.errors import ServerRejectedTlsHandshake, ConnectionToServerFailed
    except ImportError:
        # sslyze is an optional 'tls' extra (not bundled in the frozen exe / CI).
        # Without it, the deep TLS scan (Heartbleed/ROBOT/CCS/cipher-enum) is
        # disabled — surface that instead of silently returning nothing.
        _tls_logger.info(
            "[tls] sslyze not installed — deep TLS analysis (cipher enum, "
            "Heartbleed/ROBOT/CCS) skipped. Install the 'tls' extra to enable it."
        )
        return []

    parsed = urlparse(target)
    host = parsed.hostname or target
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port == 80:
        return []  # HTTP — TLS analizi gerekmez

    findings: List[Dict] = []

    try:
        location = ServerNetworkLocation(hostname=host, port=port)
        request = ServerScanRequest(
            server_location=location,
            scan_commands={
                ScanCommand.HEARTBLEED,
                ScanCommand.ROBOT,
                ScanCommand.OPENSSL_CCS_INJECTION,
                ScanCommand.SESSION_RENEGOTIATION,
                ScanCommand.CERTIFICATE_INFO,
                ScanCommand.TLS_1_0_CIPHER_SUITES,
                ScanCommand.TLS_1_1_CIPHER_SUITES,
            },
        )
        scanner = Scanner()
        scanner.queue_scans([request])

        for result in scanner.get_results():
            if result.scan_result is None:
                continue
            r = result.scan_result

            # Heartbleed
            try:
                hb = r.heartbleed
                if hb and hb.is_vulnerable_to_heartbleed:
                    findings.append({
                        "vuln_type": "Heartbleed (CVE-2014-0160)",
                        "url": f"https://{host}:{port}",
                        "severity": "Critical",
                        "description": (
                            "Server is vulnerable to Heartbleed! An attacker can read "
                            "64KB of server memory per request, leaking private keys, "
                            "session tokens, and plaintext data."
                        ),
                        "evidence": {"host": host, "port": port, "detection": "sslyze"},
                        "cvss": 9.8,
                    })
            except Exception as _fix_e:
                _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

            # ROBOT
            try:
                robot = r.robot
                if robot and "VULNERABLE" in str(robot.robot_result).upper():
                    findings.append({
                        "vuln_type": "ROBOT Attack — RSA Padding Oracle",
                        "url": f"https://{host}:{port}",
                        "severity": "High",
                        "description": (
                            "Server is vulnerable to ROBOT (Return Of Bleichenbacher's "
                            "Oracle Threat). Attacker can decrypt RSA ciphertext or "
                            "forge RSA signatures."
                        ),
                        "evidence": {"robot_result": str(robot.robot_result), "detection": "sslyze"},
                        "cvss": 7.5,
                    })
            except Exception as _fix_e:
                _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

            # OpenSSL CCS Injection
            try:
                ccs = r.openssl_ccs_injection
                if ccs and ccs.is_vulnerable_to_ccs_injection:
                    findings.append({
                        "vuln_type": "OpenSSL CCS Injection (CVE-2014-0224)",
                        "url": f"https://{host}:{port}",
                        "severity": "High",
                        "description": (
                            "Server is vulnerable to OpenSSL CCS Injection. "
                            "A MitM attacker can decrypt and modify encrypted traffic."
                        ),
                        "evidence": {"host": host, "detection": "sslyze"},
                        "cvss": 7.4,
                    })
            except Exception as _fix_e:
                _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

            # Session Renegotiation
            try:
                renego = r.session_renegotiation
                if renego:
                    if not renego.supports_secure_renegotiation:
                        findings.append({
                            "vuln_type": "Insecure TLS Renegotiation",
                            "url": f"https://{host}:{port}",
                            "severity": "Medium",
                            "description": (
                                "Server does not support secure TLS renegotiation (RFC 5746). "
                                "Vulnerable to renegotiation injection attacks."
                            ),
                            "evidence": {"host": host, "detection": "sslyze"},
                        })
                    if renego.is_vulnerable_to_client_renegotiation_dos:
                        findings.append({
                            "vuln_type": "Client-Initiated Renegotiation DoS",
                            "url": f"https://{host}:{port}",
                            "severity": "Medium",
                            "description": (
                                "Server allows unlimited client-initiated renegotiation. "
                                "Can be abused for CPU-exhaustion DoS."
                            ),
                            "evidence": {"host": host, "detection": "sslyze"},
                        })
            except Exception as _fix_e:
                _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

            # Certificate Info
            try:
                cert_info = r.certificate_info
                if cert_info and cert_info.certificate_deployments:
                    dep = cert_info.certificate_deployments[0]
                    leaf = dep.received_certificate_chain[0]
                    import datetime as _dt2
                    expiry = leaf.not_valid_after_utc if hasattr(leaf, "not_valid_after_utc") else leaf.not_valid_after
                    now = _dt2.datetime.now(_dt2.timezone.utc)
                    days_left = (expiry.replace(tzinfo=_dt2.timezone.utc) - now).days if expiry.tzinfo is None else (expiry - now).days
                    if days_left < 0:
                        findings.append({
                            "vuln_type": "Expired SSL Certificate",
                            "url": f"https://{host}:{port}",
                            "severity": "Critical",
                            "description": f"SSL certificate expired {abs(days_left)} day(s) ago.",
                            "evidence": {"days_left": days_left, "detection": "sslyze"},
                        })
                    elif days_left < 30:
                        findings.append({
                            "vuln_type": "SSL Certificate Expiring Soon",
                            "url": f"https://{host}:{port}",
                            "severity": "High",
                            "description": f"SSL certificate expires in {days_left} day(s).",
                            "evidence": {"days_left": days_left, "detection": "sslyze"},
                        })
                    if not dep.leaf_certificate_subject_matches_hostname:
                        findings.append({
                            "vuln_type": "SSL Certificate Hostname Mismatch",
                            "url": f"https://{host}:{port}",
                            "severity": "High",
                            "description": f"Certificate subject does not match hostname '{host}'.",
                            "evidence": {"host": host, "detection": "sslyze"},
                        })
            except Exception as _fix_e:
                _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

            # Weak cipher suites (TLS 1.0 / 1.1 accepted ciphers)
            for suite_result in [getattr(r, "tls_1_0_cipher_suites", None),
                                  getattr(r, "tls_1_1_cipher_suites", None)]:
                try:
                    if suite_result and suite_result.accepted_cipher_suites:
                        proto = "TLS 1.0" if "tls_1_0" in str(suite_result) else "TLS 1.1"
                        names = [c.cipher_suite.name for c in suite_result.accepted_cipher_suites[:5]]
                        findings.append({
                            "vuln_type": f"Deprecated Protocol Accepted — {proto}",
                            "url": f"https://{host}:{port}",
                            "severity": "Medium",
                            "description": f"Server accepts {proto} connections. Accepted ciphers: {names}",
                            "evidence": {"protocol": proto, "ciphers": names, "detection": "sslyze"},
                        })
                except Exception as _fix_e:
                    _logger.debug(f"[scanners.tls] {type(_fix_e).__name__}: {_fix_e!r}")

    except (ConnectionToServerFailed, ServerRejectedTlsHandshake, Exception) as exc:
        _deep_logger.debug("[sslyze] scan failed for %s: %s", host, exc)

    return findings
