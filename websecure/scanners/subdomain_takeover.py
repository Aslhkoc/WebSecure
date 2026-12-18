"""
websecure.scanners.subdomain_takeover
---------------------------------------
Subdomain Takeover tespiti.

Adim 9 - Siniflar:
  SubdomainTakeoverScanner(BaseScanner) -- orchestrator
  CNAMEDanglingChecker                  -- dangling CNAME -> bulut servis kontrol
  _CLOUD_FINGERPRINTS                   -- can-i-take-over-xyz imzalari (vulnerable+edge)
Kanit turleri: servis "sahipsiz" hata sayfasi | NXDOMAIN-tabanli servis (Azure ...)
| CNAME hedefinin KAYIT EDILEBILIR alani hic yok (suresi dolmus alan adi).
"""
from __future__ import annotations

import logging
import re
import socket
import subprocess
import urllib.parse
from typing import Dict, List, Optional, Set, Tuple

from websecure.scanners.base import BaseScanner
from websecure.core.utils.net import (doh_nxdomain, doh_records, is_public_dns_name,
                                      tor_dns_active)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Cloud service takeover fingerprints
# ---------------------------------------------------------------------------
# Kaynak: EdOverflow/can-i-take-over-xyz (fingerprints.json, 2026-12-17). Yalnız
# "Vulnerable" (status=vulnerable) ve "Edge case" (status=edge) servisler; listede
# "Not vulnerable" olanlar (CloudFront, Fastly, Firebase, Fly.io, Freshdesk, HubSpot,
# Kinsta, Squarespace, WP Engine, Zendesk, Akamai, ...) ÇIKARILDI — bunlar artık
# sahiplenilemez, imzaları canlı hizmette de görünüp sahte Critical üretiyordu.
#   nxdomain=True → kanıt yalnız CNAME hedefinin NXDOMAIN olması (hata sayfası yok).
#   http_status   → kanıt belirli HTTP durumu (Helprace 301, LaunchRock 500) + NXDOMAIN değil.
#   edge          → sahiplenme koşullu: hata sayfası ŞART (yalnız NXDOMAIN yetmez), High.
def _fp(*texts: str) -> "re.Pattern[str]":
    """Kaynaktaki birebir metin(ler) → kesme işareti/HTML varlığı farkına dayanıklı regex."""
    alts = []
    for t in texts:
        e = re.escape(t)
        alts.append(e.replace("'", "(?:'|’|&#39;|&rsquo;)").replace("’", "(?:'|’|&#39;|&rsquo;)"))
    return re.compile("|".join(alts), re.I)


_CLOUD_FINGERPRINTS: List[Dict] = [
    # --- Vulnerable -----------------------------------------------------------
    {"service": "AWS Elastic Beanstalk", "cname_pattern": r"elasticbeanstalk\.com$", "nxdomain": True},
    {"service": "AWS S3", "cname_pattern": r"s3[.-]([a-z0-9-]+\.)?amazonaws\.com$|s3-website",
     "error_pattern": _fp("The specified bucket does not exist", "NoSuchBucket")},
    {"service": "Agile CRM", "cname_pattern": r"agilecrm\.com$",
     "error_pattern": _fp("Sorry, this page is no longer available.")},
    {"service": "Airee.ru", "cname_pattern": r"airee\.ru$",
     "error_pattern": _fp("Ошибка 402. Сервис Айри.рф не оплачен")},
    {"service": "Anima", "cname_pattern": r"animaapp\.io$",
     "error_pattern": _fp("The page you were looking for does not exist.")},
    {"service": "Bitbucket", "cname_pattern": r"bitbucket\.io$",
     "error_pattern": _fp("Repository not found")},
    {"service": "Campaign Monitor", "cname_pattern": r"createsend\.com$",
     "error_pattern": _fp("Trying to access your account?")},
    {"service": "Canny", "cname_pattern": r"canny\.io$",
     "error_pattern": _fp("There is no such company. Did you enter the right URL?",
                          "Company Not Found")},
    {"service": "Cargo Collective", "cname_pattern": r"cargocollective\.com$",
     "error_pattern": _fp("404 Not Found")},
    {"service": "Discourse", "cname_pattern": r"trydiscourse\.com$", "nxdomain": True},
    {"service": "Gemfury", "cname_pattern": r"furyns\.com$",
     "error_pattern": _fp("404: This page could not be found.")},
    {"service": "Ghost", "cname_pattern": r"ghost\.io$",
     "error_pattern": re.compile(r"Site unavailable\.|Failed to resolve DNS path for this host", re.I)},
    {"service": "HatenaBlog", "cname_pattern": r"hatenablog\.com$",
     "error_pattern": _fp("404 Blog is not found")},
    {"service": "Help Juice", "cname_pattern": r"helpjuice\.com$",
     "error_pattern": _fp("We could not find what you're looking for.")},
    {"service": "Help Scout", "cname_pattern": r"helpscoutdocs\.com$",
     "error_pattern": _fp("No settings were found for this company:")},
    {"service": "Helprace", "cname_pattern": r"helprace\.com$", "http_status": 301},
    {"service": "JetBrains YouTrack", "cname_pattern": r"youtrack\.cloud$",
     "error_pattern": _fp("is not a registered InCloud YouTrack")},
    {"service": "LaunchRock", "cname_pattern": r"launchrock\.com$", "http_status": 500},
    {"service": "Microsoft Azure",
     "cname_pattern": (r"(cloudapp\.net|cloudapp\.azure\.com|azurewebsites\.net|"
                       r"blob\.core\.windows\.net|azure-api\.net|azurehdinsight\.net|"
                       r"azureedge\.net|azurecontainer\.io|database\.windows\.net|"
                       r"azuredatalakestore\.net|search\.windows\.net|azurecr\.io|"
                       r"redis\.cache\.windows\.net|servicebus\.windows\.net|"
                       r"visualstudio\.com|trafficmanager\.net)$"),
     "nxdomain": True},
    {"service": "Ngrok", "cname_pattern": r"ngrok\.io$",
     "error_pattern": re.compile(r"Tunnel .*\.ngrok\.io not found", re.I)},
    {"service": "Pantheon", "cname_pattern": r"pantheonsite\.io$",
     "error_pattern": _fp("404 error unknown site!")},
    {"service": "Pingdom", "cname_pattern": r"stats\.pingdom\.com$",
     "error_pattern": _fp("Sorry, couldn't find the status page")},
    {"service": "Readme.io", "cname_pattern": r"readme\.io$",
     "error_pattern": _fp("The creators of this project are still working on making everything perfect!")},
    {"service": "ReadTheDocs", "cname_pattern": r"readthedocs\.io$",
     "error_pattern": _fp("The link you have followed or the URL that you entered does not exist.")},
    {"service": "Short.io", "cname_pattern": r"short\.io$", "error_pattern": _fp("Link does not exist")},
    {"service": "Strikingly", "cname_pattern": r"strikinglydns\.com$",
     "error_pattern": _fp("PAGE NOT FOUND.")},
    {"service": "Surge.sh", "cname_pattern": r"surge\.sh$", "error_pattern": _fp("project not found")},
    {"service": "SurveySparrow", "cname_pattern": r"surveysparrow\.com$",
     "error_pattern": _fp("Account not found.")},
    {"service": "Uberflip", "cname_pattern": r"uberflip\.com$",
     "error_pattern": _fp("The URL you've accessed does not provide a hub.")},
    {"service": "UptimeRobot", "cname_pattern": r"stats\.uptimerobot\.com$",
     "error_pattern": _fp("page not found")},
    {"service": "WordPress.com", "cname_pattern": r"wordpress\.com$",
     "error_pattern": re.compile(r"Do you want to register .*\.wordpress\.com\?", re.I)},
    {"service": "Worksites", "cname_pattern": r"worksites\.net$",
     "error_pattern": _fp("Hello! Sorry, but the website you’re looking for doesn’t exist.")},
    # --- Edge case (koşullu: hata sayfası şart) --------------------------------
    {"service": "Frontify", "cname_pattern": r"frontify\.com$", "edge": True,
     "error_pattern": _fp("Oops… looks like you got lost")},
    {"service": "GitHub Pages", "cname_pattern": r"github\.io$", "edge": True,
     "error_pattern": _fp("There isn't a GitHub Pages site here.")},
    {"service": "Heroku", "cname_pattern": r"herokuapp\.com$|herokudns\.com$", "edge": True,
     "error_pattern": _fp("No such app")},
    {"service": "Intercom", "cname_pattern": r"custom\.intercom\.help$", "edge": True,
     "error_pattern": _fp("Uh oh. That page doesn't exist.")},
    {"service": "Landingi", "cname_pattern": r"landingi\.com$", "edge": True,
     "error_pattern": _fp("It looks like you’re lost...")},
    {"service": "Mashery", "cname_pattern": r"mashery\.com$", "edge": True,
     "error_pattern": _fp("Unrecognized domain")},
    {"service": "Netlify", "cname_pattern": r"netlify\.(?:com|app)$", "edge": True,
     "error_pattern": _fp("Not Found - Request ID:")},
    {"service": "Shopify", "cname_pattern": r"myshopify\.com$", "edge": True,
     "error_pattern": _fp("Sorry, this shop is currently unavailable.")},
    {"service": "Smartling", "cname_pattern": r"smartling\.com$", "edge": True,
     "error_pattern": _fp("Domain is not configured")},
    {"service": "Tilda", "cname_pattern": r"tilda\.ws$", "edge": True,
     "error_pattern": _fp("Please renew your subscription")},
    {"service": "Tumblr", "cname_pattern": r"domains\.tumblr\.com$", "edge": True,
     "error_pattern": _fp("Whatever you were looking for doesn't currently exist at this address")},
    {"service": "Vercel", "cname_pattern": r"vercel\.app$|vercel-dns\.com$|now\.sh$", "edge": True,
     "error_pattern": _fp("DEPLOYMENT_NOT_FOUND")},
    {"service": "Webflow", "cname_pattern": r"webflow\.(?:io|com)$", "edge": True,
     "error_pattern": _fp("The page you are looking for doesn't exist or has been moved.")},
    {"service": "Wix", "cname_pattern": r"wixdns\.net$|wixsite\.com$", "edge": True,
     "error_pattern": _fp("Looks Like This Domain Isn't Connected To A Website Yet!")},
]


# ---------------------------------------------------------------------------
# Çok-kiracılı (multi-tenant) PaaS / hosting public-suffix'leri.
# Bir hedef DOĞRUDAN bu suffix'lerin biri üzerindeyse (örn.
# juice-shop-staging.herokuapp.com), `parts[-2:]` ile "herokuapp.com" tabanını
# çıkarıp `mail/pop/dev/...herokuapp.com` üretmek YANLIŞTIR: bunlar hedefin
# alt-domain'i değil, aynı platformdaki BAŞKA kiracılardır (kapsam dışı) ve
# platformun jenerik "No such app" 404'ü her boş ada çıktığından SAHTE
# "Subdomain Takeover — Confirmed" üretir. PSL (tldextract private-section)
# birincil kaynaktır; bu liste tldextract yoksa yedek savunmadır.
_MULTI_TENANT_SUFFIXES: frozenset = frozenset({
    "herokuapp.com", "herokussl.com", "github.io", "githubusercontent.com",
    "netlify.app", "netlify.com", "vercel.app", "now.sh", "pages.dev",
    "web.app", "firebaseapp.com", "azurewebsites.net", "azureedge.net",
    "cloudfront.net", "s3.amazonaws.com", "onrender.com", "fly.dev",
    "surge.sh", "gitlab.io", "bitbucket.io", "appspot.com", "run.app",
    "wpengine.com", "myshopify.com", "wordpress.com", "blogspot.com",
    "readthedocs.io", "ghost.io", "pantheonsite.io", "wixsite.com",
})

# PSL (private-section dahil) çözücü — herokuapp.com & benzerlerini bilir.
# Offline gömülü snapshot kullanır (suffix_list_urls=()) → tarama sırasında ağ
# isteği yapmaz (air-gapped / Tor güvenli). Başarısızsa _MULTI_TENANT_SUFFIXES
# yedeğine düşülür.
try:
    import tldextract as _tldextract_mod
    _PSL_EXTRACT = _tldextract_mod.TLDExtract(
        suffix_list_urls=(), include_psl_private_domains=True
    )
    # Yalnız ICANN bölümü: "kayıt ettirilebilir alan" (süresi dolmuş alan kontrolü).
    # herokuapp.com gibi özel sonekler burada kayıt edilebilir alan sayılmaz.
    _ICANN_EXTRACT = _tldextract_mod.TLDExtract(
        suffix_list_urls=(), include_psl_private_domains=False
    )
except Exception as _swallowed:  # pragma: no cover - tldextract yoksa
    logger.debug("%s yutuldu: %r", "scanners.subdomain_takeover.<module>", _swallowed)
    _PSL_EXTRACT = None
    _ICANN_EXTRACT = None


def _registrable_base(domain: str) -> str:
    """
    Sibling-subdomain enumerasyonu için DOĞRU tabanı (eTLD+1) döndürür.
    Çok-kiracılı bir public-suffix üzerindeki hedef için taban = hedefin KENDİSİ
    olur → yalnız hedefin kendi alt-ağacı denenir, platformun yabancı kiracıları
    (mail.herokuapp.com) ASLA üretilmez.
    """
    domain = (domain or "").lower().strip().strip(".")
    if not domain:
        return ""
    # 1) PSL (private section) — en doğru kaynak
    if _PSL_EXTRACT is not None:
        try:
            ext = _PSL_EXTRACT(domain)
            base = (
                getattr(ext, "top_domain_under_public_suffix", "")
                or getattr(ext, "registered_domain", "")
            )
            if base:
                return base
        except Exception as _psl_e:  # pragma: no cover
            logger.debug("[subdomain_takeover] PSL extract failed: %r", _psl_e)
    # 2) Yedek: hedef bilinen bir multi-tenant suffix üzerinde mi?
    for suf in _MULTI_TENANT_SUFFIXES:
        if domain == suf or domain.endswith("." + suf):
            return domain  # taban = hedef → yabancı kiracı üretme
    # 3) Normal kayıt-edilebilir alan: son 2 etiket
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _resolve_cname(domain: str) -> Optional[str]:
    """CNAME hedefi. Tor açıkken YALNIZ DoH (Tor'dan geçer): dnspython yerel
    çözücüye UDP atar, nslookup alt süreci Tor'u hiç bilmez → ad sızardı."""
    if tor_dns_active():
        recs = doh_records(None, domain, "CNAME")
        return recs[0] if recs else None
    try:
        import dns.resolver
        answers = dns.resolver.resolve(domain, "CNAME")
        return str(answers[0].target).rstrip(".")
    except Exception as _fix_e:
        logger.debug(f"[scanners.subdomain_takeover] {type(_fix_e).__name__}: {_fix_e!r}")
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=CNAME", domain], timeout=5, stderr=subprocess.DEVNULL
        ).decode(errors="replace")
        m = re.search(r"canonical name\s*=\s*(\S+)", out, re.I)
        return m.group(1).rstrip(".") if m else None
    except Exception as exc:
        logger.debug("[subdomain_takeover] _resolve_cname nslookup fallback error: %r", exc)
        return None


def _icann_base(domain: str) -> str:
    """ICANN eTLD+1 (kayıt ettirilebilir alan). tldextract yoksa son iki etiket —
    'co.uk' gibi sonekler DNS'te VAR olduğundan bu yedek sahte bulgu üretmez."""
    domain = (domain or "").lower().strip().strip(".")
    if _ICANN_EXTRACT is not None:
        try:
            ext = _ICANN_EXTRACT(domain)
            base = (getattr(ext, "top_domain_under_public_suffix", "")
                    or getattr(ext, "registered_domain", ""))
            if base:
                return base
        except Exception as exc:  # pragma: no cover
            logger.debug("[subdomain_takeover] ICANN extract failed: %r", exc)
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _dns_absent(name: str) -> Optional[bool]:
    """Ad DNS'te HİÇ yok mu (NXDOMAIN)? True=yok, False=var, None=belirsiz.
    "Kayıt yok" (NOERROR boş) ≠ "ad yok"; ağ/çözücü hatası da belirsizdir — aksi
    halde Tor/DNS kesintisi sahte Critical takeover üretirdi. Tor açıkken YALNIZ DoH."""
    if tor_dns_active():
        return doh_nxdomain(None, name)
    try:
        import dns.resolver
        try:
            dns.resolver.resolve(name, "A")
            return False
        except dns.resolver.NXDOMAIN:
            return True
        except dns.resolver.NoAnswer:          # ad var, A kaydı yok
            return False
    except Exception as exc:  # noqa: BLE001 — dnspython yok / zaman aşımı: OS çözücüsü
        logger.debug("[subdomain_takeover] DNS %s: %r", name, exc)
    # İşletim sistemi çözücüsü yalnız "ad VAR" için güvenilir: Windows ulaşılamayan
    # DNS sunucusunda da 11001 (= "ad yok") döndürür → "yok" kararı ondan çıkmaz.
    try:
        socket.gethostbyname(name)
        return False
    except OSError:
        return None


def _resolver_sane(candidate: str) -> bool:
    """NXDOMAIN iddiasından önce kontrol: çözücü, CNAME'i az önce çözülen adayın kendi
    alanını "var" görüyor mu? Görmüyorsa DNS ortamı bozuk (engelli ağ, yanlış
    yönlendirme) → hiçbir "ad yok" kararı verilmez."""
    return _dns_absent(_icann_base(candidate)) is False


def _http_get_body(url: str, session, timeout: int = 8,
                   allow_redirects: bool = True) -> Tuple[int, str]:
    try:
        r = session.get(url, timeout=timeout, allow_redirects=allow_redirects)
        return r.status_code, (r.text or "")[:3000]
    except Exception as exc:
        logger.debug("[subdomain_takeover] _http_get_body error for %s: %r", url, exc)
        return 0, ""


def _fetch_host(host: str, session, allow_redirects: bool = True) -> Tuple[str, int, str]:
    """Önce https, yanıt yoksa http. (url, durum, gövde)."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        status, body = _http_get_body(url, session, allow_redirects=allow_redirects)
        if status:
            return url, status, body
    return f"http://{host}", 0, ""


# ===========================================================================
# CNAMEDanglingChecker
# ===========================================================================
class CNAMEDanglingChecker(BaseScanner):
    """
    Dangling CNAME tespiti:
    1. Hedef domain'in CNAME'ini coz
    2. CNAME bir bulut servise mi isaret ediyor?
    3. CNAME hedefi NXDOMAIN mi? (dangling)
    4. Bulut servis hata sayfasini HTTP ile dogrula
    """
    name = "cname_dangling"

    def run(self, target: str, subdomains: Optional[List[str]] = None, **kwargs) -> List[Dict]:
        results: List[Dict] = []
        parsed  = urllib.parse.urlparse(target)
        domain  = (parsed.hostname or parsed.path.split("/")[0] or "").split(":")[0].lower()
        # IP / localhost / ayrılmış TLD: CNAME'i olamaz, '{www}.127.0.0.1' adayları
        # anlamsız — tüm CNAME/NXDOMAIN/HTTP turu boşuna çalışırdı.
        if not is_public_dns_name(domain):
            return results

        # Önce hedefin kendisi, sonra keşif fazının GERÇEKTEN bulduğu subdomain'ler
        # (bütçe [:50] tahmin listesine harcanmasın), en son tahmini önekler.
        seen: Set[str] = set()
        candidates: List[str] = []
        for c in [domain] + list(subdomains or []) + self._gen_subdomains(domain):
            c = (c or "").strip().lower().rstrip(".")
            if c and c not in seen and is_public_dns_name(c):
                seen.add(c)
                candidates.append(c)

        for candidate in candidates[:50]:
            cname = _resolve_cname(candidate)
            if not cname:
                continue
            fp = next((f for f in _CLOUD_FINGERPRINTS
                       if re.search(f["cname_pattern"], cname, re.I)), None)
            finding = (self._fingerprint_finding(candidate, cname, fp) if fp
                       else self._expired_domain_finding(candidate, cname))
            if finding:
                results.append(finding)
                self.report_finding(**finding)

        return results

    def _fingerprint_finding(self, candidate: str, cname: str, fp: Dict) -> Optional[Dict]:
        """Bilinen servis: kanıt türüne göre (NXDOMAIN / HTTP durumu / hata sayfası).
        CNAME canlı bir uygulamaya işaret ediyorsa (kanıt yok) bulgu YOK."""
        absent = _dns_absent(cname)
        body, url, severity = "", f"http://{candidate}", "Critical"
        if fp.get("nxdomain"):
            if absent is not True or not _resolver_sane(candidate):
                return None
            proof = f"CNAME target '{cname}' does not exist (NXDOMAIN) — the name can be registered on {fp['service']}."
        elif fp.get("http_status"):
            if absent is not False:
                return None
            url, status, body = _fetch_host(candidate, self.session, allow_redirects=False)
            if status != fp["http_status"]:
                return None
            severity = "High"
            proof = (f"{fp['service']} answers HTTP {status} for this host, the known "
                     "unclaimed-resource signal (weak signal: verify manually).")
        else:
            url, _status, body = _fetch_host(candidate, self.session)
            if not fp["error_pattern"].search(body):
                return None
            if fp.get("edge"):
                severity = "High"
            proof = f"{fp['service']} 'unclaimed resource' error page is served for this host."
        return {
            "vuln_type": "Subdomain Takeover — Confirmed" if severity == "Critical"
                         else "Subdomain Takeover — Likely",
            "url": url, "severity": severity,
            "description": (f"Subdomain '{candidate}' -> CNAME -> '{cname}' ({fp['service']}). "
                            f"{proof} An attacker who claims it serves arbitrary content on "
                            f"'{candidate}'."
                            + (" Claiming is conditional on this service (edge case)."
                               if fp.get("edge") else "")),
            "evidence": {"subdomain": candidate, "cname": cname,
                         "cloud_service": fp["service"], "nxdomain": absent is True,
                         "edge_case": bool(fp.get("edge")),
                         "body_snippet": body[:200]},
        }

    def _expired_domain_finding(self, candidate: str, cname: str) -> Optional[Dict]:
        """CNAME bilinmeyen bir sağlayıcıya gidiyor ve o adın KAYIT EDİLEBİLİR alanı
        DNS'te hiç yok → alan adı boşta (süresi dolmuş): herkes satın alıp bu alt
        alanın içeriğini yönetebilir. Hedefin kendi alanına giden CNAME atlanır."""
        base = _icann_base(cname)
        if not base or "." not in base or base == _icann_base(candidate):
            return None
        if _dns_absent(base) is not True or not _resolver_sane(candidate):
            return None
        return {
            "vuln_type": "Subdomain Takeover — Expired CNAME Domain",
            "url": f"http://{candidate}", "severity": "Critical",
            "description": (f"Subdomain '{candidate}' -> CNAME -> '{cname}', but the registrable "
                            f"domain '{base}' does not exist in DNS (NXDOMAIN) — it is likely "
                            "unregistered/expired. Anyone who registers it controls "
                            f"'{candidate}'. Check availability at a registrar."),
            "evidence": {"subdomain": candidate, "cname": cname, "registrable_domain": base,
                         "nxdomain": True},
        }

    def _gen_subdomains(self, domain: str) -> List[str]:
        """
        Hedefin kayıt-edilebilir alanı (PSL eTLD+1) altında yaygın subdomain
        adayları üretir. Çok-kiracılı bir PaaS suffix'i (herokuapp.com,
        github.io, netlify.app …) üzerindeki hedefte taban hedefin KENDİSİdir →
        yalnız hedefin kendi alt-ağacı denenir; platformun yabancı kiracıları
        (mail.herokuapp.com) ÜRETİLMEZ — bu sahte 'Subdomain Takeover —
        Confirmed' selinin kök nedeniydi.
        """
        domain = (domain or "").lower().strip().strip(".")
        parts = domain.split(".")
        if len(parts) < 2:
            return []
        base = _registrable_base(domain)
        if not base or "." not in base:
            return []
        prefixes = [
            "www", "mail", "ftp", "smtp", "pop", "imap",
            "dev", "staging", "test", "beta", "demo",
            "api", "cdn", "static", "assets", "media",
            "blog", "shop", "app", "admin", "portal",
            "help", "support", "docs", "status", "jobs",
        ]
        return [f"{p}.{base}" for p in prefixes]


# ===========================================================================
# SubdomainTakeoverScanner — Orchestrator
# ===========================================================================
class SubdomainTakeoverScanner(BaseScanner):
    """
    Adim 9 Subdomain Takeover orchestrator.
    """
    name = "subdomain_takeover"

    def run(self, target: str, **kwargs) -> List[Dict]:
        checker = CNAMEDanglingChecker(session=self.session, results=self.results)
        return checker.run(target, **kwargs)


def run(url: str, session=None, debug: bool = False, **kwargs) -> List[Dict]:
    scanner = SubdomainTakeoverScanner(session=session, debug=debug)
    return scanner.run(url, **kwargs)
