"""
websecure.scanners.prototype_pollution
----------------------------------------
JavaScript Prototype Pollution vulnerability detector.

Techniques
----------
  1. JSON body / query-string / deep-merge kirletme — her yük kendi etiketli
     kanaryasını taşır (``polluted`` adlı zararsız alan); kanıt YÜK TAŞIMAYAN temiz
     istekte kanaryanın görünmesidir (yansıma değil).
  2. "json spaces" (Express) — kirletilen ayar JSON yanıtlarını girintiler; temiz
     yanıttaki girinti kanıttır. Ayar hemen 0'a döndürülür (yalnız biçim değişir).
  3. Gadget (yalnız kirlenme kanıtlandıysa) — Handlebars ``pendingContent`` işareti
     temiz yanıtta → şablon içerik enjeksiyonu. Sonra boşaltılır.
  4. İstemci tarafı (DOM) — headless Chromium'da URL ayrıştırıcısı ``({})[k]``.
Yetki/akış değiştiren yükler (``admin: true``, ``NODE_OPTIONS``, ``env``) BİLEREK
gönderilmez: açık bir sunucuda tüm kullanıcıları etkiler ve yeniden başlatmaya kadar
kalır.

References
----------
  • https://portswigger.net/web-security/prototype-pollution
  • https://github.com/nicehash/node-prototype-pollution-test
"""
from __future__ import annotations

import json
import logging
import random
import re
import string
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from websecure.scanners.base import BaseScanner
from websecure.core.http import hardened_session
from websecure.core.payloads import load_external_payloads as _load_pp_payloads

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Canary value — unique per scan run
# ---------------------------------------------------------------------------
def _canary() -> str:
    return "wsp_" + "".join(random.choices(string.ascii_lowercase, k=8))


# ---------------------------------------------------------------------------
# JSON body payloads
# ---------------------------------------------------------------------------
def _json_payloads(canary: str) -> List[Dict[str, Any]]:
    """Return a list of JSON bodies that attempt prototype pollution."""
    return [
        # Direct __proto__ key
        {"__proto__": {"polluted": canary}},

        # constructor.prototype path
        {"constructor": {"prototype": {"polluted": canary}}},

        # Nested merge target
        {"a": {"__proto__": {"polluted": canary}}},

        # Lodash-style deep clone target
        {"level1": {"level2": {"__proto__": {"polluted": canary}}}},

        # Unicode key variant (__proto__ with zero-width space)
        {"\u200b__proto__\u200b": {"polluted": canary}},

        # (toString / length kirletmesi KALDIRILDI: açık sunucuda Object.prototype.toString
        # metne döner, her nesne length=1 olur → uygulama herkes için çöker.)

        # constructor chain
        {"constructor": {"prototype": {"constructor": {"prototype": {"polluted": canary}}}}},
    ]


# ---------------------------------------------------------------------------
# Query-string payloads
# ---------------------------------------------------------------------------
_QS_TEMPLATES: List[str] = [
    "__proto__[polluted]={c}",
    "__proto__.polluted={c}",
    "constructor[prototype][polluted]={c}",
    "constructor.prototype.polluted={c}",
    "a[__proto__][polluted]={c}",
    "a.__proto__.polluted={c}",
    "obj[__proto__][polluted]={c}",
    # URL-encoded variants
    "%5B__proto__%5D%5Bpolluted%5D={c}",
    "constructor%5Bprototype%5D%5Bpolluted%5D={c}",
]


# Sorgu anahtarının SON özelliği: "__proto__[admin]" → grup1="__proto__[", özellik,
# grup2="]"; "constructor.prototype.admin" → grup1=".", grup2="".
_LEAF_RX = re.compile(r"(\[|\.)[A-Za-z0-9_$]+(\]?)$")


# ---------------------------------------------------------------------------
# Response analysis
# ---------------------------------------------------------------------------
def _resp_text(resp) -> str:
    try:
        return resp.text if hasattr(resp, "text") else resp.content.decode("utf-8", "replace")
    except Exception as _swallowed:  # noqa: BLE001 — okunamayan gövde = boş
        logger.debug("%s yutuldu: %r", "scanners.prototype_pollution._resp_text", _swallowed)
        return ""


def _clean_probe_texts(session, url: str) -> List[str]:
    """Kirletme yükü TAŞIMAYAN temiz istekler (GET + boş JSON POST). Gerçek sunucu
    tarafı PP global prototipi kirlettiği için kanarya bunlarda da görünür; isteği
    geri yansıtan (echo) API'ler bunu yapamaz."""
    texts: List[str] = []
    for method, kw in (("GET", {}), ("POST", {"json": {}})):
        try:
            texts.append(_resp_text(session.request(method, url, timeout=10,
                                                    allow_redirects=True, **kw)))
        except Exception as exc:  # noqa: BLE001
            logger.debug("[ProtoPollution] clean probe %s error: %s", method, exc)
    return texts


def _persisted_canary(texts: List[str], canary: str) -> Optional[str]:
    """Kanarya temiz yanıtta, yükün kendisi (``__proto__`` / ``prototype`` anahtarı)
    hemen ÖNÜNDE olmadan görünüyor mu? Yükle birlikte görünmesi = gönderilen gövdenin
    saklanıp listelenmesi (yorum/kayıt), kirlenme değil. Yalnız kanaryanın yakın
    çevresine bakılır: JS paketlerinde 'prototype' kelimesi her yerde geçer."""
    for t in texts:
        start = 0
        while (i := t.find(canary, start)) != -1:
            before = t[max(0, i - 60): i].lower()
            if "__proto__" not in before and "prototype" not in before:
                return t[max(0, i - 80): i + 80]
            start = i + 1
    return None


def _build_finding(technique: str, url: str, payload: Any, canary: str,
                   snippet: str = "") -> Dict[str, Any]:
    return {
        "type": "Prototype Pollution (Server-Side)",
        "technique": technique,
        "url": url,
        "severity": "High",
        "verified": True,
        "description": (
            f"Server-side prototype pollution via {technique}: the canary '{canary}' sent "
            "inside a __proto__/constructor.prototype key later appeared in a CLEAN request "
            "that carried no payload — a shared prototype was polluted (not a reflection)."
        ),
        "evidence": {
            "payload": str(payload)[:300],
            "canary": canary,
            "clean_response_snippet": snippet[:200],
        },
    }


# ---------------------------------------------------------------------------
# "json spaces" tekniği (Express) — yansıma gerektirmeyen tespit
# ---------------------------------------------------------------------------
_JSON_SPACES = 7
_INDENT_RX = re.compile(r'^\{\s*\n {%d}"' % _JSON_SPACES)


def _json_spaces_probe(session, url: str) -> Optional[Dict[str, Any]]:
    """Express ``app.get('json spaces')`` ayarı düz bir nesneden okunur: Object.prototype
    kirlenince ``res.json`` çıktısı 7 boşlukla girintilenir. JSON.stringify miras
    alanları yazmadığından kanarya yöntemi gerçek Express uygulamalarında çoğu zaman
    görünmez; bu teknik görünür. Önce temiz yanıt girintisiz JSON olmalı; sonra ayar
    0'a döndürülür (zararsız: yalnız biçim)."""
    def clean_json() -> str:
        for method, kw in (("GET", {}), ("POST", {"json": {}})):
            try:
                t = _resp_text(session.request(method, url, timeout=10, allow_redirects=True, **kw))
            except Exception as exc:  # noqa: BLE001
                logger.debug("[ProtoPollution] json-spaces %s: %s", method, exc)
                continue
            if t.lstrip().startswith("{") and len(t) < 200_000:
                return t.lstrip()
        return ""

    before = clean_json()
    if not before or "\n" in before[:200]:
        return None                       # JSON değil ya da zaten girintili → ölçülemez
    payloads = ({"__proto__": {"json spaces": _JSON_SPACES}},
                {"constructor": {"prototype": {"json spaces": _JSON_SPACES}}})
    hit = None
    for payload in payloads:
        for method in ("POST", "PUT", "PATCH"):
            try:
                session.request(method, url, json=payload, timeout=10, allow_redirects=True)
            except Exception as exc:  # noqa: BLE001
                logger.debug("[ProtoPollution] json-spaces send %s: %s", method, exc)
        after = clean_json()
        if _INDENT_RX.search(after):
            hit = (payload, after[:160])
            break
    if hit is None:
        return None
    for method in ("POST", "PUT", "PATCH"):       # geri al: 0 = girintisiz
        try:
            session.request(method, url, json={"__proto__": {"json spaces": 0},
                                               "constructor": {"prototype": {"json spaces": 0}}},
                            timeout=10, allow_redirects=True)
        except Exception as exc:  # noqa: BLE001
            logger.debug("[ProtoPollution] json-spaces revert %s: %s", method, exc)
    finding = _build_finding("Express 'json spaces' override", url, hit[0], "json spaces=7",
                             hit[1])
    finding["description"] = (
        "Server-side prototype pollution: after sending a __proto__ 'json spaces' property, "
        "an independent clean request returned JSON indented with 7 spaces — the shared "
        "Object.prototype was polluted (Express reads this setting from a plain object). "
        "The setting was reset to 0 afterwards.")
    return finding


class PPGadgetScanner(BaseScanner):
    """
    Kirlenme KANITLANDIKTAN sonra etki (gadget) ölçümü. Kanıt, yük taşımayan TEMİZ
    istekte benzersiz işaretin belirmesidir (önceden yoktu, yük metniyle birlikte
    değil). Eski sürüm kanıtı kirletme isteğinin KENDİ yanıtında arıyordu → gönderilen
    gövdeyi geri yansıtan her API sahte Critical "PP → XSS/SSTI/NODE_OPTIONS" üretiyordu;
    ``NODE_OPTIONS=--inspect`` yükü de açık sunucuda dışarıya hata ayıklama kapısı
    açabilirdi (kaldırıldı).
    """

    name = "pp_gadget"

    def _clean(self, target: str) -> str:
        return "\n".join(_clean_probe_texts(self.session, target))

    def _send(self, target: str, payload: Dict[str, Any]) -> None:
        for method in ("POST", "PUT", "PATCH"):
            try:
                self.session.request(method, target, json=payload, timeout=10,
                                     allow_redirects=True)
            except Exception as exc:  # noqa: BLE001
                logger.debug("[PPGadgetScanner] %s: %s", method, exc)

    def run(self, target: str, **kwargs) -> None:
        marker = "wsvhb" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
        baseline = self._clean(target)
        if marker in baseline:
            return
        payload = {"__proto__": {"pendingContent": f"<i>{marker}</i>"}}
        self._send(target, payload)
        after = self._clean(target)
        # Ham HTML olarak (<i>işaret</i>) ve 'pendingContent' alan adı önünde DEĞİLKEN:
        # JSON içinde değer olarak görünmesi gadget değil, yalnız kirlenmenin kendisidir.
        i = after.find(f"<i>{marker}</i>")
        if i != -1 and "pendingcontent" not in after[max(0, i - 60):i].lower():
            self.report_finding(
                vuln_type="Prototype Pollution → Template Content Injection (Handlebars)",
                url=target, param="[JSON __proto__.pendingContent]",
                payload=json.dumps(payload), severity="High",
                evidence=("A polluted Handlebars 'pendingContent' value was rendered into an "
                          f"independent clean response (marker {marker}) — attacker HTML is "
                          "injected into server-rendered pages (stored XSS for all users)."),
            )
        self._send(target, {"__proto__": {"pendingContent": ""}})      # geri al


# ---------------------------------------------------------------------------
# İstemci tarafı (DOM) prototype pollution
# ---------------------------------------------------------------------------
class ClientSidePPScanner(BaseScanner):
    """
    İstemci tarafı PP KAYNAĞI: sayfa, her biri AYRI rastgele özellik adı taşıyan
    vektörlerle (``?__proto__[k]=v``, ``#constructor[prototype][k]=v`` …) gerçek
    headless Chromium'da açılır; ardından sayfa bağlamında ``({})[k] === v``
    değerlendirilir. Boş bir nesne o özelliği okuyabiliyorsa sayfanın URL ayrıştırıcısı
    (jQuery BBQ, deparam, qs, purl …) Object.prototype'ı kirletmiştir. Hangi
    vektörün kirlettiği özellik adından bilinir. Sunucuya yalnız GET gider; kirlenme
    tarayıcı sekmesinde kalır (hedefte iz bırakmaz). Gadget (XSS'e zincir) aranmaz.
    """

    name = "pp_client_side"
    MAX_PAGES = 5
    _VECTORS: Tuple[Tuple[str, str], ...] = (
        ("query", "__proto__[{k}]={v}"),
        ("query", "__proto__.{k}={v}"),
        ("query", "constructor[prototype][{k}]={v}"),
        ("query", "constructor.prototype.{k}={v}"),
        ("hash", "__proto__[{k}]={v}"),
        ("hash", "__proto__.{k}={v}"),
        ("hash", "constructor[prototype][{k}]={v}"),
        ("hash", "constructor.prototype.{k}={v}"),
    )
    _EVAL_JS = ("keys => { const o = {}, hit = {};"
                " for (const k of keys) { try { if (o[k] !== undefined) hit[k] = String(o[k]); }"
                " catch (e) {} } return hit; }")

    def _pages(self, target: str, pages: Optional[List[str]]) -> List[str]:
        host = (urllib.parse.urlparse(target).hostname or "").lower()
        out: List[str] = []
        for p in [target] + list(pages or []):
            p = str(p or "").split("#", 1)[0]
            if (p.startswith(("http://", "https://")) and p not in out
                    and (urllib.parse.urlparse(p).hostname or "").lower() == host):
                out.append(p)
        return out[: self.MAX_PAGES]

    def _probe_url(self, page: str, value: str) -> Tuple[str, Dict[str, int]]:
        """Tüm vektörleri tek yüklemede taşıyan URL + özellik adı → vektör sırası."""
        tok = "".join(random.choices(string.ascii_lowercase, k=6))
        keys = {f"wsv{tok}{i}": i for i in range(len(self._VECTORS))}
        q = [self._VECTORS[i][1].format(k=k, v=value) for k, i in keys.items()
             if self._VECTORS[i][0] == "query"]
        h = [self._VECTORS[i][1].format(k=k, v=value) for k, i in keys.items()
             if self._VECTORS[i][0] == "hash"]
        sep = "&" if "?" in page else "?"
        return f"{page}{sep}{'&'.join(q)}#{'&'.join(h)}", keys

    def run(self, target: str, pages: Optional[List[str]] = None, **kwargs) -> None:
        targets = self._pages(target, pages)
        if not targets:
            return
        try:
            from playwright.sync_api import sync_playwright
            from websecure.core.egress import browser_launch_options
        except ImportError:
            logger.debug("[ClientSidePP] playwright yok — istemci tarafı PP atlandı")
            return
        value = "wsv" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(**browser_launch_options(session=self.session))
                try:
                    for page_url in targets:
                        self._check_page(browser, page_url, value)
                finally:
                    browser.close()
        except Exception as exc:  # noqa: BLE001 — tarayıcı yoksa/çökerse tarama sürer
            logger.debug("[ClientSidePP] browser error: %r", exc)

    def _check_page(self, browser: Any, page_url: str, value: str) -> None:
        url, keys = self._probe_url(page_url, value)
        page = browser.new_page()
        try:
            page.goto(url, timeout=15000, wait_until="load")
            page.wait_for_timeout(1200)           # geç yüklenen ayrıştırıcılar
            hit = page.evaluate(self._EVAL_JS, list(keys)) or {}
        except Exception as exc:  # noqa: BLE001 — sayfa hatası yalnız bu sayfayı düşürür
            logger.debug("[ClientSidePP] %s: %r", page_url, exc)
            return
        finally:
            try:
                page.close()
            except Exception as exc:  # noqa: BLE001
                logger.debug("[ClientSidePP] page.close: %r", exc)
        polluted = [(k, keys[k]) for k, v in hit.items() if k in keys and v == value]
        if not polluted:
            return
        vectors = [f"{self._VECTORS[i][0]}: {self._VECTORS[i][1].format(k='<k>', v='<v>')}"
                   for _, i in polluted]
        self.add("offensive", {
            "type": "Prototype Pollution (Client-Side)",
            "url": page_url,
            "severity": "Medium",
            "verified": True,
            "payload": url,
            "description": (
                "The page's URL parser polluted Object.prototype in a real browser: an empty "
                "object ({}) read the injected property. Combined with a script gadget this "
                "becomes DOM XSS; gadget search was not performed."),
            "evidence": {"vectors": vectors, "property_value": value,
                         "poc_url": url},
        })


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def run(
    url: str,
    session=None,
    debug: bool = False,
    auth_ctx: Any = None,
    results: Optional[Dict] = None,
    pages: Optional[List[str]] = None,
    **_,
) -> List[Dict[str, Any]]:
    """
    Test *url* for prototype pollution vulnerabilities.

    Returns a list of finding dicts (may be empty).
    """
    if debug:
        logger.setLevel(logging.DEBUG)

    # NOTE: bu modül-düzeyi run() bulguları LİSTE olarak döndürür (caller
    # phases._runner_prototype_pollution dönüş değerini add_result'a aktarır);
    # `results` param uniform scanner imzası için tutulur ama bu akışta yazılmaz.
    scan_results: List[Dict[str, Any]] = []
    canary = _canary()

    if session is None:
        session = hardened_session({})

    # -- 1-3. Kirletme yükleri, sonra TEMİZ istekle kalıcılık kanıtı -----------
    # Eskiden kanarya kirletme isteğinin KENDİ yanıtında aranıyordu → gönderilen
    # gövdeyi geri yansıtan her API "High Prototype Pollution" sayılıyordu. Şimdi her
    # yük kendi etiketli kanaryasını taşır (cv = <kanarya>x<etiket>z); bulgu yalnız
    # yük taşımayan temiz istekte o kanarya görünürse — hangi yükün kirlettiği de belli.
    sent: List[Tuple[str, str, Any]] = []     # (etiketli kanarya, teknik, yük)

    def _tagged(tag: str) -> str:
        return f"{canary}x{tag}z"

    for i in range(len(_json_payloads(canary))):           # 1. JSON gövde
        cv = _tagged(f"j{i}")
        payload = _json_payloads(cv)[i]
        for method in ("POST", "PUT", "PATCH"):
            try:
                session.request(method, url, json=payload, timeout=10, allow_redirects=True,
                                headers={"Content-Type": "application/json"})
            except Exception as exc:  # noqa: BLE001
                logger.debug("[ProtoPollution] JSON %s error: %s", method, exc)
        sent.append((cv, "JSON body (POST/PUT/PATCH)", payload))

    sep = "&" if "?" in url else "?"
    for i, tmpl in enumerate(_QS_TEMPLATES):                 # 2. sorgu dizesi
        cv = _tagged(f"q{i}")
        test_url = url + sep + tmpl.format(c=urllib.parse.quote(cv, safe=""))
        try:
            session.get(test_url, timeout=10, allow_redirects=True)
        except Exception as exc:  # noqa: BLE001
            logger.debug("[ProtoPollution] QS error: %s", exc)
        sent.append((cv, "Query-string parameter", test_url))
    try:                                                     # 2b. sözlük (sözdizimi biçimleri)
        # Sözlükten yalnız YOL SÖZDİZİMİ alınır; son özellik adı zararsız 'polluted'
        # yapılır: '__proto__[admin]=<kanarya>' açık bir sunucuda her nesneye doğru
        # (truthy) bir admin değeri yazar — tarama hedefte yetki yükseltmesi bırakmaz.
        wl_keys = [_LEAF_RX.sub(r"\g<1>polluted\g<2>", p.split("=", 1)[0])
                   for p in _load_pp_payloads("prototype_pollution")
                   if "=" in p and ("proto" in p or "prototype" in p)
                   and not p.startswith(("{", "<", "O:", "!!", "\\", '"', "&", "BAh", "rO0",
                                         "aced", "#"))]
    except Exception as exc:  # noqa: BLE001
        logger.debug("[ProtoPollution] wordlist load error: %s", exc)
        wl_keys = []
    for i, key in enumerate(list(dict.fromkeys(wl_keys))[:30]):
        cv = _tagged(f"w{i}")
        test_url = url + sep + urllib.parse.quote(key, safe="[].") + "=" + cv
        try:
            session.get(test_url, timeout=10, allow_redirects=True)
        except Exception as exc:  # noqa: BLE001
            logger.debug("[ProtoPollution] QS wordlist error: %s", exc)
        sent.append((cv, "Query-string parameter (wordlist)", test_url))

    cv = _tagged("m")                                        # 3. derin birleştirme
    deep_payload = {"data": {"__proto__": {"polluted": cv},
                             "constructor": {"prototype": {"polluted": cv}}}}
    try:
        session.patch(url, json=deep_payload, timeout=10, allow_redirects=True,
                      headers={"Content-Type": "application/merge-patch+json"})
    except Exception as exc:  # noqa: BLE001
        logger.debug("[ProtoPollution] PATCH probe error: %s", exc)
    sent.append((cv, "JSON PATCH deep-merge", deep_payload))

    clean = _clean_probe_texts(session, url)
    for cv, technique, payload in sent:
        snippet = _persisted_canary(clean, cv)
        if snippet is not None:
            scan_results.append(_build_finding(technique, url, payload, cv, snippet))
            logger.info("[ProtoPollution] persistent pollution on %s via %s", url, technique)
            break                                   # tek kirlenme = tek bulgu

    # -- 3c. İstemci tarafı (DOM) PP — gerçek headless tarayıcı ------------------
    cs_results: Dict[str, Any] = {}
    ClientSidePPScanner(session=session, results=cs_results, debug=debug).run(
        url, pages=pages)
    scan_results.extend(cs_results.get("offensive") or [])

    # -- 4. "json spaces" (kanarya görünmediyse) ---------------------------------
    if not any(f.get("type") == "Prototype Pollution (Server-Side)" for f in scan_results):
        js = _json_spaces_probe(session, url)
        if js:
            scan_results.append(js)

    # -- 5. Gadget etkisi — YALNIZ sunucu tarafı kirlenme kanıtlandıysa ---------------
    if any(f.get("type") == "Prototype Pollution (Server-Side)" for f in scan_results):
        gadget_results: Dict[str, Any] = {}
        PPGadgetScanner(session=session, results=gadget_results, debug=debug).run(url)
        scan_results.extend(gadget_results.get("offensive") or [])

    return scan_results
