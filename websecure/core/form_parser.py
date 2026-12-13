from __future__ import annotations
import json
import re
import urllib.parse
from urllib.parse import urljoin
from typing import Any, Dict, List

# [WS3] Integration of AdvancedFormFuzzer logic
def extract_all_forms(html_content: str, base_url: str) -> List[Dict[str, Any]]:
    """
    Extracts all forms and dynamic inputs using robust regex logic.
    Integrates user's AdvancedFormFuzzer logic (script extraction).
    """
    forms = []
    
    # 1. Standard HTML Forms
    # <form ...> ... </form>
    # Using regex as requested (BeautifulSoup optional but regex handles broken HTML well for fuzzing)
    form_tags = re.finditer(r"<form(.*?)>(.*?)</form>", html_content, re.IGNORECASE | re.DOTALL)
    
    for match in form_tags:
        attrs_str = match.group(1)
        inner_html = match.group(2)
        
        # Extract action
        action_match = re.search(r'action=["\']([^"\']+)["\']', attrs_str, re.IGNORECASE)
        raw_action = action_match.group(1) if action_match else ""
        action = urljoin(base_url, raw_action)
        
        # Extract method
        method_match = re.search(r'method=["\']([^"\']+)["\']', attrs_str, re.IGNORECASE)
        method = (method_match.group(1) if method_match else "GET").upper()
        
        # Extract inputs
        inputs = []
        # <input ...>
        for im in re.finditer(r"<input(.*?)>", inner_html, re.IGNORECASE):
            i_attrs = im.group(1)
            name_m = re.search(r'name=["\']([^"\']+)["\']', i_attrs, re.IGNORECASE)
            type_m = re.search(r'type=["\']([^"\']+)["\']', i_attrs, re.IGNORECASE)
            val_m = re.search(r'value=["\']([^"\']+)["\']', i_attrs, re.IGNORECASE)
            
            if name_m:
                inputs.append({
                    "name": name_m.group(1),
                    "type": (type_m.group(1) if type_m else "text").lower(),
                    "value": val_m.group(1) if val_m else ""
                })
        
        # <textarea ...>
        for tm in re.finditer(r"<textarea(.*?)name=[\"']([^\"']+)[\"']", inner_html, re.IGNORECASE | re.DOTALL):
            inputs.append({"name": tm.group(2), "type": "textarea"})

        # <select ...>
        for sm in re.finditer(r"<select(.*?)name=[\"']([^\"']+)[\"']", inner_html, re.IGNORECASE | re.DOTALL):
            inputs.append({"name": sm.group(2), "type": "select"})

        if inputs:
            forms.append({
                "action": action,
                "method": method,
                "inputs": inputs
            })

    # 2. Dynamic/Script Inputs (User's Logic)
    # Javascript patterns often reveal hidden API params or client-side logic inputs
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_content, re.DOTALL | re.IGNORECASE)
    for script_content in scripts:
        if not script_content: continue
        
        # Common patterns: name="foo", data: { foo: bar }
        # The user's specific regex: name=["']([^"']+)["']
        patterns = re.findall(r'name=["\']([^"\']+)["\']', script_content)
        
        # Also look for simplified JSON keys? Maybe too noisy. Stick to user request.
        
        known_names = set()
        for f in forms:
            for i in f["inputs"]:
                known_names.add(i["name"])
        
        new_inputs = []
        for p in patterns:
            # Filter out common false positives (meta tags, charset, etc usually not in script but be careful)
            if p not in known_names and len(p) < 30 and " " not in p:
                new_inputs.append({"name": p, "type": "text", "value": "1"})
        
        if new_inputs:
            # Group these into a "virtual" form targeting base_url
            forms.append({
                "action": base_url, # Assume current page
                "method": "GET", # Assume GET or generic probe
                "inputs": new_inputs,
                "is_virtual": True
            })

    return forms


# ---------------------------------------------------------------------------
# Numeric / price / quantity field classifier
# ---------------------------------------------------------------------------
_PRICE_NAMES = re.compile(
    r"(price|cost|amount|total|fee|charge|rate|value|qty|quantity|"
    r"count|num|number|limit|discount|tax|sum|balance|credit|debit|"
    r"fiyat|miktar|tutar|adet)",
    re.I,
)

def _classify_input(inp: Dict[str, Any]) -> Dict[str, Any]:
    """Annotate an input dict with extra metadata used by fuzzers."""
    name = inp.get("name", "")
    itype = inp.get("type", "text").lower()

    inp = dict(inp)  # shallow copy
    inp.setdefault("injectable", True)

    # Price / quantity — flag for integer overflow, negative value, float tricks
    if itype in ("number", "range") or _PRICE_NAMES.search(name):
        inp["field_class"] = "numeric"
        inp["fuzz_hints"]  = ["negative", "zero", "overflow", "float_trick", "sql"]

    elif itype == "password":
        inp["field_class"] = "password"
        inp["fuzz_hints"]  = ["sql", "xss", "ssti", "long_string"]

    elif itype == "email":
        inp["field_class"] = "email"
        inp["fuzz_hints"]  = ["sql", "xss", "ssrf_email"]

    elif itype == "file":
        inp["field_class"] = "file_upload"
        inp["fuzz_hints"]  = ["malicious_ext", "webshell", "xxe_xml", "svg_xss"]
        inp["injectable"]  = False  # handled separately

    elif itype == "hidden":
        inp["field_class"] = "hidden"
        inp["fuzz_hints"]  = ["sql", "xss", "idor", "csrf_token_test"]

    else:
        inp["field_class"] = "text"
        inp["fuzz_hints"]  = ["sql", "xss", "ssti", "crlf", "path_traversal"]

    return inp


# Alan sınıflandırma + zararsız varsayılan değerler — tek kaynak. Tüketiciler:
# browser_crawler (SPA formunu bir kez gönderip API isteğini yakalar) ve
# benign_form_data (enjeksiyon tarayıcılarının kardeş alan değerleri).
# Alan bağlamına göre benign (zararsız) varsayılan değerler — hedef-DIŞI alanlar
# formun geçerli kalması için bunlarla doldurulur, böylece submit gerçekten gider.
BENIGN_BY_CONTEXT: Dict[str, str] = {
    "email":     "tester@example.com",
    "username":  "tester",
    "password":  "Passw0rd!23",
    "card":      "4111111111111111",
    "cvv":       "123",
    "iban":      "DE89370400440532013000",
    "expiry":    "12/29",
    "phone":     "5551234567",
    "name":      "Test User",
    "address":   "Test Mah. 1 Sok. No:1",
    "numeric":   "12",
    "birthdate": "01/01/1990",
    "url":       "https://example.com",
    "raffle":    "TEST123",
    "search":    "test",
    "comment":   "test mesaji",
    "generic":   "test",
}

def classify_input_context(meta: Dict[str, Any]) -> str:
    """Bir input alanını içeriğine göre sınıflandır — site yapımcılarının kullandığı
    GENİŞ id/name/placeholder/autocomplete/aria kalıp kümesiyle (Türkçe + İngilizce).

    Amaç: sitedeki HER input alanını (ad, soyad, e-posta, telefon, kart no, CVV,
    adres, posta kodu, doğum tarihi, çekiliş/kupon kodu, miktar, yorum...) doğru
    sınıfa oturtup uygun payload'ı vermek. Önce HTML `autocomplete` standardı
    token'larına bakar (en güvenilir), sonra serbest name/id/placeholder sezgisi.
    """
    t = str(meta.get("type") or "text").lower()
    ac = str(meta.get("autocomplete") or "").lower().strip()
    blob = " ".join(str(meta.get(k) or "") for k in
                    ("name", "id", "placeholder", "autocomplete", "aria")).lower()

    def has(*ks: str) -> bool:
        return any(k in blob for k in ks)

    # --- 1) HTML autocomplete standardı (en yüksek güven) ---
    _AC = {
        "cc-number": "card", "cc-csc": "cvv", "cc-exp": "expiry",
        "cc-exp-month": "expiry", "cc-exp-year": "expiry",
        "email": "email", "username": "username",
        "tel": "phone", "tel-national": "phone",
        "given-name": "name", "family-name": "name", "additional-name": "name",
        "street-address": "address", "address-line1": "address",
        "address-line2": "address", "address-level1": "address",
        "address-level2": "address", "country": "address", "country-name": "address",
        "postal-code": "numeric", "bday": "birthdate", "organization": "address",
    }
    if ac in _AC:
        return _AC[ac]
    if ac in ("new-password", "current-password"):
        return "password"

    # --- 2) Ödeme / gizli alanlar (en spesifik sezgi önce) ---
    if t == "password" or has("password", "passwd", "pwd", "şifre", "sifre", "parola"):
        return "password"
    if has("cardnumber", "card_number", "card-number", "cc-number", "ccnumber", "cardno",
           "card_no", "card-no", "creditcard", "credit-card", "cc_num", "kredikart",
           "kartnumar", "kart_no", "kart-no", "kartno", "card number"):
        return "card"
    if has("cvv", "cvc", "cvv2", "cvc2", "csc ", "securitycode", "security-code",
           "security code", "güvenlik kod", "guvenlik kod", "güvenlikkod", "guvenlikkod"):
        return "cvv"
    if "iban" in blob:
        return "iban"
    if has("expir", "exp-date", "exp_date", "expdate", "exp_month", "exp_year",
           "exp-month", "exp-year", "son kullan", "sonkullan", "mm/yy", "aa/yy", "valid thru"):
        return "expiry"

    # --- 3) Kimlik / iletişim ---
    if t == "email" or has("email", "e-mail", "e_mail", "e-posta", "eposta", "mailadr"):
        return "email"
    if t == "tel" or has("phone", "telephone", "mobile", "gsm", "telefon", "phonenumber",
           "phone_number", "phone-number", "msisdn", "contactnumber", "cellphone",
           "cep telefon", "ceptelefon"):
        return "phone"
    if has("username", "user_name", "user-name", "userid", "user_id", "uname", "nickname",
           "kullanıcıad", "kullaniciad", "kullanıcı ad", "kullanici ad", "loginname",
           "login_name"):
        return "username"

    # --- 4) Ad / soyad / unvan (serbest metin) ---
    if has("surname", "lastname", "last_name", "last-name", "familyname", "family_name",
           "family-name", "soyad", "soyisim", "firstname", "first_name", "first-name",
           "givenname", "given_name", "fname", "lname", "fullname", "full_name",
           "full-name", "namesurname", "ad soyad", "adsoyad", "adınız", "adiniz",
           "isim", "isminiz", "your name", "yourname"):
        return "name"

    # --- 5) Adres / lokasyon / kurum ---
    if has("address", "adres", "street", "sokak", "mahalle", "cadde", "billing",
           "shipping", "apartment", "building", "city", "şehir", "sehir", "town",
           "ilçe", "ilce", "district", "province", "country", "ülke", "ulke",
           "company", "organization", "organisation", "firma", "şirket", "sirket",
           "kurum"):
        return "address"

    # --- 6) Sayısal alanlar (telefon dışı): posta/yaş/miktar/kimlik no ---
    # "age" yalnız tam sözcük: alt dize olarak message/page/language/image içinde
    # geçer → mesaj alanı "12" ile doldurulup sayısal sanılıyordu.
    if re.search(r"(?<![a-z])age(?![a-z])", blob) or has(
           "zip", "postal", "postcode", "posta kod", "postakod", "posta_kod", "zipcode",
           "plz", "yaş", "quantity", "qty", "adet", "miktar", "amount", "tutar",
           "price", "fiyat", "stok", "stock", "tckn", "kimlik no", "kimlikno",
           "national id", "nationalid", "ssn", "vergi no", "vergino"):
        return "numeric"

    # --- 7) Doğum tarihi ---
    if has("birth", "dob", "doğum", "dogum", "bday", "birthday", "dateofbirth",
           "date_of_birth"):
        return "birthdate"

    # --- 8) Çekiliş / kupon / promosyon / davet kodu ---
    if has("raffle", "çekiliş", "cekilis", "draw", "lottery", "kupon", "coupon", "promo",
           "promocode", "promo_code", "indirim kod", "discount", "giftcard", "gift_card",
           "voucher", "referral", "davet kod", "invite", "referans"):
        return "raffle"

    # --- 9) URL / link alanları ---
    if t == "url" or has("website", "homepage", "weburl", "web site", " url", "url ",
           "redirect", "return ", "callback", "goto", "site adres"):
        return "url"

    # --- 10) Arama / mesaj-yorum (textarea dahil) ---
    if str(meta.get("name") or "").lower() == "q" or has("search", "query", "arama",
           "filter", "keyword"):
        return "search"
    if meta.get("tag") == "textarea" or has("comment", "message", "mesaj", "review",
           "feedback", "bio", "about", "description", "açıklama", "aciklama", "content",
           "body", "post", "yorum", "note", "subject", "konu", "başlık", "baslik",
           "detay", "title"):
        return "comment"

    return "generic"


_NO_FILL_TYPES = frozenset({"hidden", "submit", "button", "image", "reset", "file"})


def benign_form_data(inputs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Form gövdesi taban değerleri: ``{ad: değer}``; BOŞ kullanıcı alanları
    bağlamına uygun geçerli değerle doldurulur.

    Tek alana yük atılırken kardeşler boş giderse sunucu doğrulaması ("e-posta
    zorunlu", "geçersiz kart") isteği yükün ulaşacağı sorgudan/komuttan ÖNCE
    reddeder → şifre/kart/mesaj alanındaki açık hiç görülmez. Sayfadan dolu gelen
    değerler (CSRF, yakalanmış SPA isteği) aynen korunur."""
    out: Dict[str, Any] = {}
    for inp in inputs or []:
        if not isinstance(inp, dict):
            continue
        name = inp.get("name")
        if not name:
            continue
        val = inp.get("value")
        itype = str(inp.get("type") or "text").lower()
        if val in (None, "") and itype not in _NO_FILL_TYPES:
            val = ("on" if itype in ("checkbox", "radio")
                   else BENIGN_BY_CONTEXT.get(classify_input_context(inp), "test"))
        out[name] = "" if val is None else val
    return out


# ---------------------------------------------------------------------------
# URL parameter extraction
# ---------------------------------------------------------------------------

def extract_url_params(url: str) -> List[Dict[str, Any]]:
    """
    Parse the query string of *url* and return each key=value pair as a
    fuzzable input descriptor.

    Returns a list of dicts:
        [{"name": "id", "type": "url_param", "value": "1", ...}, ...]
    """
    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    inputs = []
    for name, value in params:
        inp = {
            "name":   name,
            "type":   "url_param",
            "value":  value,
            "source": "url_query",
        }
        inputs.append(_classify_input(inp))
    return inputs


# ---------------------------------------------------------------------------
# JSON body field extraction
# ---------------------------------------------------------------------------

def extract_json_fields(
    body: str,
    *,
    parent_key: str = "",
    depth: int = 0,
    max_depth: int = 5,
) -> List[Dict[str, Any]]:
    """
    Recursively extract all leaf key-value pairs from a JSON body string.

    Returns a flat list of input descriptors for fuzzing:
        [{"name": "user.email", "type": "json_field", "value": "a@b.com", ...}]
    """
    if depth > max_depth:
        return []
    try:
        obj = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return []

    def _flatten(node: Any, prefix: str, cur_depth: int) -> List[Dict[str, Any]]:
        if cur_depth > max_depth:
            return []
        results: List[Dict[str, Any]] = []
        if isinstance(node, dict):
            for k, v in node.items():
                full_key = f"{prefix}.{k}" if prefix else k
                if isinstance(v, (dict, list)):
                    results.extend(_flatten(v, full_key, cur_depth + 1))
                else:
                    inp = {
                        "name":   full_key,
                        "type":   "json_field",
                        "value":  str(v) if v is not None else "",
                        "source": "json_body",
                        "json_type": type(v).__name__,
                    }
                    results.append(_classify_input(inp))
        elif isinstance(node, list):
            for i, item in enumerate(node[:10]):  # cap to first 10 items
                results.extend(_flatten(item, f"{prefix}[{i}]", cur_depth + 1))
        return results

    return _flatten(obj, parent_key, depth)


# ---------------------------------------------------------------------------
# Cookie extraction
# ---------------------------------------------------------------------------

def extract_cookie_params(cookie_header: str) -> List[Dict[str, Any]]:
    """
    Parse a Cookie header string and return each name=value pair as a
    fuzzable input descriptor.

        extract_cookie_params("session=abc123; lang=en; cart_id=99")
        -> [{"name": "session", "type": "cookie", ...}, ...]
    """
    inputs = []
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" in part:
            name, _, value = part.partition("=")
            inp = {
                "name":   name.strip(),
                "type":   "cookie",
                "value":  value.strip(),
                "source": "cookie_header",
            }
            inputs.append(_classify_input(inp))
    return inputs


# ---------------------------------------------------------------------------
# Injectable HTTP header detection
# ---------------------------------------------------------------------------

# Headers commonly used in auth, routing, and origin checks — prime injection targets
_INJECTABLE_HEADERS: List[Dict[str, Any]] = [
    {"name": "Authorization",       "type": "header", "value": "Bearer test",    "fuzz_hints": ["jwt_forge", "sql", "ssti"]},
    {"name": "X-Forwarded-For",     "type": "header", "value": "127.0.0.1",      "fuzz_hints": ["ssrf", "sql", "ip_spoof"]},
    {"name": "X-Real-IP",           "type": "header", "value": "127.0.0.1",      "fuzz_hints": ["ip_spoof", "sql"]},
    {"name": "X-Original-URL",      "type": "header", "value": "/admin",         "fuzz_hints": ["path_traversal", "auth_bypass"]},
    {"name": "X-Rewrite-URL",       "type": "header", "value": "/admin",         "fuzz_hints": ["path_traversal", "auth_bypass"]},
    {"name": "Host",                "type": "header", "value": "evil.internal",   "fuzz_hints": ["ssrf", "host_header_injection"]},
    {"name": "Referer",             "type": "header", "value": "https://evil.com","fuzz_hints": ["sql", "xss", "open_redirect"]},
    {"name": "User-Agent",          "type": "header", "value": "pentest",         "fuzz_hints": ["sql", "xss", "ssti"]},
    {"name": "Content-Type",        "type": "header", "value": "application/json","fuzz_hints": ["content_type_confusion"]},
    {"name": "X-Api-Key",           "type": "header", "value": "test",            "fuzz_hints": ["sql", "auth_bypass"]},
    {"name": "X-Custom-IP-Authorization", "type": "header", "value": "127.0.0.1","fuzz_hints": ["ip_spoof", "auth_bypass"]},
    {"name": "X-HTTP-Method-Override", "type": "header", "value": "DELETE",      "fuzz_hints": ["method_override"]},
]

def get_injectable_headers() -> List[Dict[str, Any]]:
    """Return the standard list of injection-worthy HTTP headers."""
    return [dict(h) for h in _INJECTABLE_HEADERS]


# ---------------------------------------------------------------------------
# Unified input extractor — THE main entry point for scanners
# ---------------------------------------------------------------------------

def extract_all_inputs(
    html_content: str,
    base_url: str,
    *,
    response_body: str = "",
    cookie_header: str = "",
    include_headers: bool = True,
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Extract ALL fuzzable input vectors from a page.

    Returns a dict with keys:
        "forms"    — list of HTML form dicts (action, method, inputs[])
        "url_params" — URL query-string parameters
        "json_fields" — fields extracted from JSON body (API responses)
        "cookies"  — cookie name=value pairs
        "headers"  — injectable HTTP headers (always returned if include_headers)

    Each input in "url_params", "json_fields", "cookies" is annotated with
    field_class and fuzz_hints by _classify_input().
    Each form input is also annotated.
    """
    # HTML forms (existing logic + classification)
    raw_forms = extract_all_forms(html_content, base_url)
    for form in raw_forms:
        form["inputs"] = [_classify_input(inp) for inp in form.get("inputs", [])]

    # URL parameters from base_url
    url_params = extract_url_params(base_url)

    # JSON fields (try both response body and page content)
    json_fields: List[Dict[str, Any]] = []
    for candidate in (response_body, html_content):
        if candidate and candidate.lstrip().startswith(("{", "[")):
            json_fields = extract_json_fields(candidate)
            if json_fields:
                break

    # Cookies
    cookies = extract_cookie_params(cookie_header) if cookie_header else []

    # Injectable headers
    headers = get_injectable_headers() if include_headers else []

    return {
        "forms":       raw_forms,
        "url_params":  url_params,
        "json_fields": json_fields,
        "cookies":     cookies,
        "headers":     headers,
    }
