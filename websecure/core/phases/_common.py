"""Ortak yardımcılar: logger, sınır istisnaları, config okuma, sonuç birleştirme (endpoints/forms_meta).

websecure.core.phases paketinin parçası (O3 bölme; davranış değişmedi)."""
from __future__ import annotations

import importlib
import importlib.util as _iul
import inspect
import json
import logging as _logging
import socket
import ssl
import threading
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional
from websecure.core.reporting import add_result
from websecure.core.utils import _ws_maybe_import_any


_logger = _logging.getLogger("websecure.core.phases")
_req_mod = importlib.import_module('requests') if _iul.find_spec('requests') is not None else None
requests = _req_mod  # alias; may be None

_BOUNDARY_EXC = tuple([
    (_req_mod.exceptions.RequestException if (_req_mod and hasattr(_req_mod, "exceptions")) else Exception),
    TimeoutError,
    ssl.SSLError,
    socket.gaierror,
    OSError,
    json.JSONDecodeError,
    ImportError,
    ValueError,
])

def _report_phase_error(_phase: str, _where: str, _err: BaseException) -> None:
    add_result("phase_error", {
        "type": "phase_error",
        "severity": "error",
        "message": str(_err),
        "target": _where or "",
        "meta": {
            "phase": _phase,
            "where": _where,
            "exc_type": _err.__class__.__name__,
        },
    })

def _call_if_exists(modname: str, cand_funcs=("run","scan","main","execute"), *args, **kwargs) -> bool:
    try:
        mod = importlib.import_module(modname)
    except _BOUNDARY_EXC as e:
        _logger.error('phase error [phases]', exc_info=True)
        _report_phase_error('phases', 'phases.py', e)
        return False
    fn = None
    for n in cand_funcs:
        fn = getattr(mod, n, None)
        if callable(fn):
            break
    if not callable(fn):
        return False
    fn(*args, **kwargs) if args or kwargs else fn()
    return True


# ----------------------------- Yardımcılar (no try/except) -----------------------------


def _opt_import(module: str, attr: Optional[str] = None):
    fulls = []
    if isinstance(module, str) and module:
        if '.' in module:
            fulls.append(module)
        else:
            fulls.extend((f'websecure.core.{module}', module))
    mod = _ws_maybe_import_any(*fulls) if fulls else None
    if not mod:
        return None
    return getattr(mod, attr) if isinstance(attr, str) and attr else mod

def _get(cfg: Dict[str, Any], path: str, default: Any = None) -> Any:
    cur: Any = cfg
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur

def _deep_get(d: object, path: str, default=None):
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur

def _filter_kwargs(fn: Callable, kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """fn imzasına göre kwargs filtrele (TypeError yakalamadan uyum)."""
    params = inspect.signature(fn).parameters
    return {k: v for k, v in kwargs.items() if k in params}

def _ensure_results_bucket(ctx: Any) -> Dict[str, Any]:
    bucket = getattr(ctx, "results", None)
    if not isinstance(bucket, dict):
        ctx.results = {}
        bucket = ctx.results
    return bucket


def _merge_results(ctx: Any, res: Any) -> None:
    """Merge a scanner result dict into ctx.results (safe, no-op on bad input)."""
    if not isinstance(res, dict):
        return
    ctx_results = getattr(ctx, "results", None)
    if not isinstance(ctx_results, dict):
        return
    for key, val in res.items():
        if isinstance(val, list):
            ctx_results.setdefault(key, []).extend(val)
        elif isinstance(val, dict):
            existing = ctx_results.get(key)
            if isinstance(existing, dict):
                existing.update(val)
            else:
                ctx_results[key] = val
        else:
            ctx_results[key] = val


# ---------------------------------------------------------------------------
# KEŞİF SONUÇ BİRLEŞTİRME — tek, kilitli, sıra-koruyan yol (2026-12-06)
# ---------------------------------------------------------------------------
# Aşama-1 fazları (discovery / http_crawler_orchestrator / fuzz_param_discovery)
# ve background fazlar (ffuf/feroxbuster) AYNI ctx.results'a eşzamanlı yazar.
# Eskiden her yazıcı "oku → set() → yaz" yapıyordu: (a) araya giren yazımlar
# kayboluyordu (lost update), (b) set() sırası PYTHONHASHSEED'e bağlı olduğundan
# sonraki [:40] kesimleri koşudan koşuya FARKLI uçları seçiyordu, (c) legacy
# crawler forms_meta'yı toptan ÜZERİNE yazıyordu. Hepsi bu iki yardımcıdan geçer.
_RESULTS_MERGE_LOCK = threading.RLock()


def _results_dict(ctx) -> Dict[str, Any]:
    """ctx.results'ı (yoksa oluşturup) döndür — boş dict'i ASLA yenisiyle değiştirme."""
    with _RESULTS_MERGE_LOCK:
        res = getattr(ctx, "results", None)
        if not isinstance(res, dict):
            res = {}
            try:
                ctx.results = res
            except AttributeError:
                pass
        return res


def _merge_endpoints(results: Dict[str, Any], urls) -> int:
    """URL'leri results['endpoints']'e sıra koruyarak, tekrarsız ekle (kilitli).
    Eklenen yeni URL sayısını döndürür."""
    if not isinstance(results, dict):
        return 0
    added = 0
    with _RESULTS_MERGE_LOCK:
        cur = results.get("endpoints")
        cur = list(cur) if isinstance(cur, (list, tuple, set)) else []
        seen = set(cur)
        for u in urls or ():
            if isinstance(u, str) and u and u not in seen:
                seen.add(u)
                cur.append(u)
                added += 1
        results["endpoints"] = cur
    return added


def _form_signature(form: Dict[str, Any]) -> tuple:
    names = tuple(sorted(
        str(i.get("name")) for i in (form.get("inputs") or form.get("fields") or [])
        if isinstance(i, dict) and i.get("name")
    ))
    return (str(form.get("action") or ""), str(form.get("method") or "").upper(), names)


def _merge_forms_meta(results: Dict[str, Any], pages) -> int:
    """forms_meta sayfa kayıtlarını birleştir (kilitli, tekrarsız).

    İki biçim desteklenir: sayfa sarmalayıcı {"url","forms":[...]} → aynı url'in
    sarmalayıcısına form imzasıyla (action, method, alan adları) tekrarsız eklenir;
    düz/sentetik kayıt {"url","action","inputs",...} → imzasıyla tekrarsız eklenir.
    Eklenen form/kayıt sayısını döndürür."""
    if not isinstance(results, dict):
        return 0
    added = 0
    with _RESULTS_MERGE_LOCK:
        fm = results.get("forms_meta")
        fm = fm if isinstance(fm, list) else []
        wrappers: Dict[str, Dict[str, Any]] = {}
        flat_sigs: set = set()
        for p in fm:
            if not isinstance(p, dict):
                continue
            if isinstance(p.get("forms"), list):
                wrappers.setdefault(str(p.get("url") or ""), p)
            else:
                flat_sigs.add((str(p.get("url") or ""), p.get("synthetic", False), _form_signature(p)))
        for page in pages or ():
            if not isinstance(page, dict):
                continue
            p_url = str(page.get("url") or "")
            if isinstance(page.get("forms"), list):
                tgt = wrappers.get(p_url)
                if tgt is None:
                    tgt = {k: v for k, v in page.items() if k != "forms"}
                    tgt["forms"] = []
                    fm.append(tgt)
                    wrappers[p_url] = tgt
                sigs = {_form_signature(f) for f in tgt["forms"] if isinstance(f, dict)}
                for f in page["forms"]:
                    if not isinstance(f, dict):
                        continue
                    sig = _form_signature(f)
                    if sig not in sigs:
                        sigs.add(sig)
                        tgt["forms"].append(f)
                        added += 1
                if "count" in tgt:
                    tgt["count"] = len(tgt["forms"])
            else:
                key = (p_url, page.get("synthetic", False), _form_signature(page))
                if key not in flat_sigs:
                    flat_sigs.add(key)
                    fm.append(page)
                    added += 1
        results["forms_meta"] = fm
    return added


def attack_targets(urls) -> List[str]:
    """Saldırı fazlarına verilecek uç noktalar: statik varlık ve tarayıcı artefaktı
    (şablon/özyineleme çöpü) elenir, uygulamaya ulaşmayan çerçeve parametreleri
    (`_rsc`) çıkarılır, sıra korunarak tekilleştirilir.

    Keşif havuzu (rapor, js_analysis) bunları tutar; payload göndermek ise boşa
    istektir: circlecoffee'de isteklerin %47'si `_rsc`'ye, 127 XML POST'u Next.js
    chunk .js dosyalarına gitti.
    """
    from websecure.core.utils.net import is_junk_url, is_static_asset, strip_inert_params
    out: List[str] = []
    seen: set = set()
    for u in urls or ():
        if not isinstance(u, str) or not u or is_junk_url(u) or is_static_asset(u):
            continue
        u = strip_inert_params(u)
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _ctx_endpoints(ctx) -> List[str]:
    """Saldırı fazlarının uç noktaları — KANONİK kaynak ctx.results['endpoints'],
    attack_targets süzgecinden geçmiş.

    main.Context'te `endpoints` bu kovayı döndüren bir property'dir; phases.run()'ın
    SimpleNamespace ctx'inde ise yoktur. Doğrudan getattr(ctx,'endpoints') bu yolda
    hep boş döndüğü için open_redirect/ssrf_xxe yalnız kök URL'yi tarıyordu.
    """
    eps = getattr(ctx, "endpoints", None)
    if not eps:
        eps = (getattr(ctx, "results", None) or {}).get("endpoints") or []
    return attack_targets(eps)


def _ctx_forms(results) -> List[Dict[str, Any]]:
    """forms_meta'yı düz form listesine çevir — iki biçim: sayfa sarmalayıcı
    {"url","forms":[...]} ve tarayıcının ürettiği düz form {"url","action",...}."""
    forms: List[Dict[str, Any]] = []
    for page in (results or {}).get("forms_meta") or []:
        if not isinstance(page, dict):
            continue
        if isinstance(page.get("forms"), list):
            forms.extend(f for f in page["forms"] if isinstance(f, dict))
        elif "action" in page or "inputs" in page:
            forms.append(page)
    return forms

def _mk_result(name, status, metrics=None, errors=None):
    return {
        "name": name,
        "status": status,
        "started_at": None,
        "ended_at": None,
        "metrics": metrics or {},
        "errors": errors or [],
    }


def _get_config(ctx, key: str, default: Any = None) -> Any:
    cfg = getattr(ctx, "config", {}) or {}
    if not isinstance(cfg, dict):
        return default
    
    parts = key.split(".")
    curr = cfg
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return default
    return curr

def _proxy_from_config(cfg: Any) -> str | None:
    """Çıkış proxy'si — tek kaynak websecure.core.utils.effective_proxy."""
    from websecure.core.utils import effective_proxy
    return effective_proxy(cfg)


def _extra_scope_hosts(cfg) -> List[str]:
    """config ``scope.extra_hosts``: hedef dışı ama kullanıcının yetki verdiği
    backend host'ları (tam ad veya ``*.sonek``). Bozuk değer → boş liste
    (güvenli taraf: kapsam genişlemez)."""
    raw = ((cfg or {}).get("scope") or {}).get("extra_hosts") if isinstance(cfg, dict) else None
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(h).strip() for h in raw if isinstance(h, str) and h.strip()]


def _auto_tenant_backends(cfg) -> bool:
    """config ``scope.auto_tenant_backends`` (varsayılan AÇIK): hedefin formunun
    gittiği, platformda siteye özel backend alt alanı (kendi Supabase/Firebase
    projesi vb.) elle extra_hosts gerekmeden test edilir. Ortak üçüncü-taraf
    API'ler bu ayardan bağımsız olarak hiçbir zaman kapsama girmez."""
    raw = ((cfg or {}).get("scope") or {}).get("auto_tenant_backends") if isinstance(cfg, dict) else None
    return raw is not False


def _resolve_proxy(ctx) -> str | None:
    """ctx'in çıkış proxy'si (bkz. _proxy_from_config)."""
    return _proxy_from_config(getattr(ctx, "config", {}) or {})

# --- Qualified import helpers (no try/except, no lazy hacks) ---
_PKG_ROOT = (__package__.split('.')[0] if __package__ else 'websecure')  # expected 'websecure'


_reporting = _opt_import("websecure.core.reporting")
_requests = _opt_import("requests")


# ScanMode + ScanContext -> extracted to websecure.core.phases._context (imported at top)

# ------------------------- Raporlama köprüleri -------------------------
def _report(bucket: str, item: Dict[str, Any]) -> None:
    if _reporting and hasattr(_reporting, "add_result"):
        _reporting.add_result(bucket, item)
