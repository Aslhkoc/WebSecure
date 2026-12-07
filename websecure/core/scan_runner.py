"""
websecure.core.scan_runner
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Scanner orchestration yardımcıları.
`_call_scanner_if_available()` ve `_bind_offensive()` main.py'den taşındı.

FAZ 4.2: main.py'den ayrıştırıldı.

Geriye dönük uyumluluk: main.py bu modülden import edip re-export eder.
"""
from __future__ import annotations

import importlib
import importlib.util
import inspect
import logging
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)



# ---------------------------------------------------------------------------
# Modül keşif yardımcısı
# ---------------------------------------------------------------------------

def _spec_exists(name: str):
    """Modülün import edilebilir olup olmadığını kontrol eder (None veya ModuleSpec döner)."""
    try:
        return importlib.util.find_spec(name)
    except (ImportError, ModuleNotFoundError, AttributeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Scanner çağırma
# ---------------------------------------------------------------------------

def _call_scanner_if_available(
    mod_name: str,
    url: str,
    session=None,
    debug: bool = False,
    auth_ctx=None,
) -> Any:
    """
    Bir scanner modülünü dinamik olarak yükler ve `run()` fonksiyonunu çağırır.
    Modül bulunamazsa `None` döner — hata fırlatmaz.

    Parametre keşfi: `inspect.signature` ile `run()` imzasına bakılır;
    sadece desteklenen parametreler iletilir.

    FAZ 4.2: main.py:906'dan taşındı.
    """
    spec = _spec_exists(mod_name)
    mod = None

    if spec is not None:
        try:
            mod = importlib.import_module(mod_name)
        except ImportError as exc:
            logger.warning(f"[scan_runner] {mod_name} import edilemedi: {exc!r}")
            return None
    else:
        # Fallback: "websecure.scanners.xxx" -> "scanners.xxx" -> "xxx"
        if "." in mod_name:
            fallback = mod_name.split(".", 1)[1]
            fb_spec = _spec_exists(fallback)
            if fb_spec is not None:
                try:
                    mod = importlib.import_module(fallback)
                except ImportError as exc:
                    logger.debug(f"[scan_runner] {fallback} fallback import başarısız: {exc!r}")

    if mod is None:
        logger.debug(f"[scan_runner] Modül bulunamadı, atlanıyor: {mod_name}")
        return None

    run_fn = getattr(mod, "run", None)
    if not callable(run_fn):
        logger.debug(f"[scan_runner] {mod_name}.run() çağrılabilir değil")
        return None

    try:
        sig = inspect.signature(run_fn)
        params = sig.parameters
    except (TypeError, ValueError) as exc:
        logger.warning(f"[scan_runner] {mod_name}.run() imzası alınamadı: {exc!r}")
        return None

    kw: dict = {}
    if "url" in params:
        kw["url"] = url
    if "session" in params:
        kw["session"] = session
    if "debug" in params:
        kw["debug"] = debug
    if "auth_ctx" in params:
        kw["auth_ctx"] = auth_ctx

    try:
        return run_fn(**kw)
    except Exception as exc:
        logger.error(f"[scan_runner] {mod_name}.run() çalışırken hata: {exc!r}", exc_info=True)
        return None


# ---------------------------------------------------------------------------
# Offensive scanner bağlama
# ---------------------------------------------------------------------------

def _bind_offensive(modname: str, fallback_name: str) -> Callable:
    """
    Bir offensive scanner modülünü yükler ve `run` fonksiyonunu döner.
    Modül yoksa veya `run` bulunamazsa, sessiz bir no-op fallback döner.

    FAZ 4.2: main.py:938'den taşındı.
    """
    fn: Optional[Callable] = None

    if _spec_exists(modname) is not None:
        try:
            _m = importlib.import_module(modname)
            _r = getattr(_m, "run", None)
            if callable(_r):
                fn = _r
            else:
                logger.debug(f"[scan_runner] {modname}.run() bulunamadı veya çağrılabilir değil")
        except ImportError as exc:
            logger.debug(f"[scan_runner] {modname} import edilemedi: {exc!r}")

    if fn is None:
        def _fallback(*a, **k):
            return None

        _fallback.__name__ = fallback_name
        return _fallback

    return fn


# ---------------------------------------------------------------------------
# Adım 20 — Tarama sonrası kalıcılık köprüsü
# ---------------------------------------------------------------------------

def post_scan_persist(
    scan_id: str,
    target: str,
    findings: List[Dict[str, Any]],
    profile: str = "default",
    duration_s: float = 0.0,
    tenant_id: Optional[str] = None,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Tarama tamamlandıktan sonra:
    1. Bulgular FPLearner ile filtrelenir (bilinen FP'ler çıkarılır)
    2. Temiz bulgular DB'ye kaydedilir
    3. Güvenlik skoru hesaplanır ve kaydedilir
    4. Özet döndürülür

    Parametreler
    ------------
    scan_id    : Tarama kimliği
    target     : Hedef URL
    findings   : Ham bulgu listesi (dict)
    profile    : Tarama profili
    duration_s : Tarama süresi (saniye)
    tenant_id  : Tenant ID (çok kiracılı)
    project_id : Proje ID

    Döndürür
    --------
    dict — {scan_id, target, original, after_fp, score, risk_level, db_saved}
    """
    result: Dict[str, Any] = {
        "scan_id": scan_id,
        "target": target,
        "original_count": len(findings),
        "after_fp_count": len(findings),
        "score": 100.0,
        "risk_level": "Minimal",
        "db_saved": False,
        "fp_filtered": 0,
    }

    # 1. FP filtreleme
    clean_findings = findings
    try:
        from websecure.core.fp_learner import get_fp_learner
        learner = get_fp_learner()
        clean_findings = learner.filter_findings(findings, tenant_id=tenant_id)
        result["fp_filtered"] = len(findings) - len(clean_findings)
        result["after_fp_count"] = len(clean_findings)
        logger.info(
            f"[scan_runner] FP filtresi: {result['fp_filtered']} bulgu çıkarıldı "
            f"({len(clean_findings)}/{len(findings)} kaldı)"
        )
    except Exception as exc:
        logger.debug(f"[scan_runner] FP filtresi atlandı: {exc}")

    # 2. Skor hesaplama
    try:
        from websecure.core.score_tracker import get_score_tracker
        from websecure.db import get_db as _get_db
        _db = None
        try:
            _db = _get_db()
        except Exception as _fix_e:
            logger.debug(f"[core.scan_runner] {type(_fix_e).__name__}: {_fix_e!r}")
        tracker = get_score_tracker(db=_db)
        snapshot = tracker.record(
            scan_id=scan_id,
            target=target,
            findings=clean_findings,
            project_id=project_id,
            tenant_id=tenant_id,
        )
        result["score"] = snapshot.score
        result["risk_level"] = snapshot.risk_level
        logger.info(
            f"[scan_runner] Güvenlik skoru: {snapshot.score:.1f}/100 "
            f"({snapshot.risk_level})"
        )
    except Exception as exc:
        logger.debug(f"[scan_runner] Skor kaydı atlandı: {exc}")

    # 3. DB kayıt
    try:
        from websecure.db import get_db, ScanRepository, FindingRepository, Scan, Finding
        import hashlib, datetime as _dt
        db = get_db()
        scan_repo = ScanRepository(db)
        find_repo = FindingRepository(db)

        # Scan kaydı
        scan_obj = Scan(
            id=scan_id,
            target=target,
            profile=profile,
            status="completed",
            completed_at=_dt.datetime.now(_dt.timezone.utc).isoformat(),
            duration_s=duration_s,
            finding_count=len(clean_findings),
            score=result.get("score"),
            tenant_id=tenant_id,
            project_id=project_id,
        )
        # Mevcut tarama varsa güncelle, yoksa oluştur
        existing = scan_repo.get(scan_id)
        if existing:
            scan_repo.update(scan_obj)
        else:
            scan_repo.create(scan_obj)

        # Bulgular
        db_findings = []
        for f in clean_findings:
            fid = f.get("id") or hashlib.sha256(
                f"{scan_id}{f.get('title','')}{f.get('url','')}".encode()
            ).hexdigest()[:16]
            fp = hashlib.sha256(
                f"{f.get('title','')}{f.get('url','')}{f.get('type','')}".encode()
            ).hexdigest()[:16]
            db_findings.append(Finding(
                id=fid,
                scan_id=scan_id,
                tenant_id=tenant_id,
                project_id=project_id,
                fingerprint=f.get("fingerprint") or fp,
                title=f.get("title") or f.get("type") or "Unknown",
                severity=f.get("severity") or f.get("cvss_severity") or "Info",
                url=f.get("url") or target,
                tool=f.get("tool") or "websecure",
                category=f.get("category") or f.get("type") or "",
                description=str(f.get("description") or "")[:1000],
                evidence=str(f.get("evidence") or f.get("payload") or "")[:500],
                cwe=str(f.get("cwe") or ""),
                cvss=f.get("cvss_score"),
                verified=bool(f.get("verified")),
                remediation=str(f.get("remediation") or "")[:500],
                extra={"raw": {k: v for k, v in f.items()
                               if k not in ("title","severity","url","tool","description",
                                            "evidence","cwe","cvss_score","verified","remediation")}},
            ))

        saved = find_repo.bulk_create(db_findings)
        result["db_saved"] = True
        result["db_findings_saved"] = saved
        logger.info(f"[scan_runner] DB: {saved}/{len(db_findings)} bulgu kaydedildi.")
    except Exception as exc:
        logger.warning(f"[scan_runner] DB kayıt atlandı: {exc}")

    # 4. Exploitation pipeline (opt-in)
    try:
        from websecure.core.exploit_orchestrator import exploit_from_results
        exploitation_results = exploit_from_results(
            scan_results={"findings": clean_findings},
            cfg={"exploitation": {"enabled": True}},
        )
        if exploitation_results.get("exploit_results"):
            result["exploitation"] = {
                "total": exploitation_results["exploit_summary"]["total_exploited"],
                "successful": exploitation_results["exploit_summary"]["successful"],
            }
            logger.info(
                f"[scan_runner] Exploitation: "
                f"{exploitation_results['exploit_summary']['successful']}/"
                f"{exploitation_results['exploit_summary']['total_exploited']} başarılı"
            )
    except Exception as exc:
        logger.debug(f"[scan_runner] Exploitation pipeline atlandı: {exc}")

    return result


def make_human_session(profile: str = "stealth"):
    """
    İnsan gibi davranan bir requests session döner.

    HumanLikeAdapter ile sarılmış session — tüm isteklere gerçekçi
    timing, browser fingerprinting ve WAF/CAPTCHA tespiti eklenir.

    Parametreler
    ------------
    profile : "casual" | "stealth" | "aggressive" | "paranoid"
        Tarama profiline göre davranış hızı/gizliliği.

    Döndürür
    --------
    HumanLikeAdapter  (requests.Session uyumlu get/post arayüzü)
    """
    try:
        from websecure.core.human_adapter import make_human_session as _make
        return _make(profile)
    except ImportError as exc:
        logger.debug(f"[scan_runner] HumanLikeAdapter yüklenemedi, hardened_session döndürülüyor: {exc}")
        from websecure.core.http import hardened_session
        return hardened_session({})


def filter_false_positives(
    findings: List[Dict[str, Any]],
    tenant_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Bulgular listesini FPLearner ile filtrele.
    Bağımsız yardımcı — main.py veya diğer modüller doğrudan çağırabilir.
    """
    try:
        from websecure.core.fp_learner import get_fp_learner
        return get_fp_learner().filter_findings(findings, tenant_id=tenant_id)
    except Exception as exc:
        logger.debug(f"[scan_runner] FP filtre hatası: {exc}")
        return findings


__all__ = [
    # Orijinal yardımcılar
    "_call_scanner_if_available",
    "_bind_offensive",
    # Oturum yönetimi
    # Adım 20 — Kalıcılık entegrasyonu
    "post_scan_persist",
    "filter_false_positives",
    # Yeni entegrasyonlar
    "make_human_session",
]
