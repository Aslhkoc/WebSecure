import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Mapping, Optional

# ========================== Config Loading ==========================
_SUPPORTED_SCHEMA_VERSION = (1, 0)

try:
    import jsonschema as _jsonschema
    _JSONSCHEMA_AVAILABLE = True
except ImportError:
    _jsonschema = None  # type: ignore[assignment]
    _JSONSCHEMA_AVAILABLE = False


def validate_config(cfg: dict, schema_path: Optional[str] = None) -> List[str]:
    """
    Validate *cfg* against a JSON Schema (if jsonschema is installed and the
    schema file exists) or fall back to manual type-checking of critical fields.

    Returns a list of warning message strings (empty list means no issues).
    Never raises — validation failures are always non-fatal.
    """
    warnings: List[str] = []

    # ------------------------------------------------------------------ #
    # Strategy 1: jsonschema + schema file                                 #
    # ------------------------------------------------------------------ #
    if _JSONSCHEMA_AVAILABLE:
        # Locate the schema file
        candidates: List[Path] = []
        if schema_path:
            candidates.append(Path(schema_path))
        # Frozen (.exe) / cross-platform: paths katmanı üzerinden çöz
        try:
            from websecure.core.paths import config_schema_file as _schema_file
            candidates.append(_schema_file())
        except Exception as _swallowed:
            logging.getLogger(__name__).debug("%s yutuldu: %r", "core.utils.config.validate_config", _swallowed)
        # Default: project root (two levels up from websecure/core/utils/)
        candidates.append(Path(__file__).parent.parent.parent.parent / "config.schema.json")
        candidates.append(Path(__file__).parent.parent.parent / "config.schema.json")

        schema_file: Optional[Path] = next(
            (c for c in candidates if c.exists()), None
        )

        if schema_file:
            try:
                with schema_file.open("r", encoding="utf-8") as fh:
                    schema = json.load(fh)
                validator = _jsonschema.Draft7Validator(schema)
                for error in sorted(validator.iter_errors(cfg), key=lambda e: list(e.path)):
                    msg = f"[Config] Schema validation warning at '{'.'.join(str(p) for p in error.path)}': {error.message}"
                    warnings.append(msg)
            except Exception as exc:
                logging.getLogger(__name__).debug("%s yutuldu: %r", "core.utils.config.validate_config", exc)
                warnings.append(f"[Config] Could not run jsonschema validation: {exc}")
        else:
            # jsonschema available but no schema file — fall through to manual checks
            warnings.extend(_manual_type_checks(cfg))
    else:
        # ------------------------------------------------------------------ #
        # Strategy 2: manual type-checking of critical fields                 #
        # ------------------------------------------------------------------ #
        warnings.extend(_manual_type_checks(cfg))

    return warnings


def _manual_type_checks(cfg: dict) -> List[str]:
    """Return warning strings for critical config fields that fail type constraints."""
    issues: List[str] = []

    # http.timeout_seconds must be int in 1..300
    timeout = cfg.get("http", {}).get("timeout_seconds")
    if timeout is not None:
        if not isinstance(timeout, int) or not (1 <= timeout <= 300):
            issues.append(
                f"[Config] http.timeout_seconds must be an integer between 1 and 300 "
                f"(got {timeout!r})"
            )

    # scan.max_workers must be int in 1..64
    max_workers = cfg.get("scan", {}).get("max_workers")
    if max_workers is not None:
        if not isinstance(max_workers, int) or not (1 <= max_workers <= 64):
            issues.append(
                f"[Config] scan.max_workers must be an integer between 1 and 64 "
                f"(got {max_workers!r})"
            )

    # oast.dns_domain if present must be a non-empty string
    dns_domain = cfg.get("oast", {}).get("dns_domain")
    if dns_domain is not None:
        if not isinstance(dns_domain, str) or not dns_domain.strip():
            issues.append(
                f"[Config] oast.dns_domain must be a non-empty string (got {dns_domain!r})"
            )

    return issues


def _resolve_config_path(path: str) -> Path:
    """config.json'u CWD'de değilse proje kökünde ara.

    Dosya yapısı: <project_root>/websecure/core/utils/config.py
    config.json:  <project_root>/config.json
    Bu yüzden 4 üst dizin == proje kökü.
    """
    p = Path(path)
    if p.exists():
        return p
    # websecure/core/utils/config.py → 4 üst = proje kökü
    project_root = Path(__file__).resolve().parent.parent.parent.parent
    candidate = project_root / path
    if candidate.exists():
        return candidate
    # Frozen (.exe) / kullanıcı override (CWD, user_data_dir, bundle): paths üzerinden çöz
    try:
        from websecure.core.paths import config_file as _config_file
        resolved = _config_file()
        if resolved.exists():
            return resolved
    except Exception as _swallowed:
        logging.getLogger(__name__).debug("%s yutuldu: %r", "core.utils.config._resolve_config_path", _swallowed)
    return p  # bulunamadıysa orijinali döndür, caller handle eder


def load_config(path: str = "config.json") -> Dict[str, Any]:
    p = _resolve_config_path(path)
    cfg = {}
    found = False
    if p.exists():
        found = True
        try:
            with p.open("r", encoding="utf-8") as f:
                cfg = json.load(f)
        except json.JSONDecodeError as e:
            logging.error(
                "config.json parse hatası — satır %d sütun %d: %s. "
                "Tüm tarayıcılar built-in defaults ile çalışacak.",
                e.lineno, e.colno, e.msg,
            )
        except Exception as e:
            logging.error("Config yüklenemedi (%s): %s — built-in defaults kullanılıyor.", path, e)

    # Versiyon uyarısını yalnızca dosya bulundu ama alan eksikse göster
    if found:
        _validate_version(cfg, str(p))
    _merge_local_overlay(cfg, p)

    # Run comprehensive validation; emit every warning found
    for msg in validate_config(cfg):
        logging.warning(msg)

    _apply_defaults(cfg)
    return cfg


LOCAL_OVERLAY_NAME = "config.local.json"


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """İç içe dict birleştirme: override kazanır, base'in diğer anahtarları korunur;
    dict olmayan değerler (listeler dahil) override'dakiyle değiştirilir. Girdileri
    değiştirmez, yeni dict döner. Tek kaynak: config katmanı + sihirbaz kaydı."""
    out = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = val
    return out


def _merge_local_overlay(cfg: Dict[str, Any], config_path: Path) -> None:
    """``config.json``'ın yanındaki gitignore'lu ``config.local.json``'ı üstüne yazar.

    Depo herkese açık: hedefe özel ayarlar (ör. ``scope.extra_hosts``'taki hedefin
    Supabase projesi) config.json'a yazılırsa hangi sitenin tarandığı sızar. Bu
    tür ayarlar yerel katmana konur. Bozuk katman yok sayılır (uyarıyla)."""
    local = config_path.with_name(LOCAL_OVERLAY_NAME)
    if not local.exists():
        return
    try:
        with local.open("r", encoding="utf-8") as f:
            over = json.load(f)
    except (OSError, ValueError) as e:
        logging.warning("[Config] %s okunamadı, yok sayılıyor: %s", local, e)
        return
    if not isinstance(over, dict):
        logging.warning("[Config] %s bir JSON nesnesi değil, yok sayılıyor.", local)
        return
    merged = deep_merge(cfg, over)
    cfg.clear()
    cfg.update(merged)
    logging.info("[Config] Yerel katman uygulandı: %s", local)


def _validate_version(cfg: Dict[str, Any], path: str) -> None:
    ver = cfg.get("version")
    if ver is None:
        logging.debug(
            "[Config] 'version' alanı bulunamadı (%s). "
            "config.json'a \"version\": \"1.0\" ekleyin.",
            path,
        )
        return
    try:
        parts = [int(x) for x in str(ver).split(".", 2)[:2]]
        if tuple(parts[:2]) > _SUPPORTED_SCHEMA_VERSION:
            logging.warning(
                "[Config] Config versiyonu (%s) bu WebSecure sürümünün desteklediğinden "
                "(%s) yüksek. Bilinmeyen alanlar görmezden gelinecek.",
                ver,
                ".".join(str(x) for x in _SUPPORTED_SCHEMA_VERSION),
            )
        else:
            logging.debug("[Config] Version %s OK.", ver)
    except (ValueError, TypeError):
        logging.warning("[Config] Geçersiz version formatı: %r (beklenen: '1.0')", ver)

def _apply_defaults(cfg: Dict[str, Any]) -> None:
    # HTTP Defaults
    http = cfg.setdefault("http", {})
    http.setdefault("timeout_seconds", 20)
    http.setdefault("retries", 2)
    http.setdefault("user_agent", "WebSecure/1.0")
    
    # Scanners Defaults
    cfg.setdefault("scanners", {})
    cfg.setdefault("mode", "normal")
    
    # Logging
    lg = cfg.setdefault("logging", {})
    lg.setdefault("level", "INFO")
    lg.setdefault("structured", True)



def get_logging_prefs(cfg: Mapping[str, Any]) -> Dict[str, Any]:
    return cfg.get("logging", {})

def apply_active_profile(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Kullanıcının config.json ``settings.profiles.<aktif>`` bloğundaki ``http``
    ayarlarını (timeout/retries) cfg["http"]'ye uygular.

    Profilin asıl etkisi (modüller, hız, araç ayarları) ProfileRegistry'dedir
    (core.profiles; scan_profile.apply_profile_by_name önce onu uygular). Aynı
    bloğun rps/concurrency/politeness_ms/modules alanlarını phases._hprofile
    doğrudan okur; burada kopyalanmaz.
    """
    settings = cfg.get("settings") or {}
    active_name = settings.get("scan_profile")
    node = ((settings.get("profiles") or {}).get(active_name) or {}) if active_name else {}
    http_over = node.get("http") if isinstance(node, dict) else None
    if not isinstance(http_over, dict) or not http_over:
        return cfg

    http_over = dict(http_over)
    # Profiller "timeout" yazar, HTTP katmanı "timeout_seconds" okur.
    if "timeout" in http_over:
        http_over.setdefault("timeout_seconds", http_over["timeout"])
        del http_over["timeout"]
    http_sec = cfg.get("http")
    if not isinstance(http_sec, dict):
        http_sec = cfg["http"] = {}
    http_sec.update(http_over)
    logging.info(f"[Config] settings.profiles.{active_name}.http uygulandı.")
    return cfg
