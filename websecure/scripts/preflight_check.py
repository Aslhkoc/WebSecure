"""
WebSecure Preflight Check

Modlar:
  * (varsayılan) ortam: tüm araçların gerçekten bulunup çalıştırılabilir olduğunu
    doğrular. Entegrasyon sınıflarının is_available() metodlarını kullanır —
    PATH'e değil, base._resolve_binary() mantığına dayanır.
  * ``--lint`` statik kapılar (geliştirici; GitHub CI'da da koşar): ruff (F, E9, B,
    C901≤50) + pyflakes + vulture (kök vulture_whitelist.py ile) + mypy (çekirdek
    modüller) + silent-swallow cırcırı. Hepsi 0 bulgu vermeli; biri bile kırmızıysa
    çıkış kodu 1. silent-swallow cırcırı (Madde 8 — kod sağlığı): tüm ağaçtaki
    ``try/except: pass`` + ``try/except: continue`` (ruff S110+S112) sayısı bir
    taban değerin (SILENT_SWALLOW_BASELINE) ÜSTÜNE çıkamaz — yeni sessiz yutma
    eklenemez ("sessiz failure imkansız" tasarımının regresyon kilidi). Mevcut
    yutmayı azaltınca tabanı düşür.
  * ``--gate`` regresyon kilidi: statik kapılar + pytest + benchmark (FP=0/FN=0).
    tests/ yalnız yereldir (herkese açık depoda yok) → yoksa o kapılar ATLANIR.
    pytest + benchmark yutulan-kod-hatası gözcüsü (core/swallow_watch) altında
    koşar: geniş except bir AttributeError/TypeError/NameError … yutarsa
    ``code-swallow`` kapısı kırmızı olur.
  * ``--install-hook`` ``.git/hooks/pre-push``'a ``--gate`` kilidini kurar:
    kırmızı kapı push'u durdurur.
Geliştirici araçları requirements.txt'te DEĞİL (son kullanıcıya gerekmez):
``pip install ruff pyflakes vulture mypy types-requests types-PyYAML pytest``.
"""
import argparse
import os
import sys
import socket
import logging
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger(__name__)


def _check_tool(label, cls_import_fn):
    try:
        wrapper = cls_import_fn()
        ok = wrapper.is_available()
        binary = getattr(wrapper, 'binary', '?')
        if ok:
            log.info(f"[OK] {label:15s} -> {binary}")
        else:
            log.error(f"[FAIL] {label:15s} -> binary bulunamadi")
        return ok
    except Exception as e:
        log.error(f"[ERR] {label:15s} -> {e}")
        return False


def _check_port(host, port, label):
    try:
        with socket.create_connection((host, port), timeout=2):
            log.info(f"[OK] {label:15s} -> {host}:{port} dinleniyor")
            return True
    except Exception:
        log.warning(f"[WARN] {label:15s} -> {host}:{port} kapali")
        return False


def _check_playwright():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True)
            ver = b.version
            b.close()
        log.info(f"[OK] {'chromium':15s} -> playwright chromium v{ver}")
        return True
    except Exception as e:
        log.error(f"[FAIL] {'chromium':15s} -> {e}")
        return False


def _check_wordlists():
    from pathlib import Path
    base = Path(__file__).resolve().parent.parent / "wordlists"
    required = ["dirs.txt", "files.txt", "params.txt", "subdomains.txt"]
    all_ok = True
    for f in required:
        p = base / f
        if p.exists():
            log.info(f"[OK] wordlist/{f}")
        else:
            log.error(f"[FAIL] wordlist/{f} eksik")
            all_ok = False
    return all_ok


# ---------------------------------------------------------------------------
# Kapılar: statik (--lint) + regresyon (--gate) + yerel pre-push kilidi
# ---------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# mypy'nin temiz tutulduğu çekirdek. Genişletirken önce hedefi temizle, sonra ekle.
MYPY_CORE_TARGETS: Tuple[str, ...] = (
    "websecure/scanners/base.py",
    "websecure/core/http",
    "websecure/core/reporting",
    "websecure/core/phases",
)

# Karmaşıklık tavanı: O3 sonrası en yüksek C901 = 48. Tavanı aşan fonksiyon kapıyı kırar.
MAX_COMPLEXITY = 50


@dataclass(frozen=True)
class Gate:
    """Tek bir kapı: depo kökünde `python <argv>` koşar.

    silent_ok=True  → geçmek için 0 çıkış + HİÇ çıktı (lint araçları).
    silent_ok=False → geçmek için yalnız 0 çıkış (pytest, benchmark).
    needs           → bu yol yoksa kapı ATLANIR (tests/ herkese açık klonda yok).
    watch=True      → kapı yutulan-kod-hatası gözcüsü altında koşar (code-swallow).
    """
    label: str
    argv: Tuple[str, ...]
    package: str = ""
    silent_ok: bool = True
    needs: str = ""
    timeout: int = 900
    watch: bool = False


STATIC_GATES: Tuple[Gate, ...] = (
    Gate("ruff", ("-m", "ruff", "check", "websecure", "--select", "F,E9,B,C901",
                  "--config", f"lint.mccabe.max-complexity={MAX_COMPLEXITY}",
                  "--output-format", "concise", "--no-cache", "--quiet"), "ruff"),
    Gate("pyflakes", ("-m", "pyflakes", "websecure"), "pyflakes"),
    # tests/ .gitignore'da → GitHub CI onları görmez. Yerelde de hariç tutulur ki
    # yalnız testte kullanılan kod yerelde "kullanılıyor" sayılıp CI'da kırmızı
    # olmasın (2026-12-12: by_category 30 push boyunca CI'yı düşürdü, yerel yeşildi).
    Gate("vulture", ("-m", "vulture", "websecure", "vulture_whitelist.py",
                     "--exclude", "*/tests/*,*\\tests\\*"), "vulture"),
    Gate("mypy", ("-m", "mypy", "--ignore-missing-imports", "--follow-imports=silent",
                  "--no-error-summary", *MYPY_CORE_TARGETS), "mypy"),
)

# Testler yalnız yerelde (tests/ .gitignore'da — herkese açık depo). e2e_gate (~35 dk)
# bilinçli olarak dışarıda: tarayıcı/runner değişikliğinde elle koşulur.
REGRESSION_GATES: Tuple[Gate, ...] = (
    Gate("pytest", ("-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore"),
         "pytest", silent_ok=False, needs="tests", watch=True),
    Gate("benchmark", ("tests/benchmark/run_benchmark.py",),
         silent_ok=False, needs="tests/benchmark/run_benchmark.py", watch=True),
)


def _swallow_report(label: str) -> Path:
    """Gözcülü kapının yutma raporu (depo dışında, geçici dizinde)."""
    return Path(tempfile.gettempdir()) / "websecure_swallow" / f"{label}.json"


def _run_gate(gate: Gate) -> Optional[bool]:
    """Kapıyı koş → True geçti / False kaldı / None atlandı."""
    label = gate.label
    if gate.needs and not (_REPO_ROOT / gate.needs).exists():
        log.warning(f"[SKIP] {label:10s} -> {gate.needs} yok (yerel test paketi bu klonda değil)")
        return None
    argv: Tuple[str, ...] = gate.argv
    if gate.watch:
        report = _swallow_report(label)
        report.parent.mkdir(parents=True, exist_ok=True)
        report.unlink(missing_ok=True)  # eski koşunun raporu yanlış "temiz" demesin
        argv = ("-m", "websecure.core.swallow_watch", "--out", str(report), "--", *argv)
    try:
        proc = subprocess.run(
            [sys.executable, *argv], cwd=_REPO_ROOT, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=gate.timeout,
        )
    except subprocess.TimeoutExpired:
        log.error(f"[FAIL] {label:10s} -> {gate.timeout}s içinde bitmedi")
        return False
    out = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0 and gate.package and f"No module named {gate.package}" in out:
        log.error(f"[FAIL] {label:10s} -> kurulu değil (pip install {gate.package})")
        return False
    lines: List[str] = [ln for ln in out.splitlines() if ln.strip()]
    if proc.returncode == 0 and (not gate.silent_ok or not lines):
        log.info(f"[OK] {label:10s} -> geçti")
        return True
    log.error(f"[FAIL] {label:10s} -> rc={proc.returncode}, {len(lines)} satır çıktı")
    shown = lines[:40] if gate.silent_ok else lines[-40:]  # test çıktısında özet sondadır
    if len(lines) > len(shown):
        print(f"         ... ({len(lines) - len(shown)} satır gizlendi)")
    for ln in shown:
        print(f"         {ln}")
    return False


# Madde 8 (kod sağlığı) — sessiz-yutma cırcırı. Tüm `websecure` ağacındaki
# `try/except: pass` (S110) + `try/except: continue` (S112) toplamı bu değeri
# AŞAMAZ. Yeni sessiz yutma eklemek yerine `logger.debug(..., exc_info=True)` /
# anlamlı işlem ekleyin. Mevcut yutmayı gerçekten azaltınca bu tabanı DÜŞÜRÜN
# (asla yükseltmeyin — tek yön cırcırı).
SILENT_SWALLOW_BASELINE = 0


def _count_ruff_rules(rules: Sequence[str]) -> Optional[int]:
    """`websecure` genelinde verilen ruff kurallarının ihlal sayısı; ruff yoksa None."""
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", "websecure",
             "--select", ",".join(rules), "--output-format", "concise",
             "--no-cache", "-q"],
            cwd=_REPO_ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=300,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode not in (0, 1):  # ruff: 0=temiz, 1=ihlal bulundu (ikisi de beklenir)
        return None
    return sum(1 for ln in proc.stdout.splitlines()
               if any(f" {r} " in ln for r in rules))


def count_silent_swallows() -> Optional[int]:
    """`websecure` genelinde S110+S112 (sessiz yutma) sayısı; ruff yoksa None."""
    return _count_ruff_rules(("S110", "S112"))


# Yeni liste Madde 5 — geniş ``except Exception`` (BLE001) cırcırı: sayı yalnız
# azalabilir. Yeni kodda beklenen istisnayı adıyla yakalayın (requests.RequestException,
# ValueError …); geniş yakalama zorunluysa mevcut bir yeri daraltarak yer açın.
BROAD_EXCEPT_BASELINE = 1369


def run_broad_except_ratchet() -> Optional[bool]:
    n = _count_ruff_rules(("BLE001",))
    if n is None:
        log.warning("[SKIP] broad-except -> ruff yok/sayılamadı")
        return None
    if n <= BROAD_EXCEPT_BASELINE:
        extra = "" if n == BROAD_EXCEPT_BASELINE else f" (taban {BROAD_EXCEPT_BASELINE}'e düşürülebilir)"
        log.info(f"[OK] {'broad-except':10s} -> {n} <= {BROAD_EXCEPT_BASELINE}{extra}")
        return True
    log.error(f"[FAIL] broad-except -> {n} > {BROAD_EXCEPT_BASELINE}: +{n - BROAD_EXCEPT_BASELINE} "
              f"yeni 'except Exception'. Beklenen istisnayı adıyla yakalayın.")
    return False


def run_silent_swallow_ratchet() -> Optional[bool]:
    """Sessiz-yutma cırcırı: sayı tabanı aşarsa kırmızı. ruff yoksa atlanır."""
    n = count_silent_swallows()
    if n is None:
        log.warning("[SKIP] silent-swallow -> ruff yok/sayılamadı")
        return None
    if n <= SILENT_SWALLOW_BASELINE:
        extra = "" if n == SILENT_SWALLOW_BASELINE else f" (taban {SILENT_SWALLOW_BASELINE}'e düşürülebilir)"
        log.info(f"[OK] {'silent-swallow':10s} -> {n} <= {SILENT_SWALLOW_BASELINE}{extra}")
        return True
    log.error(
        f"[FAIL] silent-swallow -> {n} > {SILENT_SWALLOW_BASELINE}: "
        f"+{n - SILENT_SWALLOW_BASELINE} yeni try/except:pass|continue. "
        f"logger.debug(..., exc_info=True) ya da anlamlı işlem ekleyin."
    )
    return False


# Yeni liste Madde 5 — kayıtsız geniş except cırcırı. ``except Exception`` gövdesi
# hiçbir iz bırakmadan varsayılan döndürüyor/atıyorsa (log yok, raise yok) hata
# sessiz yutmayla aynıdır: S110/S112 bunu görmez (gövde ``pass`` değil). Taban 0.
QUIET_BROAD_BASELINE = 0
_SURFACE_CALLS = frozenset({"debug", "info", "warning", "warn", "error", "exception",
                            "critical", "log", "print", "add_result", "report_finding",
                            "_report_phase_error"})


def quiet_broad_handlers() -> List[Tuple[str, int]]:
    """``websecure`` altında gövdesinde log/raise olmayan ``except Exception`` yerleri."""
    import ast
    out: List[Tuple[str, int]] = []
    for path in sorted((_REPO_ROOT / "websecure").rglob("*.py")):
        if "tests" in path.relative_to(_REPO_ROOT).parts:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.ExceptHandler) and node.type is not None
                    and ast.unparse(node.type) in ("Exception", "BaseException")):
                continue
            inner = [n for s in node.body for n in ast.walk(s)]
            if any(isinstance(n, ast.Raise) for n in inner):
                continue
            if any(isinstance(n, ast.Call) and ast.unparse(n.func).split(".")[-1] in _SURFACE_CALLS
                   for n in inner):
                continue
            out.append((str(path), node.lineno))
    return out


def run_quiet_broad_ratchet() -> Optional[bool]:
    """Kayıtsız geniş except cırcırı: sayı tabanı aşarsa kırmızı."""
    found = quiet_broad_handlers()
    if len(found) <= QUIET_BROAD_BASELINE:
        log.info(f"[OK] {'quiet-broad':10s} -> {len(found)} <= {QUIET_BROAD_BASELINE}")
        return True
    log.error(f"[FAIL] quiet-broad -> {len(found)} > {QUIET_BROAD_BASELINE}: iz bırakmayan "
              f"'except Exception' (log/raise yok). logger.debug(...) ekleyin ya da daraltın.")
    for p, ln in found[:10]:
        print(f"         {Path(p).relative_to(_REPO_ROOT)}:{ln}")
    return False


# Yeni liste Madde 6 — modül yükleme kapısı. tests/ herkese açık depoda olmadığından
# CI'da pytest koşamaz; bu kapı test dosyası gerektirmeden her ``websecure.*`` modülünü
# ayrı bir süreçte içe aktarır. Döngüsel içe aktarım (dosya bölme), silinen ad, yazım
# hatası → kırmızı. Kurulu olmayan İSTEĞE BAĞLI dış paket (ModuleNotFoundError, ad
# websecure.* değil) kırmızı sayılmaz, yalnız listelenir.
_IMPORT_SMOKE_CODE = r"""
import importlib, json, pkgutil, sys
import websecure
fail, optional, n = [], [], 0
for m in pkgutil.walk_packages(websecure.__path__, "websecure."):
    if ".tests" in m.name or m.name.endswith("__main__"):
        continue
    n += 1
    try:
        importlib.import_module(m.name)
    except SystemExit:
        pass
    except ModuleNotFoundError as e:
        if (e.name or "").split(".")[0] == "websecure":
            fail.append([m.name, repr(e)[:200]])
        else:
            optional.append([m.name, e.name])
    except BaseException as e:
        fail.append([m.name, repr(e)[:200]])
print(json.dumps({"n": n, "fail": fail, "optional": optional}))
"""


def run_import_smoke() -> Optional[bool]:
    """Her ``websecure.*`` modülünü ayrı süreçte içe aktar; websecure kaynaklı hata → kırmızı."""
    import json
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _IMPORT_SMOKE_CODE],
            cwd=_REPO_ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=600,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        log.error(f"[FAIL] import-smoke -> çalıştırılamadı: {exc!r}")
        return False
    last = (proc.stdout.strip().splitlines() or [""])[-1]
    try:
        data = json.loads(last)
    except ValueError:
        log.error(f"[FAIL] import-smoke -> çıktı okunamadı (rc={proc.returncode}): "
                  f"{(proc.stderr or proc.stdout)[-400:]}")
        return False
    for mod, dep in data["optional"]:
        log.info(f"         (isteğe bağlı paket yok: {dep} -> {mod} yüklenmedi)")
    if data["fail"]:
        log.error(f"[FAIL] import-smoke -> {len(data['fail'])}/{data['n']} modül yüklenemedi")
        for mod, err in data["fail"][:15]:
            print(f"         {mod}: {err}")
        return False
    opt = f" ({len(data['optional'])} isteğe bağlı paket eksik)" if data["optional"] else ""
    log.info(f"[OK] {'import-smoke':10s} -> {data['n'] - len(data['optional'])}/{data['n']} "
             f"modül yüklendi{opt}")
    return True


# Yutulan kod hatası kapısı. pytest + benchmark ``websecure.core.swallow_watch``
# altında koşar: geniş ``except Exception`` bir PROGRAMLAMA hatasını (AttributeError,
# TypeError, NameError …) yutarsa kayıt düşer ve push durur. Bilinçli kabul edilen
# yer buraya "dosya:satır|Tür" → gerekçe olarak eklenir (boş tutmak hedeftir).
SWALLOW_ALLOWLIST: Dict[str, str] = {}


def run_code_swallow_check(gates: Sequence[Gate],
                           ran: Dict[str, Optional[bool]]) -> Optional[bool]:
    """Gözcülü kapıların raporlarını oku; izin listesinde olmayan yutma → kırmızı."""
    import json
    watched = [g for g in gates if g.watch and ran.get(g.label) is not None]
    if not watched:
        return None
    found: Dict[str, dict] = {}
    for gate in watched:
        report = _swallow_report(gate.label)
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.error(f"[FAIL] code-swallow -> {gate.label} gözcü raporu yok/bozuk ({report})")
            return False
        if not data.get("available"):
            log.warning(f"[SKIP] code-swallow -> {gate.label}: sys.monitoring yok (Python 3.12+ gerekir)")
            continue
        for rec in data.get("records") or []:
            key = f"{rec['handler']}|{rec['exc_type']}"
            if key not in SWALLOW_ALLOWLIST:
                found.setdefault(key, {**rec, "gate": gate.label})
    if not found:
        log.info(f"[OK] {'code-swallow':10s} -> geniş except'te yutulan kod hatası yok")
        return True
    log.error(f"[FAIL] code-swallow -> {len(found)} yerde geniş except kod hatası yuttu. "
              f"Hatayı düzeltin ya da except'i daraltın (bilinçliyse SWALLOW_ALLOWLIST).")
    for rec in list(found.values())[:15]:
        print(f"         {rec['handler']} {rec['exc_type']} x{rec['count']} [{rec['gate']}] "
              f"kaynak {rec['origin']}: {rec['message'][:140]}")
    return False


_EXTRA_CHECKS = (("silent-swallow", run_silent_swallow_ratchet),
                 ("quiet-broad", run_quiet_broad_ratchet),
                 ("broad-except", run_broad_except_ratchet),
                 ("import-smoke", run_import_smoke))


def _run_gates(title: str, gates: Sequence[Gate]) -> bool:
    print(f"\n=== WebSecure {title} ===\n", flush=True)
    # Kapılar kısa devre YAPMAZ: tek koşuda tüm kırmızılar görünsün.
    results: Dict[str, Optional[bool]] = {gate.label: _run_gate(gate) for gate in gates}
    for label, check in _EXTRA_CHECKS:
        results[label] = check()
    if any(g.watch for g in gates):
        results["code-swallow"] = run_code_swallow_check(gates, results)
    return _print_summary(results)


def run_static_gates() -> bool:
    return _run_gates("Statik Kapılar", STATIC_GATES)


def run_regression_gate() -> bool:
    """Push öncesi kilit: statik kapılar + pytest + benchmark (FP=0/FN=0)."""
    return _run_gates("Regresyon Kilidi", (*STATIC_GATES, *REGRESSION_GATES))


_HOOK_MARKER = "# websecure-regression-lock"


def install_pre_push_hook() -> bool:
    """`.git/hooks/pre-push` → her push'ta run_regression_gate; kırmızıysa push durur.

    Başkasına ait (işaretsiz) bir pre-push hook varsa ÜZERİNE YAZILMAZ.
    """
    git_dir = _REPO_ROOT / ".git"
    if not git_dir.is_dir():
        log.error("[FAIL] .git dizini yok — hook yalnız git klonunda kurulur")
        return False
    hook = git_dir / "hooks" / "pre-push"
    if hook.exists() and _HOOK_MARKER not in hook.read_text(encoding="utf-8", errors="replace"):
        log.error(f"[FAIL] {hook} başka bir hook içeriyor — elle birleştirin")
        return False
    py = Path(sys.executable).as_posix()
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(
        "#!/bin/sh\n"
        f"{_HOOK_MARKER}\n"
        "# preflight_check.py --install-hook tarafından yazıldı. Kırmızı kapı push'u durdurur.\n"
        f'exec "{py}" websecure/scripts/preflight_check.py --gate\n',
        encoding="utf-8", newline="\n",
    )
    try:
        hook.chmod(0o755)
    except OSError:
        pass  # Windows: Git for Windows sh hook'u izinsiz de çalıştırır
    log.info(f"[OK] pre-push kilidi kuruldu -> {hook}")
    return True


def _print_summary(results: Dict[str, Optional[bool]]) -> bool:
    """True/False = geçti/kaldı, None = atlandı (atlanan kapı kırmızı sayılmaz)."""
    print("\n=== OZET ===")
    ok_count = sum(1 for v in results.values() if v is True)
    fail_count = sum(1 for v in results.values() if v is False)
    skip_count = len(results) - ok_count - fail_count
    for name, ok in results.items():
        status = "SKIP" if ok is None else ("OK  " if ok else "FAIL")
        print(f"  [{status}] {name}")
    print(f"\n{ok_count}/{len(results)} hazir", end="")
    if skip_count:
        print(f", {skip_count} atlandi", end="")
    if fail_count:
        print(f", {fail_count} eksik/calismiyor")
    else:
        print(" -- tumü hazir!")
    print()
    return fail_count == 0


# ---------------------------------------------------------------------------
# Ortam kontrolü (varsayılan)
# ---------------------------------------------------------------------------

def check_environment() -> bool:
    print("\n=== WebSecure Preflight Check ===\n")

    results: Dict[str, bool] = {}

    # Harici araclar (entegrasyon siniflari uzerinden)
    print("[+] Harici Araclar:")
    from websecure.integrations.nmap import NmapWrapper
    from websecure.integrations.amass import AmassWrapper, SubfinderIntegration
    from websecure.integrations.ffuf import FFUFWrapper, FeroxbusterWrapper
    from websecure.integrations.httpx_runner import HttpxWrapper
    from websecure.integrations.katana import KatanaWrapper
    from websecure.integrations.nuclei import NucleiWrapper
    from websecure.integrations.dalfox import DalfoxWrapper
    from websecure.integrations.sqlmap import SQLMapWrapper

    results['nmap']        = _check_tool('nmap',        NmapWrapper)
    results['amass']       = _check_tool('amass',       AmassWrapper)
    results['subfinder']   = _check_tool('subfinder',   SubfinderIntegration)
    results['ffuf']        = _check_tool('ffuf',        FFUFWrapper)
    results['feroxbuster'] = _check_tool('feroxbuster', FeroxbusterWrapper)
    results['httpx']       = _check_tool('httpx',       HttpxWrapper)
    results['katana']      = _check_tool('katana',      KatanaWrapper)
    results['nuclei']      = _check_tool('nuclei',      NucleiWrapper)
    results['dalfox']      = _check_tool('dalfox',      DalfoxWrapper)
    results['sqlmap']      = _check_tool('sqlmap',      SQLMapWrapper)

    # Playwright / Chromium
    print("\n[+] Tarayici (DOM XSS / JS tarama):")
    results['chromium'] = _check_playwright()

    # Tor
    print("\n[+] Tor / Proxy:")
    tor_ok = (
        _check_port("127.0.0.1", 9050, "tor(socks5)") or
        _check_port("127.0.0.1", 9150, "tor-browser") or
        _check_port("127.0.0.1", 9151, "tor-control")
    )
    results['tor'] = tor_ok
    if not tor_ok:
        log.warning("  Tor servisi calismiyor — Tor gerektiren taramalar atlanacak.")

    # Wordlist'ler
    print("\n[+] Wordlistler:")
    results['wordlists'] = _check_wordlists()

    return _print_summary(results)


def main(argv: Optional[Sequence[str]] = None) -> bool:
    parser = argparse.ArgumentParser(description="WebSecure ön-kontrol")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--lint", action="store_true",
                      help="statik kapılar (ruff/pyflakes/vulture/mypy)")
    mode.add_argument("--gate", action="store_true",
                      help="regresyon kilidi: statik kapılar + pytest + benchmark")
    mode.add_argument("--install-hook", action="store_true",
                      help="--gate'i .git/hooks/pre-push kilidi olarak kur")
    args = parser.parse_args(argv)
    # Windows cp1254 konsolu (ve pre-push hook) kapı çıktısındaki '�' gibi
    # karakterleri basamayınca kapı UnicodeEncodeError ile ÇÖKÜYORDU (sonuç yerine
    # traceback) → kodlanamayan karakter '?' olsun, kapı hükmü her zaman yazılsın.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    if args.install_hook:
        return install_pre_push_hook()
    if args.gate:
        return run_regression_gate()
    return run_static_gates() if args.lint else check_environment()

if __name__ == "__main__":
    ok = main()
    sys.exit(0 if ok else 1)
