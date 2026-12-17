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
    """
    label: str
    argv: Tuple[str, ...]
    package: str = ""
    silent_ok: bool = True
    needs: str = ""
    timeout: int = 900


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
         "pytest", silent_ok=False, needs="tests"),
    Gate("benchmark", ("tests/benchmark/run_benchmark.py",),
         silent_ok=False, needs="tests/benchmark/run_benchmark.py"),
)


def _run_gate(gate: Gate) -> Optional[bool]:
    """Kapıyı koş → True geçti / False kaldı / None atlandı."""
    label = gate.label
    if gate.needs and not (_REPO_ROOT / gate.needs).exists():
        log.warning(f"[SKIP] {label:10s} -> {gate.needs} yok (yerel test paketi bu klonda değil)")
        return None
    try:
        proc = subprocess.run(
            [sys.executable, *gate.argv], cwd=_REPO_ROOT, capture_output=True,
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
SILENT_SWALLOW_BASELINE = 161


def count_silent_swallows() -> Optional[int]:
    """`websecure` genelinde S110+S112 (sessiz yutma) sayısı; ruff yoksa None."""
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", "websecure",
             "--select", "S110,S112", "--output-format", "concise",
             "--no-cache", "-q"],
            cwd=_REPO_ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=300,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode not in (0, 1):  # ruff: 0=temiz, 1=ihlal bulundu (ikisi de beklenir)
        return None
    return sum(1 for ln in proc.stdout.splitlines()
               if " S110 " in ln or " S112 " in ln)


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


_EXTRA_CHECKS = (("silent-swallow", run_silent_swallow_ratchet),)


def _run_gates(title: str, gates: Sequence[Gate]) -> bool:
    print(f"\n=== WebSecure {title} ===\n", flush=True)
    # Kapılar kısa devre YAPMAZ: tek koşuda tüm kırmızılar görünsün.
    results: Dict[str, Optional[bool]] = {gate.label: _run_gate(gate) for gate in gates}
    for label, check in _EXTRA_CHECKS:
        results[label] = check()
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
