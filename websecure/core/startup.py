# -*- coding: utf-8 -*-
"""
websecure.core.startup
-----------------------
Scan startup checks: dependency verification and auto-installation.

All _ensure_* functions are collected here so main.py stays lean.
Each function is self-contained, prints progress, and returns bool.

Auto-install coverage:
  Go binaries  : nuclei, httpx, katana, subfinder, dalfox, ffuf,
                 feroxbuster, amass, interactsh-client
  System tools : nmap (OS package manager instructions), sqlmap (git clone)
  Python deps  : playwright, curl_cffi
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
import threading
import time
import subprocess
import urllib.request
from pathlib import Path
from typing import Optional

from websecure.core.platform_compat import (
    binary_name as _bin_name,
    github_release_info as _platform_info,
    extract_binary_from_archive as _extract_binary,
)
from websecure.core import paths as _paths

# Yazılabilir tools/drivers kökü. Kaynak modda proje köküdür (eski davranış);
# dondurulmuş .exe içinde kullanıcı veri dizinine (user_data_dir) yönlenir.
_ROOT = _paths.writable_root()


# ---------------------------------------------------------------------------
# Go binary registry
# ---------------------------------------------------------------------------

# os_name / arch aliases — different tools use different naming conventions
# in their GitHub release asset filenames.
_OS_ALIASES: dict[str, list[str]] = {
    "linux":   ["linux"],
    "darwin":  ["darwin", "macos", "osx", "apple"],
    "windows": ["windows", "win"],
}
_ARCH_ALIASES: dict[str, list[str]] = {
    "amd64": ["amd64", "x86_64", "x64"],
    "arm64": ["arm64", "aarch64"],
    "386":   ["386", "i386", "i686"],
}

# tool_key -> {repo, bin, dest_subdir}
# dest_subdir is relative to _ROOT
_GO_TOOLS: dict[str, dict] = {
    "nuclei":      {"repo": "projectdiscovery/nuclei",     "bin": "nuclei",            "dest": "tools/nuclei"},
    "httpx":       {"repo": "projectdiscovery/httpx",      "bin": "httpx",             "dest": "tools/httpx"},
    "katana":      {"repo": "projectdiscovery/katana",     "bin": "katana",            "dest": "tools/katana"},
    "subfinder":   {"repo": "projectdiscovery/subfinder",  "bin": "subfinder",         "dest": "tools/subfinder"},
    "dalfox":      {"repo": "hahwul/dalfox",               "bin": "dalfox",            "dest": "tools/dalfox"},
    "ffuf":        {"repo": "ffuf/ffuf",                   "bin": "ffuf",              "dest": "tools/ffuf"},
    "feroxbuster": {"repo": "epi052/feroxbuster",          "bin": "feroxbuster",       "dest": "tools/feroxbuster"},
    "amass":       {"repo": "owasp-amass/amass",           "bin": "amass",             "dest": "tools/amass"},
    "interactsh":  {"repo": "projectdiscovery/interactsh", "bin": "interactsh-client", "dest": "drivers"},
}


# ---------------------------------------------------------------------------
# Generic Go binary downloader
# ---------------------------------------------------------------------------

def _asset_matches(filename: str, os_name: str, arch: str) -> bool:
    """
    Returns True if *filename* (lower-cased) contains at least one alias
    for both the OS and the architecture.

    Handles edge cases:
      dalfox   → Linux_x86_64 / macOS_x86_64
      ferox    → x86_64-unknown-linux-musl / apple-darwin
      ffuf     → linux_amd64
      nuclei   → linux_amd64
    """
    fname = filename.lower()
    os_match   = any(alias in fname for alias in _OS_ALIASES.get(os_name, [os_name]))
    arch_match = any(alias in fname for alias in _ARCH_ALIASES.get(arch, [arch]))
    return os_match and arch_match


def _download_go_binary(
    tool_key: str,
    *,
    silent: bool = False,
) -> bool:
    """
    Downloads the correct platform binary from GitHub releases.

    Steps
    -----
    1. GET /repos/{owner}/{repo}/releases/latest  (GitHub API)
    2. Find asset whose filename matches current OS + arch
       (.zip preferred over .tar.gz)
    3. Download archive → tools/{tool}/
    4. Extract binary via platform_compat.extract_binary_from_archive()
    5. Clean up archive

    Returns True on success, False on any failure.
    """
    spec = _GO_TOOLS.get(tool_key)
    if not spec:
        return False

    os_name, arch = _platform_info()
    bin_base  = spec["bin"]
    native    = _bin_name(bin_base)        # "nuclei" or "nuclei.exe"
    dest_dir  = _ROOT / spec["dest"]
    dest_path = dest_dir / native

    if not silent:
        print(f"[*] {bin_base} bulunamadı. GitHub'dan indiriliyor ({os_name}/{arch})…")

    try:
        api_url = f"https://api.github.com/repos/{spec['repo']}/releases/latest"
        with urllib.request.urlopen(api_url, timeout=15) as r:
            data = json.loads(r.read())

        # Prefer .zip, then .tar.gz
        asset_url: Optional[str] = None
        for ext in (".zip", ".tar.gz"):
            asset_url = next(
                (
                    a["browser_download_url"]
                    for a in data.get("assets", [])
                    if _asset_matches(a["name"], os_name, arch)
                    and a["name"].endswith(ext)
                    # Exclude checksums / sbom / pem files
                    and not any(s in a["name"].lower()
                                for s in ("sha256", "md5", "sbom", ".pem", ".sig"))
                ),
                None,
            )
            if asset_url:
                break

        if not asset_url:
            if not silent:
                print(
                    f"[!] {bin_base}: {os_name}/{arch} için asset bulunamadı.\n"
                    f"    Elle indirin: https://github.com/{spec['repo']}/releases"
                )
            return False

        archive_name = asset_url.split("/")[-1]
        archive_path = dest_dir / archive_name
        dest_dir.mkdir(parents=True, exist_ok=True)

        if not silent:
            print(f"    ↓ {archive_name}")
        urllib.request.urlretrieve(asset_url, archive_path)

        ok = _extract_binary(archive_path, dest_path, bin_base)
        archive_path.unlink(missing_ok=True)

        if not ok:
            if not silent:
                print(f"[!] {bin_base}: binary arşivden çıkarılamadı.")
            return False

        if not silent:
            print(f"[+] {bin_base} kuruldu → {dest_path}")
        return True

    except Exception as exc:
        if not silent:
            print(f"[!] {bin_base} indirme hatası: {exc}")
        return False


def _ensure_go_binary(tool_key: str) -> bool:
    """
    Ensures that the Go binary for *tool_key* is available.

    Discovery order
    ---------------
    1. System PATH (shutil.which)
    2. tools/<tool>/<bin>[.exe]  or  drivers/<bin>[.exe]
    3. Auto-download from GitHub releases
    """
    spec = _GO_TOOLS.get(tool_key)
    if not spec:
        return False

    bin_base = spec["bin"]
    native   = _bin_name(bin_base)

    # httpx özel: Kali/Debian'da PATH'taki 'httpx' Python httpx CLI'sidir
    # (python3-httpx). Salt "PATH'ta var" kontrolü indirmeyi atlatıp httpx'i
    # sessizce devre dışı bırakıyordu → Go httpx'i doğrulayarak ara.
    if tool_key == "httpx":
        try:
            from websecure.integrations.httpx_runner import find_go_httpx
            if find_go_httpx():
                return True
        except Exception:
            pass  # doğrulama yapılamadı → güvenli yol: Go httpx'i indir
        return _download_go_binary(tool_key)

    # 1. PATH
    if shutil.which(bin_base) or (native != bin_base and shutil.which(native)):
        return True

    # 2. tools/ / drivers/
    dest_dir = _ROOT / spec["dest"]
    for candidate in (dest_dir / native, dest_dir / bin_base):
        if candidate.exists():
            return True

    # 3. Download
    return _download_go_binary(tool_key)


# ---------------------------------------------------------------------------
# nmap — system package (not a portable Go binary)
# ---------------------------------------------------------------------------

_NMAP_INSTALL_HINTS: dict[str, str] = {
    "linux":   (
        "  Ubuntu/Debian : sudo apt-get install -y nmap\n"
        "  Fedora/RHEL   : sudo dnf install -y nmap\n"
        "  Arch          : sudo pacman -S nmap\n"
        "  Alpine        : apk add nmap"
    ),
    "darwin":  "  macOS (Homebrew): brew install nmap",
    "windows": (
        "  winget : winget install Insecure.Nmap\n"
        "  choco  : choco install nmap\n"
        "  Manuel : https://nmap.org/download.html"
    ),
}


def ensure_nmap() -> bool:
    """
    Returns True if nmap is on PATH.
    If not found, prints OS-specific installation instructions.
    """
    if shutil.which("nmap"):
        return True

    import platform as _plat
    sys_key = {"Windows": "windows", "Darwin": "darwin"}.get(_plat.system(), "linux")
    hint = _NMAP_INSTALL_HINTS.get(sys_key, _NMAP_INSTALL_HINTS["linux"])

    print(
        f"[!] nmap bulunamadı. Port tarama ve servis tespiti devre dışı.\n"
        f"    Kurulum:\n{hint}"
    )
    return False


# ---------------------------------------------------------------------------
# Python/system dependencies
# ---------------------------------------------------------------------------

def ensure_playwright_chromium() -> bool:
    """
    Playwright kurulu ve chromium binary'si mevcut olduğunu kontrol eder.
    Eksikse otomatik olarak 'playwright install chromium' çalıştırır.
    """
    if importlib.util.find_spec("playwright") is None:
        if _paths.is_frozen():
            print("[!] Playwright bu .exe build'inde paketlenmedi. DOM XSS taraması devre dışı.")
            return False
        print("[!] Playwright kurulu değil. Kuruluyor: pip install playwright")
        try:
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "playwright"],
                check=True, capture_output=True,
            )
        except subprocess.CalledProcessError as exc:
            print(f"[!] playwright kurulumu başarısız: {exc}. XSS DOM doğrulaması devre dışı.")
            return False

    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        if _paths.is_frozen():
            print("[*] Playwright chromium tarayıcısı bulunamadı.")
            print("    Kurmak için bir kez (ayrı Python ile): playwright install chromium")
            print("[!] DOM XSS doğrulaması bu taramada devre dışı.")
            return False
        print("[*] Playwright chromium binary bulunamadı. Kuruluyor…")
        try:
            subprocess.run(
                [sys.executable, "-m", "playwright", "install", "chromium"],
                check=True, capture_output=True, text=True, timeout=300,
            )
            print("[+] Playwright chromium kuruldu.")
            return True
        except Exception as exc:
            print(f"[!] playwright install chromium başarısız: {exc}")
            print("[!] XSS DOM doğrulaması bu taramada devre dışı.")
            return False


def ensure_curl_cffi() -> bool:
    """curl_cffi kurulu değilse otomatik kurar (JA3/JA4 TLS taklidi için)."""
    if importlib.util.find_spec("curl_cffi") is not None:
        return True
    if _paths.is_frozen():
        print("[*] curl_cffi bu .exe build'inde yok; requests/tls-client fallback kullanılacak.")
        return False
    print("[*] curl_cffi kuruluyor (TLS parmak izi gizleme)…")
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "curl_cffi"],
            check=True, capture_output=True, timeout=120,
        )
        print("[+] curl_cffi kuruldu.")
        return True
    except Exception as exc:
        print(f"[!] curl_cffi kurulamadı: {exc}")
        return False


# ---------------------------------------------------------------------------
# interactsh — special: needs to be launched + token captured
# ---------------------------------------------------------------------------

def _drain_stream(stream) -> None:
    """Alt sürecin stdout'unu sürekli boşalt. Okunmayan PIPE dolunca (Windows'ta
    ~64 KB) yazan süreç bloke olur — interactsh-client poll etmeyi bırakır."""
    try:
        for _ in iter(stream.readline, ""):
            pass
    except Exception:
        pass


def _stop_proc(proc) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _bind_interactsh_lifetime(proc) -> None:
    """interactsh-client'ı tarama sürecine bağla: süreç çıkışında (atexit) ve
    Ctrl+C'de (alt-süreç kaydı) sonlandırılır. Eskiden hiç kapatılmıyordu →
    Windows'ta her taramadan sonra öksüz bir istemci OAST sunucusunu poll etmeye
    devam ediyordu."""
    import atexit
    atexit.register(_stop_proc, proc)
    try:
        from websecure.core.phases._procs import register_child_proc
        register_child_proc(proc, phase="oast_session")
    except Exception:
        pass


def _interactsh_command(exe_path: Path, out_path: Path, ic_cfg: dict) -> list:
    """interactsh-client komutu: etkileşimler JSONL dosyasına (core.oast okur).
    Kendi (korumalı) sunucusu tanımlıysa -s/-t ile ona bağlanır."""
    cmd = [str(exe_path), "-json", "-o", str(out_path)]
    token = str(ic_cfg.get("token") or "")
    server = str(ic_cfg.get("server") or "").strip()
    if token and "BURAYA" not in token and server:
        cmd += ["-s", re.sub(r"^https?://", "", server).rstrip("/"), "-t", token]
    return cmd


def ensure_interactsh(cfg: dict) -> bool:
    """
    interactsh-client binary'sini indirir (gerekirse) ve arka planda başlatır.

    İkili interactsh protokolünü konuşan TEK bileşendir; kayıtlı alanı stdout'tan
    okunup ``cfg['oast']``'a (root_domain/dns_domain) yazılır, etkileşimleri
    ``-json -o`` ile ``interactsh.output_file``'a yazar → core.oast oradan okur.
    """
    _oast = cfg.get("oast", {}) or {}
    _ic   = _oast.get("interactsh", {}) or {}

    # Ensure binary is present (download if needed)
    if not _ensure_go_binary("interactsh"):
        print("[!] interactsh-client indirilemedi. OAST devre dışı.")
        return False

    # Resolve actual path
    native   = _bin_name("interactsh-client")
    exe_path = _ROOT / "drivers" / native
    if not exe_path.exists():
        found = shutil.which("interactsh-client")
        if found:
            exe_path = Path(found)
        else:
            print("[!] interactsh-client bulunamadı.")
            return False

    print("[*] interactsh-client başlatılıyor…")
    out_path = _paths.ensure(_paths.output_dir() / "logs") / (
        f"interactsh_{time.strftime('%Y%m%d_%H%M%S')}.jsonl")
    try:
        proc = subprocess.Popen(
            _interactsh_command(exe_path, out_path, _ic),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
        token, host = None, None
        _ansi_re   = re.compile(r'\x1b\[[0-9;]*m|\[[0-9]+m')
        _domain_re = re.compile(r'([a-z0-9]{10,})\.(oast\.[a-z]+|interact\.sh)', re.IGNORECASE)
        _tail: list = []  # tanı için son satırlar (başarısızlıkta gösterilir)

        for _ in range(100):
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.1)
                continue
            clean = _ansi_re.sub("", line).strip()
            if clean:
                _tail.append(clean)
                _tail = _tail[-8:]
            m = re.search(r"Listing on\s+(\S+)", clean)
            if m:
                subdomain = m.group(1).strip()
                parts = subdomain.split(".", 1)
                if len(parts) == 2:
                    token, host = parts[0], subdomain
                    break
            m2 = _domain_re.search(clean)
            if m2:
                host  = m2.group(0).strip()
                token = m2.group(1).strip()
                break
            time.sleep(0.1)

        if token and host:
            cfg.setdefault("oast", {})["enabled"] = True
            _ic_out = cfg["oast"].setdefault("interactsh", {})
            _ic_out["enabled"] = True
            _ic_out["token"] = token
            _ic_out["server"] = (
                "https://" + host.split(".", 1)[1] if "." in host else "https://oast.me"
            )
            _ic_out["output_file"] = str(out_path)
            # Yükler BU alanın altına kurulur; config'deki statik root_domain (ör.
            # oast.me) kayıtsızdır → oraya giden geri çağrı hiç okunamaz.
            cfg["oast"]["dns_domain"] = host
            cfg["oast"]["root_domain"] = host
            cfg["_interactsh_proc"] = proc
            threading.Thread(target=_drain_stream, args=(proc.stdout,),
                             name="interactsh-drain", daemon=True).start()
            _bind_interactsh_lifetime(proc)
            print(f"[+] interactsh aktif → {host}")
            return True
        else:
            # GERÇEK durum: ortak interactsh sunucusundan (oast.pro vb.) token
            # alınamadı — genelde egress engeli/DNS ya da sunucu erişilemez. Eskiden
            # "Config'deki token kullanılacak" deniyordu ama config'de geçerli token
            # YOK (yer-tutucu); bu yanıltıcıydı. Nedeni ve çözümü açıkça yaz.
            print("[!] interactsh kaydı başarısız — OOB/OAST doğrulama DEVRE DIŞI.")
            if _tail:
                print("    interactsh-client son çıktı:")
                for _l in _tail:
                    print(f"      | {_l}")
            print("    Neden: ortak interactsh sunucusuna (oast.pro/interact.sh) erişilemedi")
            print("           (egress/DNS engeli veya sunucu down).")
            print("    Çözüm: (1) ağ erişimini açın, ya da (2) config'de")
            print("           oast.interactsh.server + .token alanlarını KENDİ sunucunuzla doldurun.")
            print("    Etki:  SSRF/XXE/blind enjeksiyon bulguları DOĞRULANMADAN raporlanır.")
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
            return False

    except Exception as exc:
        print(f"[!] interactsh başlatılamadı: {exc}")
        _p = locals().get("proc")
        if _p is not None and cfg.get("_interactsh_proc") is not _p:
            _stop_proc(_p)   # başlatıldı ama oturum kurulamadı → öksüz bırakma
        return False


# ---------------------------------------------------------------------------
# Convenience wrappers (backward compat + single-call form)
# ---------------------------------------------------------------------------

def ensure_nuclei(cfg: dict) -> bool:  # noqa: ARG001
    """tools/nuclei/nuclei[.exe] yoksa GitHub'dan indirir."""
    return _ensure_go_binary("nuclei")


def ensure_sqlmap() -> bool:
    """sqlmap (Python projesi) — PATH'te yoksa tools/sqlmap'e git clone ile getirir.

    tools_dir() yazılabilir konuma indirir (donmuş .exe dahil tüm platformlar).
    git yoksa veya clone başarısızsa zarifçe devre dışı kalır — SQLi otomatik
    exploit opsiyoneldir; manuel/dahili SQLi taraması yine çalışır.
    """
    if shutil.which("sqlmap"):
        return True
    dest = _paths.tools_dir() / "sqlmap"
    if (dest / "sqlmap.py").exists():
        return True
    if not shutil.which("git"):
        print("[!] sqlmap yok ve git bulunamadı. SQLi otomatik exploit (sqlmap) devre dışı.")
        print(f"    Elle kur: git clone --depth 1 https://github.com/sqlmapproject/sqlmap {dest}")
        return False
    print("[*] sqlmap indiriliyor (git clone)…")
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1",
             "https://github.com/sqlmapproject/sqlmap", str(dest)],
            check=True, capture_output=True, text=True, timeout=180,
        )
    except Exception as exc:
        print(f"[!] sqlmap indirilemedi: {exc}")
        return False
    if (dest / "sqlmap.py").exists():
        print(f"[+] sqlmap kuruldu → {dest}")
        return True
    print("[!] sqlmap clone tamamlanamadı.")
    return False


# ---------------------------------------------------------------------------
# setup_all — tek komutla her şeyi kur
# ---------------------------------------------------------------------------

def setup_all(cfg: dict | None = None) -> dict[str, bool]:
    """
    Tüm dış araçları kontrol et, eksik olanları indir/kur.

    Kullanım
    --------
    websecure --setup          → CLI'dan çağrılır
    setup_all()                → Python'dan doğrudan
    setup_all(cfg)             → cfg varsa interactsh token'ı doldurur

    Dönüş
    -----
    dict[tool_name, bool]  — her araç için True=mevcut/kuruldu, False=başarısız
    """
    cfg = cfg or {}
    results: dict[str, bool] = {}

    _BANNER = "=" * 60
    print(f"\n{_BANNER}")
    print("  WebSecure — Dış Araç Kurulum Kontrolü")
    print(_BANNER)

    # --- Go araçları ---------------------------------------------------------
    _GO_ORDER = [
        ("nuclei",      "CVE + misconfiguration tarayıcı"),
        ("httpx",       "HTTP/2 hızlı prob + teknoloji tespiti"),
        ("katana",      "JavaScript-aware web crawler"),
        ("subfinder",   "Pasif subdomain enumeration"),
        ("dalfox",      "XSS doğrulama ve analiz"),
        ("ffuf",        "Hızlı içerik/parametre keşif"),
        ("feroxbuster", "Rust tabanlı dizin tarayıcı"),
        ("amass",       "Subdomain + ASN enumeration"),
        ("interactsh",  "OOB/OAST callback sunucusu"),
    ]

    for key, desc in _GO_ORDER:
        sys.stdout.write(f"  [{key:<14}] kontrol ediliyor…\r")
        sys.stdout.flush()
        if key == "interactsh":
            ok = ensure_interactsh(cfg)
        else:
            ok = _ensure_go_binary(key)
        status = "✓" if ok else "✗"
        print(f"  [{key:<14}] {status}  {desc}")
        results[key] = ok

    # --- nmap ----------------------------------------------------------------
    sys.stdout.write(f"  [{'nmap':<14}] kontrol ediliyor…\r")
    sys.stdout.flush()
    ok = ensure_nmap()
    status = "✓" if ok else "!"
    print(f"  [{'nmap':<14}] {status}  Ağ port tarama")
    results["nmap"] = ok

    # --- sqlmap (Python, git clone) ------------------------------------------
    sys.stdout.write(f"  [{'sqlmap':<14}] kontrol ediliyor…\r")
    sys.stdout.flush()
    ok = ensure_sqlmap()
    status = "✓" if ok else "!"
    print(f"  [{'sqlmap':<14}] {status}  SQLi otomatik exploit (sqlmap)")
    results["sqlmap"] = ok

    # --- Python bağımlılıkları -----------------------------------------------
    for fn, label in [
        (ensure_playwright_chromium, "Playwright chromium (DOM XSS)"),
        (ensure_curl_cffi,           "curl_cffi (JA3/JA4 TLS taklidi)"),
    ]:
        try:
            ok = fn()
        except Exception:
            ok = False
        name = label.split()[0].lower()
        status = "✓" if ok else "!"
        print(f"  [{name:<14}] {status}  {label}")
        results[name] = ok

    # --- Özet ----------------------------------------------------------------
    total   = len(results)
    success = sum(1 for v in results.values() if v)
    print(f"\n{_BANNER}")
    print(f"  Sonuç: {success}/{total} araç hazır")
    if success < total:
        missing = [k for k, v in results.items() if not v]
        print(f"  Eksik : {', '.join(missing)}")
        print("  Eksik araçlar devre dışı bırakılır, scan devam eder.")
    print(_BANNER + "\n")

    return results


