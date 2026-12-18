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
import logging
import os
import queue
import random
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

_logger = logging.getLogger(__name__)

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
    os_match   = any(_alias_in(alias, fname) for alias in _OS_ALIASES.get(os_name, [os_name]))
    arch_match = any(_alias_in(alias, fname) for alias in _ARCH_ALIASES.get(arch, [arch]))
    return os_match and arch_match


def _alias_in(alias: str, fname: str) -> bool:
    """Takma ad dosya adında HARFLE bitişik olmadan geçiyor mu?

    Düz alt-dize "win" takma adını "darWIN" içinde buluyordu → Windows'ta
    ``amass_darwin_amd64.zip`` (alfabetik olarak windows'tan önce) seçilip macOS
    ikilisi indiriliyordu. Rakam bitişikliği serbest ("win64", "x86_64")."""
    return re.search(r"(?<![a-z])" + re.escape(alias) + r"(?![a-z])", fname) is not None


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
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.startup._ensure_go_binary", _swallowed)  # doğrulama yapılamadı → güvenli yol: Go httpx'i indir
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

def _stop_proc(proc) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception as exc:
            _logger.debug("[startup] alt süreç sonlandırılamadı: %r", exc)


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
    except Exception as exc:
        _logger.debug("[startup] interactsh alt-süreç kaydı yapılamadı: %r", exc)


# interactsh-client'ın ortak sunucu havuzu (projectdiscovery). İkili -s verilmezse
# bunlardan RASTGELE birini seçer; o biri erişilemezse (egress/DNS engeli, sunucu
# kapalı) eskiden kör/OOB doğrulama TÜM tarama için kapanıyordu → sıradakini dene.
PUBLIC_INTERACTSH_SERVERS = ("oast.pro", "oast.live", "oast.site", "oast.online",
                             "oast.fun", "oast.me")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|\[[0-9]+m")
_PUBLIC_DOMAIN_RE = re.compile(r"([a-z0-9]{10,})\.(oast\.[a-z]+|interact\.sh)\b", re.IGNORECASE)


def _own_interactsh_server(ic_cfg: dict) -> str:
    """Kullanıcının KENDİ (token korumalı) sunucusu; yoksa ''."""
    token = str(ic_cfg.get("token") or "")
    server = str(ic_cfg.get("server") or "").strip()
    if token and "BURAYA" not in token and server:
        return re.sub(r"^https?://", "", server).rstrip("/")
    return ""


def _interactsh_command(exe_path: Path, out_path: Path, ic_cfg: dict,
                        server: Optional[str] = None) -> list:
    """interactsh-client komutu: etkileşimler JSONL dosyasına (core.oast okur).
    Kendi (korumalı) sunucusu tanımlıysa -s/-t ile ona bağlanır; değilse ``server``
    verilmişse o ortak sunucuya (-s) zorlanır (yedek deneme)."""
    cmd = [str(exe_path), "-json", "-o", str(out_path)]
    own = _own_interactsh_server(ic_cfg)
    if own:
        cmd += ["-s", own, "-t", str(ic_cfg.get("token"))]
    elif server:
        cmd += ["-s", server]
    return cmd


def _interactsh_env() -> Optional[dict]:
    """Tor açıksa interactsh-client'ın ortamına Tor SOCKS proxy'si.

    İkilinin -proxy bayrağı yok ama Go HTTP istemcisi HTTP(S)_PROXY'ye uyar. YALNIZ
    HTTPS_PROXY verilince https başarısızlığında düz http'ye proxy'siz düşüyordu →
    ikisi birlikte verilir (kapalı proxy ile kaydın tamamen başarısız olduğu
    doğrulandı = sızıntı yok, fail-closed). Tor kapalıysa None (ortam aynen)."""
    from websecure.core.egress import tor_socks_url
    tor = tor_socks_url()
    if not tor:
        return None
    env = dict(os.environ)
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY"):
        env[key] = tor
    for key in ("NO_PROXY", "no_proxy"):
        env.pop(key, None)
    return env


def _interactsh_candidates(ic_cfg: dict) -> list:
    """Denenecek sunucular. Kendi sunucusu varsa YALNIZ o (None = komut zaten -s/-t
    içerir; ortak sunucuya düşmek token'ı yanlış yere gönderirdi). Yoksa önce ikilinin
    kendi rastgele seçimi (None), sonra ortak havuzdan karışık sırayla —
    toplam ``max_attempts`` (varsayılan 3)."""
    if _own_interactsh_server(ic_cfg):
        return [None]
    pool = [str(x).strip() for x in (ic_cfg.get("fallback_servers") or PUBLIC_INTERACTSH_SERVERS)
            if str(x).strip()]
    random.shuffle(pool)
    try:
        attempts = max(1, int(ic_cfg.get("max_attempts", 3)))
    except (TypeError, ValueError):
        attempts = 3
    return ([None] + pool)[:attempts]


def _parse_interactsh_domain(line: str, server: Optional[str]) -> Optional[str]:
    """Kayıtlı alanı (``<cid+nonce>.<sunucu>``) satırdan çıkar; yoksa None."""
    if server:
        m = re.search(r"\b([a-z0-9]{10,})\." + re.escape(server) + r"\b", line, re.IGNORECASE)
        if m:
            return m.group(0)
    m2 = _PUBLIC_DOMAIN_RE.search(line)
    return m2.group(0) if m2 else None


def _await_interactsh_domain(proc, timeout: float,
                             server: Optional[str] = None) -> tuple:
    """Kayıtlı alanı ``timeout`` saniye içinde bekler → (alan|None, son satırlar).

    Okuma ayrı bir iş parçacığında: eskiden ana akış ``readline()``'da SINIRSIZ
    bekliyordu → ikili hiçbir şey yazmadan takılırsa program açılışta donuyordu.
    Aynı iş parçacığı sonrasında stdout'u boşaltmaya devam eder (okunmayan PIPE
    ~64 KB'ta dolunca interactsh-client poll etmeyi bırakır)."""
    lines: "queue.Queue[Optional[str]]" = queue.Queue()
    handed_off = threading.Event()

    def _reader() -> None:
        try:
            for line in iter(proc.stdout.readline, ""):
                if not handed_off.is_set():
                    lines.put(line)
        except Exception as exc:
            _logger.debug("[startup] interactsh çıktısı okunamadı: %r", exc)
        finally:
            lines.put(None)

    threading.Thread(target=_reader, name="interactsh-drain", daemon=True).start()
    deadline = time.monotonic() + max(1.0, float(timeout))
    tail: list = []
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, tail
            try:
                raw = lines.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                continue
            if raw is None:                  # süreç çıktı (EOF)
                return None, tail
            clean = _ANSI_RE.sub("", raw).strip()
            if not clean:
                continue
            tail = (tail + [clean])[-8:]
            host = _parse_interactsh_domain(clean, server)
            if host:
                return host, tail
    finally:
        handed_off.set()


def ensure_interactsh(cfg: dict) -> bool:
    """
    interactsh-client binary'sini indirir (gerekirse) ve arka planda başlatır.

    İkili interactsh protokolünü konuşan TEK bileşendir; kayıtlı alanı stdout'tan
    okunup ``cfg['oast']``'a (root_domain/dns_domain) yazılır, etkileşimleri
    ``-json -o`` ile ``interactsh.output_file``'a yazar → core.oast oradan okur.
    Ortak sunucu erişilemezse havuzdaki diğerleri denenir (``_interactsh_candidates``).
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

    try:
        wait_s = float(_ic.get("register_timeout", 15) or 15)
    except (TypeError, ValueError):
        wait_s = 15.0
    own = _own_interactsh_server(_ic)
    print("[*] interactsh-client başlatılıyor…")
    out_path = _paths.ensure(_paths.output_dir() / "logs") / (
        f"interactsh_{time.strftime('%Y%m%d_%H%M%S')}.jsonl")
    tail: list = []
    tried: list = []
    for server in _interactsh_candidates(_ic):
        label = own or server or "rastgele ortak sunucu"
        tried.append(label)
        proc = None
        try:
            proc = subprocess.Popen(
                _interactsh_command(exe_path, out_path, _ic, server=server),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
                env=_interactsh_env(),
            )
            host, tail = _await_interactsh_domain(proc, wait_s, own or server)
        except Exception as exc:
            print(f"[!] interactsh başlatılamadı ({label}): {exc}")
            if proc is not None:
                _stop_proc(proc)     # başlatıldı ama oturum kurulamadı → öksüz bırakma
            continue
        if host:
            cfg.setdefault("oast", {})["enabled"] = True
            _ic_out = cfg["oast"].setdefault("interactsh", {})
            _ic_out["enabled"] = True
            _ic_out["token"] = host.split(".", 1)[0]
            _ic_out["server"] = "https://" + host.split(".", 1)[1]
            _ic_out["output_file"] = str(out_path)
            # Yükler BU alanın altına kurulur; config'deki statik root_domain (ör.
            # oast.me) kayıtsızdır → oraya giden geri çağrı hiç okunamaz.
            cfg["oast"]["dns_domain"] = host
            cfg["oast"]["root_domain"] = host
            cfg["_interactsh_proc"] = proc
            _bind_interactsh_lifetime(proc)
            print(f"[+] interactsh aktif → {host}")
            return True
        _stop_proc(proc)
        print(f"[!] interactsh kaydı olmadı ({label}, {wait_s:.0f} sn).")

    # GERÇEK durum: hiçbir sunucudan oturum alınamadı — genelde egress engeli/DNS
    # ya da sunucular erişilemez. Nedeni ve çözümü açıkça yaz.
    print("[!] interactsh kaydı başarısız — OOB/OAST doğrulama DEVRE DIŞI.")
    print(f"    Denenen: {', '.join(tried)}")
    if tail:
        print("    interactsh-client son çıktı:")
        for _l in tail:
            print(f"      | {_l}")
    print("    Neden: ortak interactsh sunucularına erişilemedi (egress/DNS engeli veya sunucu down).")
    print("    Çözüm: (1) ağ erişimini açın, ya da (2) config'de")
    print("           oast.interactsh.server + .token alanlarını KENDİ sunucunuzla doldurun.")
    print("    Etki:  SSRF/XXE/blind enjeksiyon bulguları DOĞRULANMADAN raporlanır.")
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
        except Exception as _swallowed:
            _logger.debug("%s yutuldu: %r", "core.startup.setup_all", _swallowed)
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


