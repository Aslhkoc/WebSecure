import os
import sys
import shutil
import logging
import importlib
import threading
from typing import Any, Dict, Optional

# ========================== Import Helpers ==========================
def _ws_import_any(module_name: str, package: str = None) -> Optional[Any]:
    try:
        return importlib.import_module(module_name, package)
    except ImportError:
        return None

def _ws_maybe_import_any(*names: str) -> Optional[Any]:
    for n in names:
        m = _ws_import_any(n)
        if m: return m
    return None

# ========================== Logging ==========================
def setup_logging(level: str = "INFO", log_file: str = None):
    fmt = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    handlers = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
        
    logging.basicConfig(level=level, format=fmt, handlers=handlers)
    
    # [FIX] Suppress noisy third-party libraries
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)
    logging.getLogger("selenium").setLevel(logging.WARNING)
    # `urllib3.connectionpool` her bağlantı denemesinde "Retrying (Retry(...))"
    # WARNING basar → erişilemez/yavaş hedefte istek başına 5 satır SEL olur.
    # Bunlar kullanıcı için eyleme dönük değil (uygulama nihai sonucu zaten
    # loglar); retry telemetrisini ERROR'a çekerek seli kes, gerçek hataları tut.
    logging.getLogger("urllib3.connectionpool").setLevel(logging.ERROR)
    # main.py `logger = setup_logging(...)` ile alıp ctx.logger olarak tarama
    # bağlamına veriyor; eskiden None dönüyordu (ctx.logger.info → AttributeError).
    return logging.getLogger("websecure")

# ========================== WebDriver ==========================
# Açılan her WebDriver'ı merkezî olarak izle ve interpreter çıkışında GARANTİ
# kapat. Aksi halde tarama pipeline'ında (auth/scanner/fuzzing/rapor) herhangi
# bir exception `driver.quit()` çağrısını atlar ve Chrome process'i öksüz kalır
# (parent ölür, chrome.exe arkada hayatta kalır → her tarama 1-2 leak biriktirir).
import weakref as _weakref
import atexit as _atexit

_LIVE_DRIVERS: "list[_weakref.ref]" = []
_DRIVER_LOCK = threading.Lock()
_REAPER_INSTALLED = False

# Paylaşılan TEK tarayıcı (singleton). Tarama boyunca birçok faz (selenium
# fallback crawl, dom_xss, auth) tarayıcı ister; her biri kendi Chrome'unu
# açarsa 10+ pencere oluşur ve görünür modda kullanıcı kaosa boğulur. Bunun
# yerine ilk başlatılan sürücü cache'lenir ve sonraki tüm çağrılar AYNI pencereyi
# yeniden kullanır. Yalnız tarama sonunda (reap_drivers / atexit) kapanır →
# kullanıcı yaptığı işlemleri tüm tarama boyunca izleyebilir.
_SHARED_DRIVER = None
_SHARED_DRIVER_LOCK = threading.Lock()


def _driver_alive(driver) -> bool:
    """Sürücü hâlâ canlı ve yanıt veriyor mu? (ucuz liveness probe)."""
    if driver is None:
        return False
    try:
        _ = driver.current_url  # ölü/çökmüş sürücüde exception fırlatır
        return True
    except Exception:
        return False


def _register_driver(driver) -> None:
    """Yeni açılan driver'ı reaper kaydına ekle; atexit reaper'ı bir kez kur."""
    global _REAPER_INSTALLED
    if driver is None:
        return
    with _DRIVER_LOCK:
        _LIVE_DRIVERS.append(_weakref.ref(driver))
        if not _REAPER_INSTALLED:
            _atexit.register(reap_drivers)
            _REAPER_INSTALLED = True


def quit_driver(driver, force: bool = False) -> None:
    """Bir driver'ı güvenle kapat (idempotent) ve reaper kaydından düş.

    Çağrı noktaları (main._run_scan_phases, discover_dynamic_endpoints) bunu
    `finally` içinde çağırmalı — happy-path `driver.quit()` yetmez.

    PAYLAŞILAN sürücü (singleton) faz sonunda KAPATILMAZ (force=False) — aksi halde
    her faz kendi penceresini açıp kapatır, kullanıcı izleyemez ve pencereler çoğalır.
    Paylaşılan sürücü yalnız scan sonunda reap_drivers() veya force=True ile kapanır."""
    global _SHARED_DRIVER
    if driver is None:
        return
    if driver is _SHARED_DRIVER and not force:
        # Paylaşılan tarayıcı: canlı tut, yeniden kullanılsın.
        return
    try:
        driver.quit()
    except Exception:
        pass
    if driver is _SHARED_DRIVER:
        _SHARED_DRIVER = None
    # Kayıttan düş (ölü/eşleşen ref'leri temizle)
    with _DRIVER_LOCK:
        _LIVE_DRIVERS[:] = [r for r in _LIVE_DRIVERS
                            if r() is not None and r() is not driver]


def reap_drivers() -> int:
    """Hâlâ hayatta olan tüm izlenen driver'ları kapat. atexit'te otomatik
    çalışır; manuel de çağrılabilir. Kapatılan driver sayısını döner."""
    global _SHARED_DRIVER
    n = 0
    _SHARED_DRIVER = None  # paylaşılan sürücü de bu turda kapatılıyor
    with _DRIVER_LOCK:
        refs = list(_LIVE_DRIVERS)
        _LIVE_DRIVERS.clear()
    for r in refs:
        d = r()
        if d is None:
            continue
        try:
            d.quit()
            n += 1
        except Exception:
            pass
    return n


def _chromedriver_path() -> Optional[str]:
    """
    ChromeDriver yürütülebilir yolunu çöz (WDM önce, yoksa yerel drivers/).
    Yalnız PATH döner — Service nesnesi HER DENEME için taze kurulmalı; aksi
    halde başarısız bir denemenin yarı-başlamış chromedriver process'i sonraki
    denemeleri zincirleme düşürür.

    Linux: dağıtım paketli sürücü (Kali/Debian ``chromium-driver``, Arch
    ``chromium``) sistem Chromium'uyla BİREBİR sürüm eşleşir; WDM ise Google
    Chrome sürümüne göre indirir ve yalnız Chromium kurulu sistemde uyumsuz
    sürücü getirip "session not created" ile düşer → önce sistem sürücüsü.
    """
    if sys.platform.startswith("linux"):
        for _name in ("chromedriver", "chromium.chromedriver"):
            _sys_drv = shutil.which(_name)
            if _sys_drv:
                logging.info(f"[WebDriver] Sistem ChromeDriver: {_sys_drv}")
                return _sys_drv
    try:
        from webdriver_manager.chrome import ChromeDriverManager
        path = ChromeDriverManager().install()
        logging.info(f"[WebDriver] ChromeDriver (WDM): {path}")
        return path
    except Exception as e:
        logging.warning(f"[WebDriver] WDM başarısız: {e}")

    from websecure.core.platform_compat import binary_name as _bn
    from websecure.core.paths import drivers_dir as _drivers_dir
    local = str(_drivers_dir() / _bn("chromedriver"))
    if os.path.exists(local):
        logging.info(f"[WebDriver] Yerel driver: {local}")
        return local

    return None


def _fresh_chrome_service(driver_path: str):
    """Verilen path'ten TAZE bir Service nesnesi kur (her launch denemesi için)."""
    from selenium.webdriver.chrome.service import Service
    return Service(executable_path=driver_path)


def _chrome_opts(headless: bool, proxy: str, profile_dir: str,
                  new_headless: bool = True, swiftshader: bool = False):
    from selenium.webdriver.chrome.options import Options
    opts = Options()

    if headless:
        opts.add_argument("--headless=new" if new_headless else "--headless")

    if proxy:
        # Chrome `socks5h://` şemasını anlamaz → `socks5://` (SOCKS5'te DNS zaten
        # uzaktan çözülür, sızıntı yok). WebRTC gerçek-IP sızıntısını da kapat.
        _p = proxy.replace("socks5h://", "socks5://").replace("socks4a://", "socks4://")
        opts.add_argument(f"--proxy-server={_p}")
        opts.add_argument("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
        opts.add_argument("--disable-features=WebRtcHideLocalIpsWithMdns")
        opts.add_argument("--proxy-bypass-list=<-loopback>")

    if profile_dir:
        opts.add_argument(f"--user-data-dir={profile_dir}")

    # Sandbox & process isolation
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")

    # GPU — swiftshader = pure software rendering (Chrome instance exited hatası için)
    opts.add_argument("--disable-gpu")
    opts.add_argument("--disable-gpu-sandbox")
    opts.add_argument("--disable-software-rasterizer")
    opts.add_argument("--disable-features=VizDisplayCompositor")
    opts.add_argument("--in-process-gpu")
    if swiftshader:
        opts.add_argument("--use-gl=swiftshader")
        opts.add_argument("--use-angle=swiftshader")

    # Crash / logging
    opts.add_argument("--disable-crash-reporter")
    opts.add_argument("--disable-logging")
    opts.add_argument("--log-level=3")
    opts.add_argument("--silent")

    # Otomasyon / uzantı gürültüsü
    opts.add_argument("--disable-extensions")
    opts.add_argument("--disable-default-apps")
    opts.add_argument("--no-first-run")
    opts.add_argument("--window-size=1920,1080")
    opts.add_argument("--disable-blink-features=AutomationControlled")
    opts.add_argument("--disable-web-security")
    # NOT: --remote-debugging-port=0 kullanma — DevToolsActivePort hatasına yol açar
    opts.add_experimental_option("excludeSwitches", ["enable-automation"])
    opts.add_experimental_option("useAutomationExtension", False)
    return opts


def setup_webdriver(headless: bool = True, proxy: str = None, shared: bool = True):
    global _SHARED_DRIVER
    # Singleton: tarama boyunca AYNI pencereyi yeniden kullan. Canlı bir paylaşılan
    # sürücü varsa onu döndür — yeni Chrome açma (10-pencere patlamasının çaresi).
    if shared:
        with _SHARED_DRIVER_LOCK:
            if _driver_alive(_SHARED_DRIVER):
                return _SHARED_DRIVER
            _SHARED_DRIVER = None  # ölü/çökmüş cache'i at, yeniden kur
    try:
        import time
        import tempfile
        from selenium import webdriver

        driver_path = _chromedriver_path()
        if not driver_path:
            logging.warning("[WebDriver] Uyumlu ChromeDriver bulunamadı.")
            return None

        # Deneme matrisi. KRİTİK: headless istendiyse ASLA görünür (GUI) moda düşme
        # — aksi halde her başarısız deneme öksüz bir GÖRÜNÜR Chrome penceresi bırakır
        # (yönetici modunda DevToolsActivePort hatası → 10+ pencere patlaması). Görünür
        # mod yalnız kullanıcı bilerek istediğinde (headless=False) kullanılır.
        if headless:
            attempts = [
                # (headless, new_headless, swiftshader, use_profile, label)
                (True, True,  False, True, "headless=new"),
                (True, False, False, True, "headless eski mod"),
                (True, True,  True,  True, "headless=new + SwiftShader"),
            ]
        else:
            attempts = [
                (False, False, False, True,  "GUI mod"),
                (False, False, True,  False, "GUI + SwiftShader (profil yok)"),
                # GUI tamamen başarısızsa (ör. "session not created: Chrome instance
                # exited") GÖRÜNÜR enjeksiyonu büsbütün kaybetmek yerine HEADLESS'e DÜŞ.
                # Enjeksiyon arka planda yine de çalışır; bu headless→GUI'nin TERSİ,
                # yani güvenli yön: görünür pencere AÇILMAZ → "ton pencere" riski yok.
                (True,  True,  False, True,  "headless=new (GUI fallback)"),
                (True,  True,  True,  True,  "headless=new + SwiftShader (GUI fallback)"),
            ]

        # "Chrome instance exited" çoğu zaman GEÇİCİDİR (Chrome otomatik-güncelleme
        # yarışı, AV taraması, anlık kaynak baskısı). Aynı config'i kısa backoff'la
        # birkaç kez dene — her seferinde TAZE Service + TAZE profil ile.
        def _is_transient(exc: Exception) -> bool:
            m = str(exc).lower()
            return ("chrome instance exited" in m
                    or "devtoolsactiveport" in m
                    or "cannot connect to chrome" in m
                    or "session not created" in m)

        last_exc: Optional[Exception] = None
        for is_headless, new_hl, swift, use_profile, label in attempts:
            # GUI (görünür) modda her başarısız deneme kullanıcının gördüğü bir
            # Chrome penceresi AÇIP çökertir → "bir ton pencere" şikâyetinin kaynağı
            # eskiden config başına 3 retry × 2 config = 6 penceredir. ANCAK "session
            # not created / Chrome instance exited" çoğu zaman SÜRÜM DEĞİL, GEÇİCİDİR
            # (Chrome oto-güncelleme yarışı: salesforce.com taramasında Chrome .158'e
            # YENİ geçmiş, tam-eşleşen sürücü ertesi gün inmişti — major eşleşse bile
            # hiccup). Tek denemede (retry=1) geçici bir hata GÖRÜNÜR ENJEKSİYONU tüm
            # tarama boyunca KALICI öldürüyordu. Denge: config başına 2 deneme
            # (backoff'lu) → geçici hata toparlanır + başarı singleton'a cache'lenir
            # (sonraki fazlar yeni pencere AÇMAZ); en kötü saf-hatada 4 kısa flash,
            # "ton" değil. service.stop() her başarısız pencereyi anında reap eder.
            _retries = 3 if is_headless else 2
            for retry in range(_retries):  # geçici hata için aynı config'i dene
                # Her denemeye TAZE Service VE TAZE profil dizini ver — başarısız
                # bir denemenin yarı-başlamış chromedriver'ı veya bıraktığı
                # SingletonLock, sonraki denemeleri zincirleme düşürmesin.
                service = _fresh_chrome_service(driver_path)
                pdir = tempfile.mkdtemp(prefix="ws_chrome_") if use_profile else None
                try:
                    driver = webdriver.Chrome(
                        service=service,
                        options=_chrome_opts(is_headless, proxy, pdir, new_hl, swift),
                    )
                    logging.info(f"[WebDriver] Chrome başlatıldı ({label}).")
                    _register_driver(driver)  # atexit reaper: öksüz Chrome bırakma
                    if shared:
                        with _SHARED_DRIVER_LOCK:
                            _SHARED_DRIVER = driver  # sonraki çağrılar yeniden kullanır
                    return driver
                except Exception as exc:
                    last_exc = exc
                    # Yarım kalan chromedriver process'ini temizle (orphan bırakma).
                    try:
                        service.stop()
                    except Exception:
                        pass
                    raw = str(exc).strip()
                    first = raw.splitlines()[0] if raw else type(exc).__name__
                    if _is_transient(exc) and retry < _retries - 1:
                        logging.warning(
                            f"[WebDriver] {label} geçici hata (deneme {retry+1}/{_retries}): "
                            f"{first[:180]} — kısa bekleyip tekrar..."
                        )
                        time.sleep(1.5 * (retry + 1))  # 1.5s, 3.0s backoff
                        continue
                    logging.warning(
                        f"[WebDriver] {label} başarısız: {first[:220]} — sonraki deneniyor..."
                    )
                    break  # bu config bitti, sıradaki config'e geç

        logging.warning("[WebDriver] Tüm başlatma denemeleri başarısız.")
        if last_exc is not None:
            logging.warning(f"[WebDriver] Son hata ayrıntısı: {str(last_exc)[:400]}")
            if sys.platform == "win32":
                logging.warning(
                    "[WebDriver] İpucu: (1) CMD'yi 'Yönetici olarak' çalıştırmak Chrome "
                    "başlatmayı engelleyebilir — normal kullanıcı olarak deneyin. "
                    "(2) Chrome ↔ ChromeDriver sürümü uyuşmuyorsa Chrome'u güncelleyip "
                    "%USERPROFILE%\\.wdm önbelleğini silin. "
                    "(3) Açık kalmış chrome.exe / chromedriver.exe süreçlerini kapatın."
                )
            else:
                _no_display = not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
                logging.warning(
                    "[WebDriver] İpucu (Linux): (1) Chromium + eşleşen sürücü: "
                    "'sudo apt install chromium chromium-driver' (Kali/Debian). "
                    "(2) Sürüm uyuşmazlığında ~/.wdm önbelleğini silin. "
                    "(3) Açık kalmış chrome/chromedriver süreçleri: 'pkill -f chromedriver'."
                    + (" (4) DISPLAY yok (SSH/sudo) — görünür pencere açılamaz; "
                       "masaüstü oturumundan çalıştırın veya 'xvfb-run' kullanın."
                       if _no_display else "")
                )
        return None

    except Exception as e:
        logging.warning(f"WebDriver init failed: {e}")
        return None

def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path

_CURRENT_IDENTITY: Dict[str, Any] = {}
_IDENTITY_LOCK = threading.Lock()


def effective_proxy(config: Any) -> Optional[str]:
    """Taramanın GERÇEK çıkış proxy'si — tek kaynak (oturum, dış araçlar, tarayıcı, bütçe).

    Çalışma-anı kararı (setup_tor ``config['_tor_proxy']`` anahtarını HER ZAMAN yazar:
    Tor evet → socks URL, hayır/başlatılamadı/batch → None) statik config.json'un
    ``proxy`` bölümünden ÖNCE gelir. Eskiden None "karar yok" sayılıp statik
    ``proxy.tor_control.enabled`` / ``proxy.url`` (varsayılan config'te Tor socks'u)
    döndürülüyordu → Tor'suz taramada katana, tarayıcı gezgini, HTTP gezgini,
    ffuf/feroxbuster/nuclei ÖLÜ Tor proxy'sine gidip 0 sonuç veriyor, bütçeler de
    "Tor açık" sanılıp kısılıyordu (O7b tur-2: juice-shop'ta SPA formları hiç bulunmadı).
    Tor'suz kararda yalnız kullanıcının setup_proxy ile verdiği HTTP proxy'si geçerlidir.
    """
    if not isinstance(config, dict):
        return None
    if "_tor_proxy" in config:  # çalışma-anı kararı verildi
        if config.get("_tor_proxy"):
            return str(config["_tor_proxy"])
        px = (config.get("http") or {}).get("proxies") or {}
        return (px.get("https") or px.get("http") or None) if isinstance(px, dict) else None
    # Sihirbazsız kullanım (API/gömülü): statik yapılandırma.
    proxy = config.get("proxy") or {}
    if not isinstance(proxy, dict):
        return None
    # CRITICAL: socks5h:// routes DNS through Tor too — prevents DNS leak to ISP
    if (proxy.get("tor_control") or {}).get("enabled"):
        return "socks5h://127.0.0.1:9050"
    return proxy.get("url") or None


def current_identity(config: Optional[dict] = None) -> Dict[str, Any]:
    """Return the current identity dict. Falls back to config proxy when not explicitly set."""
    with _IDENTITY_LOCK:
        if _CURRENT_IDENTITY:
            return dict(_CURRENT_IDENTITY)
    if config and isinstance(config, dict):
        if "_tor_proxy" in config:  # çalışma-anı kararı statik config'i geçersiz kılar
            px = effective_proxy(config)
            return {"proxy_url": px} if px else {}
        proxy = config.get("proxy") or {}
        if isinstance(proxy, dict) and proxy.get("enabled") and proxy.get("url"):
            return {"proxy_url": proxy["url"]}
    return {}


def set_identity(identity: Dict[str, Any]) -> None:
    """Replace the current identity (thread-safe write)."""
    with _IDENTITY_LOCK:
        _CURRENT_IDENTITY.clear()
        _CURRENT_IDENTITY.update(identity)
