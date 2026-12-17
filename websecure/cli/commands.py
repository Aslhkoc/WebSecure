"""
websecure.cli.commands
~~~~~~~~~~~~~~~~~~~~~~~
Ana CLI giriş noktası — tüm alt komutları yönetir.

Komutlar
--------
scan        Web güvenlik taraması başlat (TUI + webhook destekli)
init        İnteraktif config sihirbazı
diff        İki tarama sonucunu karşılaştır
serve       Web dashboard HTTP sunucusu
queue       Tarama kuyruğu yönet (add/list/run/cancel/stats/clear)
schedule    Cron zamanlamaları yönet (add/list/enable/disable/run)
completion  Shell autocomplete betiği üret (bash/zsh/fish)
api         REST API sunucusu başlat
setup       Dış araçları kontrol et ve kur
db          Veritabanı yönetimi (init/stats/vacuum/list-scans)

Genel Flag'ler
--------------
--config    Yapılandırma dosyası yolu (varsayılan: ./config.json)
--verbose   Ayrıntılı log çıktısı
--quiet     Sadece hata çıktısı
--version   Sürüm bilgisi

SOLID
-----
- SRP  : Her alt komut kendi handler fonksiyonunda.
- OCP  : Yeni komut eklemek sadece handler + registry kaydı gerektirir.
- DIP  : CommandRunner alt komut modüllerinden soyut arayüz üzerinden çalışır.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from websecure import __version__ as _VERSION
logger = logging.getLogger(__name__)


def make_websecure_runner(log_label: str = "CLI") -> Callable[[str, dict], dict]:
    """CLI için gerçek WebSecure tarama runner'ı oluşturur (TEK KAYNAK).

    Her hedefi ayrı bir subprocess (`python -m websecure <target>`) olarak çalıştırır;
    bu sayede paralel daemon tick'leri / worker'lar sys.argv üzerinden çakışmaz.
    ``scheduler`` ve ``queue_manager`` bunu kullanır (eskiden ikisinde birebir kopyaydı);
    ``log_label`` yalnız hata log'undaki etiketi belirler ([Scheduler] / [Queue]).
    """
    import subprocess
    import sys

    def _runner(target: str, options: dict) -> dict:
        import time as _time
        t0 = _time.monotonic()
        try:
            cmd = [sys.executable, "-m", "websecure", target]
            profile = options.get("profile")
            if profile:
                cmd += ["--profile", profile]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=int(options.get("timeout", 3600)),
            )
            return {
                "success": proc.returncode == 0,
                "finding_count": 0,
                "duration_s": round(_time.monotonic() - t0, 2),
                "error": proc.stderr.strip() if proc.returncode != 0 else "",
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": "Tarama zaman aşımına uğradı",
                "finding_count": 0,
                "duration_s": round(_time.monotonic() - t0, 2),
            }
        except Exception as _exc:
            logger.error(f"[{log_label}] Tarama runner hatası: {_exc!r}")
            return {
                "success": False,
                "error": str(_exc),
                "finding_count": 0,
                "duration_s": round(_time.monotonic() - t0, 2),
            }

    return _runner


# ---------------------------------------------------------------------------
# Logging kurulumu
# ---------------------------------------------------------------------------

def _setup_logging(verbose: bool = False, quiet: bool = False) -> None:
    level = logging.WARNING if quiet else (logging.DEBUG if verbose else logging.INFO)
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt="%H:%M:%S",
        level=level,
    )


# ---------------------------------------------------------------------------
# Config yükleme
# ---------------------------------------------------------------------------

def _load_config(path: Optional[str]) -> Dict[str, Any]:
    """Config JSON dosyasını yükle."""
    import json

    candidates = [path, "./config.json", os.path.expanduser("~/.websecure/config.json")]
    for c in candidates:
        if c and Path(c).exists():
            try:
                cfg = json.loads(Path(c).read_text(encoding="utf-8"))
                logger.debug(f"[CLI] Config yüklendi: {c}")
                return cfg
            except Exception as exc:
                logger.warning(f"[CLI] Config yükleme hatası {c}: {exc!r}")
    return {}


# ---------------------------------------------------------------------------
# scan komutu
# ---------------------------------------------------------------------------

def _final_tui_findings() -> List[Any]:
    """Taramanın kanonik nihai bulgularını TUIFinding listesine çevir.

    report.html / summary.json ile AYNI kümeyi kullanır (_canonical_report_findings),
    böylece TUI özeti ve webhook bildirimleri raporla aynı sayıyı gösterir.
    """
    from websecure.cli.tui import TUIFinding
    from websecure.core import reporting as _rep

    out: List[Any] = []
    for f in _rep._canonical_report_findings(_rep.get_results()):
        title = str(f.get("type") or f.get("vuln_type") or f.get("title")
                    or f.get("issue") or f.get("message") or "Bulgu")
        url = str(f.get("url") or f.get("target") or f.get("host") or "")
        sev = _rep._norm_sev_en(str(f.get("severity") or "")).capitalize()
        out.append(TUIFinding(
            title=title[:200],
            severity=sev,
            url=url,
            tool=str(f.get("tool") or f.get("source") or "websecure"),
            description=str(f.get("description") or f.get("evidence") or "")[:500],
        ))
    return out


def _cmd_scan(ns: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """
    websecure scan komutu — mevcut main.py üzerinde wrapper.

    TUI ve webhook entegrasyonu sağlar.
    """
    from websecure.cli.tui import ScanTUI
    from websecure.cli.webhook import configure_webhook, get_dispatcher

    target = ns.target or cfg.get("target", "")
    if not target:
        print("[!] Hedef URL gerekli: --target https://example.com", file=sys.stderr)
        return 1

    # TUI kur
    use_tui = getattr(ns, "tui", True) and not getattr(ns, "no_tui", False)
    tui = ScanTUI.create(force_plain=not use_tui or not ScanTUI.is_rich_available())

    # Webhook kur
    webhook_url = getattr(ns, "on_finding_webhook", None) or cfg.get("webhook_url")
    if webhook_url:
        min_sev = cfg.get("webhook_min_severity", "Info")
        configure_webhook(webhook_url, min_severity=min_sev)

    # Scan ID
    import uuid
    scan_id = str(uuid.uuid4())[:8]

    tui.set_target(target)
    tui.start()
    tui.log(f"Tarama başlatıldı — ID: {scan_id}")

    dispatcher = get_dispatcher()
    if webhook_url:
        dispatcher.dispatch_scan_start(scan_id, target)

    start_t = time.monotonic()
    exit_code = 0

    argv_backup = sys.argv[:]
    try:
        # mevcut main.py entegrasyonu — argv üzerinden
        # main.py yalnızca target (pozisyonel) ve --profile alır.
        new_argv = [sys.argv[0], target]

        profile = getattr(ns, "profile", None) or cfg.get("profile")
        if profile:
            new_argv += ["--profile", profile]
        if getattr(ns, "monitor", False):
            new_argv.append("--monitor")

        sys.argv = new_argv

        tui.log(f"Hedef: {target}", "info")

        from websecure.main import main as _ws_main
        _ws_main()

    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else 0
    except KeyboardInterrupt:
        tui.log("Tarama kullanıcı tarafından durduruldu.", "warning")
        exit_code = 130
    except Exception as exc:
        tui.log(f"Hata: {exc!r}", "error")
        logger.error(f"[scan] Beklenmedik hata: {exc!r}", exc_info=True)
        if webhook_url:
            dispatcher.dispatch_error(scan_id, target, str(exc))
        exit_code = 1
    finally:
        sys.argv = argv_backup
        duration = time.monotonic() - start_t

        # Nihai bulgular → TUI tablosu + webhook (rapor ile aynı kanonik küme)
        try:
            findings = _final_tui_findings()
        except Exception as exc:
            logger.warning(f"[scan] Nihai bulgular okunamadı: {exc!r}")
            findings = []
        sev_summary: Dict[str, int] = {}
        for f in findings:
            tui.add_finding(f)
            sev_summary[f.severity] = sev_summary.get(f.severity, 0) + 1
            if webhook_url:
                dispatcher.dispatch_finding(
                    scan_id, target, title=f.title, severity=f.severity,
                    url=f.url, tool=f.tool, description=f.description,
                )

        if webhook_url:
            dispatcher.dispatch_scan_complete(
                scan_id, target,
                duration_s=duration,
                finding_count=len(findings),
                severity_summary=sev_summary,
            )

        tui.stop()

    return exit_code


# ---------------------------------------------------------------------------
# Ana argparse yapısı
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Ana CLI argparse parser'ını oluştur."""

    parser = argparse.ArgumentParser(
        prog="websecure",
        description="WebSecure — Endüstri Liderli Web Güvenlik Tarayıcı",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Örnekler:
  websecure scan --target https://example.com --tui
  websecure scan --target https://example.com --on-finding-webhook https://hooks.slack.com/...
  websecure init --output config.json
  websecure diff scan_old.json scan_new.json --format html --output diff.html
  websecure serve --port 8080
  websecure queue add https://example.com --priority 5
  websecure queue run --workers 3
  websecure schedule add https://example.com "0 2 * * *" --label "Gece taraması"
  websecure completion bash >> ~/.bashrc
  websecure plugin list
  websecure plugin enable my-scanner
""",
    )

    parser.add_argument("--version", "-V", action="version", version=f"WebSecure {_VERSION}")
    parser.add_argument("--config", metavar="FILE", help="Config dosyası yolu")
    parser.add_argument("--verbose", "-v", action="store_true", help="Ayrıntılı log")
    parser.add_argument("--quiet", "-q",   action="store_true", help="Sadece hata çıktısı")

    subparsers = parser.add_subparsers(dest="command", metavar="KOMUT")
    subparsers.required = False

    # --------------------------------------------------------
    # scan
    # --------------------------------------------------------
    scan_p = subparsers.add_parser("scan", help="Web güvenlik taraması başlat")
    scan_p.add_argument("--target", "-t", metavar="URL", help="Tarama hedefi")
    scan_p.add_argument("--profile", "-p",
                        choices=["default","aggressive","stealth","cicd","bugbounty","compliance","api-only"],
                        help="Tarama profili")
    scan_p.add_argument("--config",   metavar="FILE",         help="Config dosyası")
    scan_p.add_argument("--tui",      action="store_true",    help="TUI modunu etkinleştir",     default=True)
    scan_p.add_argument("--no-tui",   action="store_true",    help="TUI'yi devre dışı bırak")
    scan_p.add_argument("--on-finding-webhook", metavar="URL", help="Her bulguda webhook tetikle")
    scan_p.add_argument("--monitor",  action="store_true",
                        help="Masaüstü canlı izleme penceresi aç (terminale ek)")

    # --------------------------------------------------------
    # init
    # --------------------------------------------------------
    init_p = subparsers.add_parser("init", help="İnteraktif yapılandırma sihirbazı")
    init_p.add_argument("--output", "-o", default="config.json", help="Config çıktı yolu")

    # --------------------------------------------------------
    # diff
    # --------------------------------------------------------
    diff_p = subparsers.add_parser("diff", help="İki tarama sonucunu karşılaştır")
    diff_p.add_argument("scan1", help="Eski (baseline) tarama JSON")
    diff_p.add_argument("scan2", help="Yeni tarama JSON")
    diff_p.add_argument("--format", choices=["terminal","json","markdown","html"],
                        default="terminal", help="Çıktı formatı")
    diff_p.add_argument("--output", "-o", help="Çıktı dosyası yolu")
    diff_p.add_argument("--no-rich",    action="store_true")
    diff_p.add_argument("--exit-code",  action="store_true",
                        help="Yeni Critical/High bulgu varsa exit 2")

    # --------------------------------------------------------
    # serve
    # --------------------------------------------------------
    serve_p = subparsers.add_parser("serve", help="Web dashboard başlat")
    serve_p.add_argument("--host",       default="127.0.0.1")
    serve_p.add_argument("--port", "-p", type=int, default=8080)
    serve_p.add_argument("--no-browser", action="store_true")

    # --------------------------------------------------------
    # queue  (tüm argümanları pass-through yapar)
    # --------------------------------------------------------
    queue_p = subparsers.add_parser("queue", help="Tarama kuyruğu")
    queue_p.add_argument("queue_args", nargs=argparse.REMAINDER)

    # --------------------------------------------------------
    # schedule
    # --------------------------------------------------------
    sched_p = subparsers.add_parser("schedule", help="Cron zamanlamaları")
    sched_p.add_argument("schedule_args", nargs=argparse.REMAINDER)

    # --------------------------------------------------------
    # completion
    # --------------------------------------------------------
    comp_p = subparsers.add_parser("completion", help="Shell autocomplete betiği")
    comp_p.add_argument("shell", nargs="?", choices=["bash","zsh","fish"], default="bash")
    comp_p.add_argument("--install", action="store_true")

    # --------------------------------------------------------
    # setup  — dış araçları indir/kur
    # --------------------------------------------------------
    setup_p = subparsers.add_parser(
        "setup",
        help="Tüm dış araçları kontrol et ve eksik olanları otomatik kur",
    )
    setup_p.add_argument(
        "--tool", "-t",
        metavar="ARAÇ",
        help="Sadece belirli bir aracı kur (nuclei/httpx/katana/…)",
    )

    # --------------------------------------------------------
    # api  (Adım 20 — REST API sunucusu)
    # --------------------------------------------------------
    api_p = subparsers.add_parser("api", help="REST API sunucusu başlat")
    api_p.add_argument("--host",       default="127.0.0.1",
                       help="Dinlenecek adres (varsayılan: 127.0.0.1)")
    api_p.add_argument("--port", "-p", type=int, default=8888,
                       help="Port numarası (varsayılan: 8888)")
    api_p.add_argument("--no-auth",    action="store_true",
                       help="API key doğrulamasını devre dışı bırak (geliştirme)")
    api_p.add_argument("--no-db",      action="store_true",
                       help="DB bağlantısını devre dışı bırak")

    # --------------------------------------------------------
    # db  (Adım 20 — DB yönetimi)
    # --------------------------------------------------------
    db_p = subparsers.add_parser("db", help="Veritabanı yönetimi")
    db_p.add_argument("action", choices=["init","stats","vacuum","list-scans"],
                      help="Yapılacak işlem")
    db_p.add_argument("--limit", type=int, default=20)

    # --------------------------------------------------------
    # plugin  (~/.websecure/plugins — etkin olanlar taramada `plugins` fazında koşar)
    # --------------------------------------------------------
    plugin_p = subparsers.add_parser("plugin", help="Yerel plugin'leri listele / aç / kapat / çalıştır")
    plugin_p.add_argument("action", choices=["list", "enable", "disable", "run"],
                          help="Yapılacak işlem")
    plugin_p.add_argument("name", nargs="?", help="Plugin adı (enable/disable/run)")
    plugin_p.add_argument("--target", "-t", metavar="URL", help="run için hedef")

    # --------------------------------------------------------
    # cve-db  (çevrimdışı CVE veritabanı — anahtarsız, internetsiz eşleştirme)
    # --------------------------------------------------------
    cvedb_p = subparsers.add_parser(
        "cve-db", help="Çevrimdışı CVE veritabanını kur/güncelle (NVD + OSV, anahtarsız)")
    cvedb_p.add_argument("action", choices=["update", "status"], help="Yapılacak işlem")
    cvedb_p.add_argument("--years", metavar="ARALIK",
                         help="NVD yılları: '2015-2026' ya da '2024,2025' (varsayılan: tümü)")
    cvedb_p.add_argument("--skip-osv", action="store_true",
                         help="OSV npm arşivini (~225 MB) indirme")
    cvedb_p.add_argument("--force", action="store_true",
                         help="Değişmemiş yılları da yeniden indir")
    cvedb_p.add_argument("--db", metavar="DOSYA", help="Veritabanı yolu (varsayılan: kullanıcı veri dizini)")

    return parser


def subcommand_names() -> frozenset:
    """Parser'daki alt komut adları — TEK KAYNAK (giriş noktası yönlendirmesi bunu kullanır)."""
    for action in build_parser()._actions:  # noqa: SLF001 — argparse alt komut tablosu
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return frozenset(action.choices)
    return frozenset()


def dispatch_subcommand(argv: List[str]) -> Optional[int]:
    """İlk argüman bir alt komutsa (serve/diff/queue/…) CLI'yi koştur ve çıkış kodunu döndür;
    değilse None (çağıran klasik etkileşimli/bayraklı akışa, ``websecure.main``'e devam eder).

    Dağıtılan exe (``run_websecure.py``) ve ``python -m websecure`` doğrudan
    ``websecure.main``'e gidiyordu → alt komutlar yalnız ``pip install`` ile gelen
    ``websecure`` betiğinden erişilebiliyordu.
    """
    if argv and argv[0] in subcommand_names():
        return main(list(argv))
    return None


# ---------------------------------------------------------------------------
# Adım 20 — REST API & DB komut handler'ları
# ---------------------------------------------------------------------------

def _cmd_api(ns: argparse.Namespace) -> int:
    """
    `websecure api` — REST API sunucusunu başlat ve bekle.

    Örnek
    -----
    websecure api --port 8888 --no-auth
    """
    try:
        from websecure.api.server import APIServer
        db = None
        if not getattr(ns, "no_db", False):
            try:
                from websecure.db import get_db
                db = get_db()
            except Exception as exc:
                logger.warning(f"[API] DB bağlantısı kurulamadı: {exc}  (no-db modda devam)")

        server = APIServer(
            host=ns.host,
            port=ns.port,
            no_auth=getattr(ns, "no_auth", False),
            db=db,
        )
        server.start(daemon=False)   # blocking=False olduğunda daemon=False ile join bekler
        print(f"[+] REST API: http://{ns.host}:{ns.port}/api/v1/")
        print("    Durdurmak için Ctrl+C")
        try:
            while server.is_running():
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] API sunucusu durduruluyor...")
            server.stop()
        return 0
    except Exception as exc:
        logger.error(f"[API] Sunucu hatası: {exc!r}", exc_info=True)
        print(f"[!] REST API başlatılamadı: {exc}", file=sys.stderr)
        return 1


def _cmd_setup(ns: argparse.Namespace, cfg: dict) -> int:
    """
    `websecure setup` — Tüm dış araçları kontrol et ve eksik olanları kur.

    Kullanım
    --------
    websecure setup               # hepsini kontrol et / indir
    websecure setup --tool nuclei # sadece nuclei'yi kur
    """
    from websecure.core.startup import setup_all, _ensure_go_binary, _GO_TOOLS

    tool = getattr(ns, "tool", None)

    if tool:
        if tool not in _GO_TOOLS:
            valid = ", ".join(sorted(_GO_TOOLS.keys()))
            print(f"[!] Bilinmeyen araç: '{tool}'\n    Geçerliler: {valid}", file=sys.stderr)
            return 1
        ok = _ensure_go_binary(tool)
        print(f"[{'OK' if ok else 'FAIL'}] {tool}")
        return 0 if ok else 1

    results = setup_all(cfg)
    failed  = [k for k, v in results.items() if not v]
    return 0 if not failed else 1


def _cmd_plugin(ns: argparse.Namespace) -> int:
    """Yerel plugin yönetimi. Uzaktan kurulum YOK: plugin'ler ~/.websecure/plugins/<ad>/
    dizinine kullanıcı tarafından konur (plugin.json + scanner.py) ve açıkça etkinleştirilir."""
    from websecure.core.plugin_marketplace import get_marketplace
    market = get_marketplace()
    if ns.action == "list":
        plugins = market.list_plugins()
        if not plugins:
            print(f"[*] Plugin yok. Dizin: {market.plugin_dir}")
            return 0
        for p in plugins:
            state = "AÇIK " if p.enabled else "kapalı"
            print(f"  [{state}] {p.name} v{p.version} — {p.description}")
        return 0
    if not ns.name:
        print("[!] Plugin adı gerekli.", file=sys.stderr)
        return 1
    if ns.action in ("enable", "disable"):
        ok = market.enable(ns.name) if ns.action == "enable" else market.disable(ns.name)
        print(f"[{'+' if ok else '!'}] {ns.name}: "
              f"{('etkin' if ns.action == 'enable' else 'devre dışı') if ok else 'bulunamadı'}")
        return 0 if ok else 1
    if not ns.target:
        print("[!] run için --target gerekli.", file=sys.stderr)
        return 1
    findings = market.run(ns.name, ns.target)
    for f in findings:
        print(f"  [{f.get('severity', 'Info')}] {f.get('type') or f.get('title') or '?'} "
              f"— {f.get('url') or ns.target}")
    print(f"[*] {len(findings)} bulgu.")
    return 0


def _parse_years(spec: Optional[str]) -> Optional[List[int]]:
    """'2015-2026' / '2024,2025' / '2024' → yıl listesi; boşsa None (tümü)."""
    if not spec:
        return None
    years: List[int] = []
    for part in str(spec).split(","):
        part = part.strip()
        if "-" in part:
            a, _, b = part.partition("-")
            years.extend(range(int(a), int(b) + 1))
        elif part:
            years.append(int(part))
    return sorted(set(years))


def _cmd_cve_db(ns: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    """`websecure cve-db update|status` — çevrimdışı CVE veritabanı."""
    from websecure.core.cve_offline import OfflineCVEBuilder, OfflineCVEDB, default_db_path
    path = os.path.expanduser(ns.db) if ns.db else default_db_path(cfg)
    if ns.action == "status":
        db = OfflineCVEDB.open(path)
        if db is None:
            print(f"[!] Çevrimdışı CVE veritabanı yok: {path}")
            print("    Kurmak için: websecure cve-db update")
            return 1
        st = db.stats()
        age = st.get("age_days")
        print(f"[+] {st['path']}")
        print(f"    NVD CVE      : {st['nvd_cves']}  (CPE eşlemesi: {st['cpe_matches']})")
        print(f"    OSV (npm)    : {st['osv_advisories']}")
        print(f"    Yıllar       : {st['years'] or '-'}")
        print(f"    Yaş          : {'?' if age is None else f'{age:.1f} gün'}")
        return 0
    try:
        years = _parse_years(ns.years)
    except ValueError:
        print(f"[!] Geçersiz --years: {ns.years!r} (örn. 2015-2026 ya da 2024,2025)", file=sys.stderr)
        return 2
    print(f"[*] Çevrimdışı CVE veritabanı güncelleniyor → {path}")
    summary = OfflineCVEBuilder(path, progress=lambda m: print(f"    {m}", flush=True)).update(
        years=years, include_osv=not ns.skip_osv, force=ns.force)
    print(f"[+] Güncellenen yıl: {len(summary['updated'])}, değişmeyen: {len(summary['skipped'])}, "
          f"hatalı: {summary['failed'] or 0}, OSV: {summary['osv']}")
    return 1 if summary["failed"] else 0


def _cmd_db(ns: argparse.Namespace) -> int:
    """
    `websecure db` — Veritabanı yönetim komutları.

    Kullanım
    --------
    websecure db init
    websecure db stats
    websecure db vacuum
    websecure db list-scans [--limit N]
    """
    action = ns.action
    try:
        from websecure.db import get_db, ScanRepository
        db = get_db()

        if action == "init":
            print("[+] Veritabanı başlatıldı.")
            stats = db.stats()
            for table, cnt in stats.items():
                print(f"    {table}: {cnt} kayıt")

        elif action == "stats":
            stats = db.stats()
            print("Veritabanı İstatistikleri:")
            for table, cnt in stats.items():
                print(f"  {table:20s}: {cnt:>6} kayıt")

        elif action == "vacuum":
            db.vacuum()
            print("[+] VACUUM tamamlandı.")

        elif action == "list-scans":
            repo = ScanRepository(db)
            scans = repo.list_recent(limit=ns.limit)
            if not scans:
                print("Henüz hiç tarama kaydedilmemiş.")
            else:
                print(f"{'ID':<16}  {'Hedef':<40}  {'Profil':<12}  {'Durum':<12}  {'Skor'}")
                print("-" * 90)
                for s in scans:
                    score = f"{s.score:.1f}" if s.score is not None else "-"
                    print(f"{s.id:<16}  {s.target[:40]:<40}  {s.profile:<12}  {s.status:<12}  {score}")

        return 0
    except Exception as exc:
        logger.error(f"[DB] Komut hatası: {exc!r}", exc_info=True)
        print(f"[!] DB hatası: {exc}", file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# Ana giriş noktası
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    """
    WebSecure CLI giriş noktası.

    Döndürür
    --------
    int — çıkış kodu (0=başarı, 1=hata, 2=bulgu var)
    """
    parser = build_parser()
    ns = parser.parse_args(argv)

    _setup_logging(verbose=getattr(ns, "verbose", False), quiet=getattr(ns, "quiet", False))
    cfg = _load_config(getattr(ns, "config", None))

    cmd = getattr(ns, "command", None)

    # Komut belirlenmemişse main.py'yi doğrudan çağır (geriye uyumluluk)
    if cmd is None:
        try:
            from websecure.main import main as _ws_main
            return _ws_main() or 0
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else 0
        except Exception as exc:
            logger.error(f"[CLI] Hata: {exc!r}", exc_info=True)
            return 1

    # Komut yönlendirme
    try:
        if cmd == "scan":
            return _cmd_scan(ns, cfg)

        elif cmd == "init":
            from websecure.cli.wizard import run_wizard_cli
            return run_wizard_cli(["--output", ns.output])

        elif cmd == "diff":
            from websecure.cli.diff import run_diff_cli
            diff_args = [ns.scan1, ns.scan2, "--format", ns.format]
            if ns.output:
                diff_args += ["--output", ns.output]
            if ns.no_rich:
                diff_args.append("--no-rich")
            if ns.exit_code:
                diff_args.append("--exit-code")
            return run_diff_cli(diff_args)

        elif cmd == "serve":
            from websecure.cli.web_ui import run_serve_cli
            serve_args = ["--host", ns.host, "--port", str(ns.port)]
            if ns.no_browser:
                serve_args.append("--no-browser")
            return run_serve_cli(serve_args)

        elif cmd == "queue":
            from websecure.cli.queue_manager import run_queue_cli
            return run_queue_cli(ns.queue_args)

        elif cmd == "schedule":
            from websecure.cli.scheduler import run_scheduler_cli
            return run_scheduler_cli(ns.schedule_args)

        elif cmd == "completion":
            from websecure.cli.autocomplete import run_completion_cli
            comp_args = [ns.shell]
            if ns.install:
                comp_args.append("--install")
            return run_completion_cli(comp_args)

        elif cmd == "setup":
            return _cmd_setup(ns, cfg)

        elif cmd == "api":
            return _cmd_api(ns)

        elif cmd == "db":
            return _cmd_db(ns)

        elif cmd == "plugin":
            return _cmd_plugin(ns)

        elif cmd == "cve-db":
            return _cmd_cve_db(ns, cfg)

        else:
            parser.print_help()
            return 0

    except KeyboardInterrupt:
        print("\n[*] İptal edildi.")
        return 130
    except Exception as exc:
        logger.error(f"[CLI] Beklenmedik hata: {exc!r}", exc_info=True)
        print(f"[!] Hata: {exc}", file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def cli_entry() -> None:
    """setup.py / pyproject.toml entry_points için."""
    sys.exit(main())


if __name__ == "__main__":
    sys.exit(main())
