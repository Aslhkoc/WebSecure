"""Yutulan kod hatası gözcüsü — geniş ``except`` bir PROGRAMLAMA hatasını yuttuğunda kaydeder.

Neden: 1.400+ ``except Exception`` bloğu ağ/veri hatalarını tolere etmek için var; ama
aynı blok bir yazım/tip hatasını (AttributeError, TypeError, NameError …) da sessizce
yutar ve özellik "çalışıyor gibi görünüp hiç çalışmaz" (ör. sslyze sonucu sarmalayıcıdan
okunmuyordu → Heartbleed denetimi yıllarca hiç çalışmadı). Bu gözcü o anı yakalar.

Nasıl: Python 3.12+ ``sys.monitoring`` EXCEPTION_HANDLED olayı. Yalnız şu dört koşul
birlikte sağlanınca kayıt düşer (emin olunamayan her durum SAYILMAZ):
  1. istisna programlama türü (``PROGRAMMING_ERRORS``),
  2. yakalayan ``try`` websecure kaynağında (test dosyaları hariç),
  3. istisnayı eşleyen İLK handler geniş (``Exception``/``BaseException``) —
     bilerek yazılmış dar ``except AttributeError`` sayılmaz,
  4. handler gövdesinde ``raise`` yok (yeniden fırlatılan yutulmuş sayılmaz).
Test sahtesinin (unittest.mock / tests/) fırlattığı istisnalar da sayılmaz.

Kullanıcılar:
  * Tarama (``phases.run``): ``WATCH.begin()`` / ``WATCH.end()``; N>0 ise terminalde tek
    satır, raporun "Tarama Faz Hataları" bölümünde satırlar (``publish``).
  * Gönderim öncesi kapı: ``python -m websecure.core.swallow_watch --out F -- <argv>``
    pytest/benchmark'ı gözcü altında koşar, kayıtları JSON'a yazar; preflight okur.

Güvenlik: gözcü taramayı ASLA bozmaz — geri çağrı istisna sızdırmaz, kendi hatasında
kendini kapatır. 3.11'de (exe) ``sys.monitoring`` yok → ``available()`` False, hiçbir
şey yapılmaz. Kaynak kodu olmayan (dondurulmuş) ortamda handler çözülemez → sayılmaz.
"""
from __future__ import annotations

import ast
import dis
import json
import logging
import os
import sys
import threading
from dataclasses import asdict, dataclass
from types import CodeType, FrameType
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_logger = logging.getLogger(__name__)

# Yutulması kod hatası belirtisi olan türler. Veri/ağ kaynaklı olanlar (ValueError,
# KeyError, OSError, JSONDecodeError …) BİLEREK yok: onları tolere etmek geniş
# except'in meşru işidir ve gürültü üretir.
PROGRAMMING_ERRORS: Tuple[type, ...] = (
    AttributeError, TypeError, NameError, ImportError,
    AssertionError, ZeroDivisionError, RecursionError,
)

_PKG_DIR = os.path.normcase(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TESTS_DIRS = (
    os.path.join(_PKG_DIR, "tests") + os.sep,
    os.path.join(os.path.dirname(_PKG_DIR), "tests") + os.sep,
)
_MOCK_MARK = os.path.normcase(os.path.join("unittest", "mock.py"))
_TOOL_IDS = (4, 3)  # 0/1/2/5 = debugger/coverage/profiler/optimizer için ayrılmış
_UNSURE = object()  # handler çözülemedi → kayıt düşülmez


@dataclass
class SwallowRecord:
    """Tek yutma yeri (handler dosyası:satırı + istisna türü)."""
    handler: str          # websecure/... .py:satır (except satırı)
    exc_type: str
    message: str          # ilk görülen istisnanın kısaltılmış repr'i
    origin: str           # hatanın gerçekten oluştuğu en derin websecure kare (dosya:satır)
    phase: str            # yakalandığı andaki ACTIVE_PHASE
    count: int = 0

    @property
    def key(self) -> str:
        return f"{self.handler}|{self.exc_type}"


def _rel(path: str, pkg_dir: str) -> str:
    base = os.path.dirname(pkg_dir)
    try:
        return os.path.relpath(path, base).replace("\\", "/")
    except ValueError:
        return path.replace("\\", "/")


def _has_raise(handler: ast.ExceptHandler) -> bool:
    """Handler gövdesinde (iç fonksiyonlar hariç) raise var mı?"""
    stack: List[ast.AST] = list(handler.body)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


def _resolve(expr: ast.AST, frame: FrameType) -> Any:
    """``except`` tür ifadesini çerçevenin ad alanında çöz (yalnız ad/nitelik/demet).

    ``f_locals`` BİLEREK okunmaz: 3.12'de işlev karesinde f_locals erişimi yerel
    değişken anlık görüntüsü üretir (yan etki/maliyet). Yerel ada bağlı istisna
    sınıfı çok nadirdir → çözülemez, sayılmaz.
    """
    if isinstance(expr, ast.Tuple):
        out: List[Any] = []
        for elt in expr.elts:
            val = _resolve(elt, frame)
            if val is _UNSURE:
                return _UNSURE
            out.extend(val if isinstance(val, tuple) else (val,))
        return tuple(out)
    if isinstance(expr, ast.Name):
        for ns in (frame.f_globals, frame.f_builtins):
            if expr.id in ns:
                return ns[expr.id]
        return _UNSURE
    if isinstance(expr, ast.Attribute):
        base = _resolve(expr.value, frame)
        if base is _UNSURE:
            return _UNSURE
        return getattr(base, expr.attr, _UNSURE)
    return _UNSURE


class SwallowWatch:
    """Süreç-genel tekil gözcü (``WATCH``). İç içe/eşzamanlı ``begin`` sayılır.

    ``pkg_dir``/``exclude_dirs`` yalnız sınama içindir (sahte kaynak dizini verilir;
    gerçek ``WATCH`` o dizini görmez, test kendi yutmalarıyla kapıyı kirletmez).
    """

    def __init__(self, pkg_dir: str = _PKG_DIR,
                 exclude_dirs: Tuple[str, ...] = _TESTS_DIRS) -> None:
        self._pkg = os.path.normcase(os.path.abspath(pkg_dir)) + os.sep
        self._pkg_dir = self._pkg[:-1]
        self._exclude = tuple(os.path.normcase(d) for d in exclude_dirs)
        # RLock: kilit tutulurken (begin→kayıt) yakalanan bir hata geri çağrıyı aynı
        # iş parçacığında tekrar kilide sokarsa kendi kendini kilitlemesin.
        self._lock = threading.RLock()
        self._refs = 0
        self._tool: Optional[int] = None
        self._broken = False
        self._records: Dict[str, SwallowRecord] = {}
        self._published: set = set()
        self._try_index: Dict[str, Dict[int, ast.Try]] = {}   # dosya → handler satırı → Try
        self._code_in_pkg: Dict[CodeType, bool] = {}
        self._handler_cache: Dict[Tuple[CodeType, int], Any] = {}
        self._phase_var: Any = None

    # ------------------------------------------------------------------ yaşam döngüsü
    @staticmethod
    def available() -> bool:
        return hasattr(sys, "monitoring")

    def begin(self) -> bool:
        """Gözcüyü aç; açıldıysa True.

        İlk ``begin`` (sayaç 0→1) kaydolur ve önceki koşunun kayıtlarını siler: aynı
        süreçte ardışık taramalar (kuyruk/API) birbirinin sayacını taşımaz. İç içe
        ``begin`` (gözcülü kapı içindeki tarama) kayıtlara dokunmaz.
        """
        if not self.available():
            return False
        self._load_phase_var()  # içe aktarma kilit DIŞINDA ve olaylar açılmadan önce
        with self._lock:
            if self._broken:
                return False
            if self._refs == 0:
                if not self._register():
                    return False
                self._records.clear()
                self._published.clear()
            self._refs += 1
            return True

    def end(self) -> None:
        """``begin`` sayacını düşür; sıfırda kaydı sil (kayıtlar korunur)."""
        with self._lock:
            if self._refs == 0:
                return
            self._refs -= 1
            if self._refs == 0:
                self._unregister()

    def _register(self) -> bool:
        mon = sys.monitoring
        for tid in _TOOL_IDS:
            try:
                mon.use_tool_id(tid, "websecure-swallow-watch")
            except ValueError:
                continue  # başka bir araç (hata ayıklayıcı vb.) kullanıyor
            try:
                mon.register_callback(tid, mon.events.EXCEPTION_HANDLED, self._on_handled)
                mon.set_events(tid, mon.events.EXCEPTION_HANDLED)
            except Exception as exc:  # noqa: BLE001 — kayıt olmazsa gözcü kapalı kalır
                _logger.debug("[swallow_watch] kayıt başarısız: %r", exc)
                self._free(tid)
                continue
            self._tool = tid
            return True
        _logger.debug("[swallow_watch] boş sys.monitoring araç kimliği yok — gözcü kapalı")
        return False

    def _load_phase_var(self) -> None:
        if self._phase_var is not None:
            return
        try:
            from websecure.core.http._exchange import ACTIVE_PHASE
            self._phase_var = ACTIVE_PHASE
        except Exception as exc:  # noqa: BLE001 — faz adı yalnız bilgi amaçlı
            _logger.debug("[swallow_watch] ACTIVE_PHASE yok: %r", exc)

    @staticmethod
    def _free(tid: int) -> None:
        mon = sys.monitoring
        try:
            mon.set_events(tid, 0)
            mon.register_callback(tid, mon.events.EXCEPTION_HANDLED, None)
        finally:
            mon.free_tool_id(tid)

    def _unregister(self) -> None:
        if self._tool is None:
            return
        try:
            self._free(self._tool)
        except Exception as exc:  # noqa: BLE001 — kapanışta hata gözcü dışına sızmaz
            _logger.debug("[swallow_watch] kayıt silinemedi: %r", exc)
        self._tool = None

    # ------------------------------------------------------------------ sonuçlar
    def records(self) -> List[SwallowRecord]:
        with self._lock:
            return sorted((SwallowRecord(**asdict(r)) for r in self._records.values()),
                          key=lambda r: (-r.count, r.handler))

    def reset(self) -> None:
        with self._lock:
            self._records.clear()
            self._published.clear()

    def publish(self, add_result: Callable[[str, Any], None]) -> int:
        """Henüz rapora yazılmamış kayıtları ``errors`` kovasına ekle; eklenen sayısı."""
        new = [r for r in self.records() if r.key not in self._published]
        for rec in new:
            add_result("errors", {
                "type": "internal_error",
                "phase": rec.phase or "-",
                "exc_type": rec.exc_type,
                "error": (f"{rec.handler} içinde yutuldu ({rec.count} kez) — "
                          f"kaynak {rec.origin}: {rec.message}"),
            })
            self._published.add(rec.key)
        return len(new)

    # ------------------------------------------------------------------ geri çağrı
    def _on_handled(self, code: CodeType, offset: int, exc: BaseException) -> Any:
        # Sıcak yol: her yakalanan istisnada çalışır → en ucuz eleme en önde.
        if self._broken or not isinstance(exc, PROGRAMMING_ERRORS):
            return None
        try:
            self._handle(code, offset, exc, sys._getframe(1))
        except Exception as err:  # noqa: BLE001 — gözcü hatası taramayı bozamaz
            self._broken = True
            _logger.debug("[swallow_watch] iç hata, gözcü kapatıldı: %r", err)
        return None

    def _in_pkg(self, code: CodeType) -> bool:
        hit = self._code_in_pkg.get(code)
        if hit is None:
            fn = os.path.normcase(os.path.abspath(code.co_filename))
            hit = fn.startswith(self._pkg) and not (self._exclude and fn.startswith(self._exclude))
            self._code_in_pkg[code] = hit
        return hit

    def _handle(self, code: CodeType, offset: int, exc: BaseException,
                frame: FrameType) -> None:
        if not self._in_pkg(code) or frame.f_code is not code:
            return
        if isinstance(exc, ModuleNotFoundError) and not (exc.name or "").startswith("websecure"):
            return  # kurulu olmayan isteğe bağlı paket — kod hatası değil
        origin, injected = self._origin(exc)
        if injected:
            return
        chain = self._handler_chain(code, offset)
        if chain is None:
            return
        handler = self._first_match(chain, exc, frame)
        if handler is None or handler is _UNSURE:
            return
        h_node, broad = handler
        if not broad or _has_raise(h_node):
            return
        where = f"{_rel(code.co_filename, self._pkg_dir)}:{h_node.lineno}"
        key = f"{where}|{type(exc).__name__}"
        phase = ""
        if self._phase_var is not None:
            try:
                phase = str(self._phase_var.get())
            except LookupError:
                phase = ""
        with self._lock:
            rec = self._records.get(key)
            if rec is None:
                rec = SwallowRecord(handler=where,
                                    exc_type=type(exc).__name__, message=repr(exc)[:200],
                                    origin=origin, phase=phase)
                self._records[key] = rec
            rec.count += 1

    def _origin(self, exc: BaseException) -> Tuple[str, bool]:
        """(en derin websecure karesi, test-sahtesi-mi)."""
        tb = exc.__traceback__
        deepest = ""
        origin = ""
        while tb is not None:
            fn = os.path.normcase(os.path.abspath(tb.tb_frame.f_code.co_filename))
            deepest = fn
            if fn.startswith(self._pkg):
                origin = f"{_rel(fn, self._pkg_dir)}:{tb.tb_lineno}"
            tb = tb.tb_next
        injected = deepest.endswith(_MOCK_MARK) or bool(
            self._exclude and deepest.startswith(self._exclude))
        return origin or "?", injected

    def _handler_chain(self, code: CodeType, offset: int) -> Optional[List[Tuple[ast.ExceptHandler, Any]]]:
        """Handler hedef ofsetini kaynaktaki ``try``'ın handler listesine eşle.

        Gerçek ``try`` handler'ı PUSH_EXC_INFO ile başlar ve ilk satırlı komutu ilk
        ``except`` satırıdır. ``with`` çıkışı / ``except ... as e`` temizliği gibi örtük
        handler'lar ya PUSH_EXC_INFO ile başlamaz ya da bir ``except`` satırına denk
        gelmez → None (sayılmaz).
        """
        ck = (code, offset)
        if ck in self._handler_cache:
            return self._handler_cache[ck]
        result: Optional[List[Tuple[ast.ExceptHandler, Any]]] = None
        line = self._handler_line(code, offset)
        if line is not None:
            node = self._tries(code.co_filename).get(line)
            if node is not None:
                result = [(h, h.type) for h in node.handlers]
        self._handler_cache[ck] = result
        return result

    @staticmethod
    def _handler_line(code: CodeType, offset: int) -> Optional[int]:
        started = False
        for ins in dis.get_instructions(code):
            if ins.offset < offset:
                continue
            if not started:
                if ins.offset != offset or ins.opname != "PUSH_EXC_INFO":
                    return None
                started = True
            lineno = ins.positions.lineno if ins.positions else None
            if lineno:
                return lineno
        return None

    def _tries(self, filename: str) -> Dict[int, ast.Try]:
        idx = self._try_index.get(filename)
        if idx is not None:
            return idx
        idx = {}
        try:
            with open(filename, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
        except (OSError, SyntaxError, ValueError):
            tree = None  # kaynak yok (dondurulmuş exe) → hiçbir yer çözülmez
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, ast.Try) and node.handlers:
                    h0 = node.handlers[0]
                    last = h0.type.end_lineno if h0.type is not None else h0.lineno
                    for ln in range(h0.lineno, (last or h0.lineno) + 1):
                        idx.setdefault(ln, node)
        self._try_index[filename] = idx
        return idx

    @staticmethod
    def _first_match(chain: Sequence[Tuple[ast.ExceptHandler, Any]], exc: BaseException,
                     frame: FrameType) -> Any:
        """İstisnayı eşleyen ilk handler → (düğüm, geniş_mi); çözülemezse _UNSURE."""
        for h_node, type_expr in chain:
            if type_expr is None:
                return (h_node, True)  # çıplak except:
            types = _resolve(type_expr, frame)
            if types is _UNSURE:
                return _UNSURE
            tup = types if isinstance(types, tuple) else (types,)
            if not all(isinstance(t, type) and issubclass(t, BaseException) for t in tup):
                return _UNSURE
            if isinstance(exc, tup):
                return (h_node, any(t in (Exception, BaseException) for t in tup))
        return None


WATCH = SwallowWatch()


# ---------------------------------------------------------------------- kapı CLI'si
def _run_target(argv: List[str]) -> int:
    """``-m modül arg…`` ya da ``betik.py arg…`` hedefini bu süreçte koş; çıkış kodu."""
    import runpy
    code = 0
    try:
        if argv[0] == "-m":
            sys.argv = [argv[1], *argv[2:]]
            runpy.run_module(argv[1], run_name="__main__", alter_sys=True)
        else:
            sys.argv = list(argv)
            sys.path.insert(0, os.path.dirname(os.path.abspath(argv[0])))
            runpy.run_path(argv[0], run_name="__main__")
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    return code


def main(argv: Optional[List[str]] = None) -> int:
    """``python -m websecure.core.swallow_watch --out F -- <hedef argv>``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 4 or args[0] != "--out" or args[2] != "--":
        print("kullanım: python -m websecure.core.swallow_watch --out RAPOR.json -- "
              "(-m modül | betik.py) [argümanlar…]", file=sys.stderr)
        return 2
    out, target = args[1], args[3:]
    # ``-m`` ile koşunca bu dosya __main__ olur; tarama kodu ise paketi içe aktarır →
    # iki ayrı WATCH olmasın diye paketteki tekil nesneyi kullan.
    from websecure.core.swallow_watch import WATCH as watch
    active = watch.begin()
    try:
        code = _run_target(target)
    finally:
        watch.end()
        data = {"available": active,
                "records": [asdict(r) for r in watch.records()]}
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
    return code


if __name__ == "__main__":
    sys.exit(main())
