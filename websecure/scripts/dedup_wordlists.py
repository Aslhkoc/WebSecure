#!/usr/bin/env python3
"""
websecure.scripts.dedup_wordlists
---------------------------------
Wordlist bakım aracı: her ``websecure/wordlists/*.txt`` dosyasındaki girdilerin
BENZERSIZ olmasını garanti eder (aynı kelime tekrar tekrar kullanılmaz).

Kurallar (idempotent — tekrar çalıştırmak çıktıyı değiştirmez):
  * Her satırın sonundaki boşluklar temizlenir (görünmez yinelenme kaynağı).
  * Yorum satırları (``#`` ile başlayan) olduğu gibi korunur.
  * Girdi satırları (yorum/boş olmayan) DOSYA İÇİNDE benzersizleştirilir:
    bir girdinin İLK görülüşü tutulur, sonraki birebir kopyaları atılır.
    Sıra korunur (tarama önceliği bozulmaz).
  * Büyük/küçük harf farkı KORUNUR: ``<Script>`` ile ``<script>`` ayrı
    payload'lardır (WAF atlatma) ve parolalar büyük/küçük harfe duyarlıdır.
  * Ardışık boş satırlar tekile indirilir; dosya tek satır-sonu ile biter.

``learned.txt`` atlanır (kategori<TAB>payload biçimi, ayrı yardımcılar yönetir).

Kullanım:
    python -m websecure.scripts.dedup_wordlists            # düzelt + yaz
    python -m websecure.scripts.dedup_wordlists --check    # yalnız kontrol (CI)
Çıkış kodu --check modunda tekrar bulunursa 1, aksi halde 0.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Tuple

_SKIP = {"learned.txt"}


def _wordlists_dir() -> Path:
    # scripts/ -> websecure/ -> wordlists/
    return Path(__file__).resolve().parent.parent / "wordlists"


def normalize_lines(lines: List[str]) -> Tuple[List[str], int]:
    """Satırları benzersizleştir + boşlukları temizle.

    Döner: (yeni_satırlar, atılan_tekrar_sayısı).
    """
    seen: set[str] = set()
    out: List[str] = []
    removed = 0
    prev_blank = False
    for raw in lines:
        line = raw.rstrip()
        if not line:
            # ardışık boş satırları tekile indir, baştaki boşları ele
            if out and not prev_blank:
                out.append("")
                prev_blank = True
            continue
        prev_blank = False
        if line.startswith("#"):
            out.append(line)
            continue
        if line in seen:
            removed += 1
            continue
        seen.add(line)
        out.append(line)
    # sondaki boş satırları kırp
    while out and out[-1] == "":
        out.pop()
    return out, removed


def process_file(path: Path, check_only: bool) -> int:
    text = path.read_text(encoding="utf-8", errors="ignore")
    original = text.splitlines()
    new_lines, removed = normalize_lines(original)
    new_text = "\n".join(new_lines) + ("\n" if new_lines else "")
    changed = new_text != text
    if changed and not check_only:
        path.write_text(new_text, encoding="utf-8", newline="\n")
    status = "DUP" if removed else ("WS" if changed else "ok")
    print(f"  {path.name:<28} {status:<4} removed={removed}")
    return removed


def main(argv: List[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    check_only = "--check" in argv
    wl_dir = _wordlists_dir()
    if not wl_dir.is_dir():
        print(f"[dedup] wordlists dizini bulunamadı: {wl_dir}", file=sys.stderr)
        return 2
    total_removed = 0
    print(f"[dedup] {wl_dir}")
    for path in sorted(wl_dir.glob("*.txt")):
        if path.name in _SKIP:
            continue
        total_removed += process_file(path, check_only)
    if check_only and total_removed:
        print(f"[dedup] HATA: {total_removed} tekrar bulundu (--check)", file=sys.stderr)
        return 1
    print(f"[dedup] bitti — toplam {total_removed} tekrar {'bulundu' if check_only else 'temizlendi'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
