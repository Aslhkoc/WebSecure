"""Tek-dosya, koyu-tema HTML tarama panosu (render_html_dashboard).

O3 (2026-12) ile 2.7K satirlik html_dashboard.py ve icindeki 2.4K satirlik tek fonksiyon
bolum fonksiyonlarina ayrildi; uretilen HTML byte-byte ayni. Alt moduller:

  _common       Ortak yardimcilar: HTML kacisi, severity normalizasyonu, buyuk detay kirpma, paket logger'i.
  _context      Rapor baglami: meta/hedef cozumu, bulgu kovalari (_FINDING_BUCKETS), bulgu toplama/dedup/istatistik, hedef IP.
  _recon        Kesif bolumleri: JS analizi, httpx, endpoint/dizin, dosyalar, alt alan adlari.
  _remediation  Oncelik matrisi, grafikler ve duzeltme tablosu.
  _infra        Altyapi bolumleri: nmap portlari, WAF rozeti, TLS sertifikasi (+ nmap ssl-cert ayristirici).
  _traffic      HTTP trafik metrikleri bolumu.
  _activity     Tarama aktivitesi: saldiri denemeleri paneli ve faz hatalari.
  _page         Bulgu JSON serilestirme ve tek-dosya HTML sablonu.
  _render       render_html_dashboard orkestratoru: bolumleri sirayla cagirir, sablonu doldurur.
"""
from __future__ import annotations

from websecure.reporters.html_dashboard._render import render_html_dashboard

__all__ = ['render_html_dashboard']
