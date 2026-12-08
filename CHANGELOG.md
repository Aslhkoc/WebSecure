# Değişiklik Günlüğü

Biçim [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) esinlidir; sürümler
[Semantic Versioning](https://semver.org/lang/tr/) izler. Sürümün tek kaynağı
`websecure/__init__.py` → `__version__`; git etiketi `v` + bu değerdir.

## [21.0.0rc1] — 2026-12-08 (sürüm adayı)

`v20.0.1`'den bu yana 322 commit. Ana tema **olgunlaşma**: kod sağlığı, regresyon
kilidi, kanıt standardı ve kimlikli tarama. Major sürüm artışı, raporların ve
bulgu şiddetlerinin **davranışının** değişmesinden kaynaklanır (aşağıda "Davranış
değişiklikleri").

### Davranış değişiklikleri (yükseltmeden önce okuyun)
- **Kanıt standardı:** her bulguya `confidence` (`high` / `medium` / `low`) verilir.
  Kesin kanıtı olmayan Critical/High bulgular **bir kademe düşürülür**, CVSS'in
  yeniden yükseltmesine karşı kilitlenir ve `needs_manual_verification` işareti
  alır. Bulgular silinmez; asıl şiddet `original_severity` alanındadır.
- **HTML rapor:** Öncelikli Düzeltme Matrisi yalnız kanıtlı bulguları gösterir;
  kanıtsızlar yeni **"Manuel Doğrulama Gerekli"** bölümündedir.
- **Kimlikli tarama:** oturum düşünce (süre dolumu, `/logout`) otomatik yeniden
  giriş yapılır. Sayaçlar `auth_meta.reauth` içindedir.
- **Varlık kontrolü:** giriş sayfasına yönlendirilen yollar artık "erişilebilir"
  sayılmaz (`BaseScanner.path_exists` kullanan tüm tarayıcılar; ör. sahte
  "Workflow Skip" bulguları kalkar).

### Eklenenler
- `core/evidence_policy.py` — bulgu ailesi başına minimum kanıt tablosu (SQLi,
  NoSQLi, LFI, SSTI, CMDi, SSRF, XXE, XSS, Open Redirect).
- `SessionReauthGuard` — oturum düşmesini doğrulayıp yeniden giriş; thread-güvenli,
  üst sınırlı (`auth.max_relogins`), çıkış isteği tekrarlanmaz.
- Yeni `auth` ayarları: `auth_check_url`, `logged_out_marker`, `max_relogins`,
  `logout_paths`, `login_paths` (bkz. README).
- 2FA giriş akışı: TOTP ve e-posta OTP sağlayıcıları parola adımına bağlandı.
- `preflight_check.py --lint` (ruff / pyflakes / vulture / mypy),
  `--gate` (statik + pytest + benchmark) ve `--install-hook` (yerel pre-push kilidi).
- GitHub Actions `lint` işi; binary derleme ve yayın bu işe bağlı.
- Saldırı-denemesi günlüğü, her bulguda payload + enjeksiyon noktası + HTTP yanıtı.
- Global adaptif eşzamanlılık (AIMD) ve DAG-farkında faz zamanlayıcı.
- İsteğe bağlı AI analiz katmanı (saldırı zinciri / triyaj / PoC).

### Düzeltilenler (seçme)
- **Kimlikli tarama hiç çalışmıyordu:** faz dışından yapılan giriş POST'u keşif
  fazı politikasıyla engelleniyordu (`http.auth_phase()` ile düzeltildi).
- **Güvenlik:** canlı istek günlüğü giriş parolasını düz metin basıyordu.
- Sahte bulgu sınıfları: XSS'in JSON yanıtta raporlanması, NoSQL `$regex`
  "her 200 eşleşme", yansıyan payload'dan open redirect, CRLF gövde yansıması,
  HPP düz yansıma, catch-all/soft-404 sahte uç noktalar, 403/405 blok sayfaları.
- HttpClient curl_cffi proxy parametresi, rol oturumlarının hiç kullanılmaması,
  2FA'nın sahte başarı dönmesi, webhook başlıklarının kalıcı değişmesi.
- Keşif belirsizliği: aynı tarama 3 kez koşulduğunda bulgu kümesi artık birebir aynı.

### Kod sağlığı (Bölüm M: başlangıç 2026-12-07 → bu sürüm)
| Metrik | Başlangıç | Bu sürüm |
|---|---|---|
| `websecure/` satır | 120.481 | 111.174 (−%7,7) |
| `.py` dosya | 151 | 208 (büyük modüller paketlere bölündü) |
| vulture ≥%60 ölü aday | 536 | 0 (gerekçeli whitelist ile) |
| pyflakes | 7 | 0 |
| Birebir kopya blok (pylint ≥8 satır) | 8 | 0 |
| C901 karmaşıklık >10 / >25 / >50 | 249 / 24 / 5 | 242 / 22 / 0 |
| En büyük dosya | 8.024 satır | 2.453 satır |
| Test | 489 (+1 kırık) | 586 (0 kırık) |
| Tip denetimi | yok | mypy çekirdek temiz |
| CI | yalnız binary | lint kapısı + yerel test/benchmark kilidi |

### Doğrulama
- Benchmark: TP=5, FP=0, FN=0, TN=25 (20 sahte-bulgu tuzağı dahil).
- Uçtan uca (vulnapp): 21 gerçek bulgu, 0 sahte, 6 form; 3 koşuda birebir aynı küme.
- Kimlikli uçtan uca: giriş arkası SQLi bulundu, tarama sırasında 29 yeniden giriş, 0 sahte.

### Bilinen sınırlamalar
README → "Bilinen sınırlamalar".

## [20.0.1] — 2026-06-02
- Derleme: macOS Intel binary'si ayrı ve yayını bloklamayan iş oldu.
- Windows CI'da `build_exe.py` UTF-8 çıktı çökmesi düzeltildi; bayat testler hizalandı.

## [20.0.0] — 2026-06-01
- İlk etiketli sürüm: tek dosya (PyInstaller) binary'ler, tag → CI → GitHub Release.
