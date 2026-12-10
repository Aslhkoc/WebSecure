# WebSecure

Python ile yazılmış, sektör seviyesi bir **web güvenlik tarama çerçevesi**. 36 zafiyet
kategorisini otomatik tarar, saldırı zinciri kurar, exploit eder ve raporlar
(SQLi, XSS, SSRF/XXE, SSTI, LFI, CMDi, GraphQL, JWT, Auth/IDOR, TLS, Request
Smuggling, Race Condition ve daha fazlası).

> ⚠️ **Yasal uyarı:** WebSecure yalnızca **sahibi olduğunuz veya açık yazılı
> izniniz olan** sistemlerde kullanılmalıdır. İzinsiz tarama çoğu ülkede suçtur.
> Sorumluluk tamamen kullanıcıya aittir.

---

## Kurulum

İki yol var — ihtiyacınıza göre seçin.

### A) Hazır çalıştırılabilir (en kolay — Python gerekmez)

[Releases](../../releases) sayfasından işletim sisteminize uygun dosyayı indirip
**çift tıklayın** veya terminalden argümansız çalıştırın — karşınıza interaktif
ZEMSEC ekranı gelir (aşağıdaki "Çalıştırma"ya bakın):

| OS | Dosya | Çalıştırma |
|----|-------|------------|
| Windows | `websecure.exe` | `websecure.exe` (veya çift tıkla) |
| Linux | `websecure-linux` | `chmod +x websecure-linux && ./websecure-linux` |
| macOS (Apple Silicon) | `websecure-macos-arm64` | `chmod +x websecure-macos-arm64 && ./websecure-macos-arm64` |
| macOS (Intel) | `websecure-macos-intel` | `chmod +x websecure-macos-intel && ./websecure-macos-intel` |

### B) Kaynak koddan (Python 3.10+)

```bash
git clone https://github.com/Aslhkoc/WebSecure.git
cd WebSecure
pip install -r requirements.txt
python install.py            # opsiyonel: Playwright tarayıcısı + bağımlılık kontrolü
python -m websecure          # ÇALIŞTIR — interaktif ZEMSEC ekranı açılır
```

Harici güvenlik araçları (nuclei, ffuf, sqlmap…) **ilk çalıştırmada** interaktif
olarak kullanıcı veri dizinine indirilir — elle kurulum gerekmez:
- Windows: `%LOCALAPPDATA%\WebSecure`
- Linux: `~/.local/share/websecure`
- macOS: `~/Library/Application Support/WebSecure`

---

## Çalıştırma

**Önerilen kullanım — argüman vermeden çalıştırın:**

```bash
python -m websecure
```

(eşdeğeri: `python websecure/main.py` veya hazır dosyada `websecure.exe`)

Program sizi adım adım yönlendiren **interaktif ZEMSEC ekranıyla** karşılar:

1. **ZEMSEC banner**
2. **Araç kurulumu** — eksik harici araçları (nmap/nuclei/ffuf/sqlmap…) indirme onayı
3. **Hedef** — `Hedef (domain veya URL) gir:` sorusu
4. **Tor / kimlik doğrulama / proxy** — anonimlik ve oturum seçenekleri
5. **Tarama profili** — aşağıdaki 7 profilden biri:

| # | Profil | Açıklama |
|---|--------|----------|
| 1 | **Agresif** | Tam kapsam + maksimum hız (~30 dk) |
| 2 | **Stealth** | Tam kapsam + yavaş + WAF bypass + Tor (~4 saat) |
| 3 | **CI/CD Pipeline** | Hızlı kritik tarama (sadece Critical/High) |
| 4 | **Bug Bounty** | Min. false positive, OOB/OAST, WAF bypass (~90 dk) |
| 5 | **Uyumluluk Denetimi** | OWASP Top 10 + PCI-DSS/HIPAA/ISO27001 raporu (~60 dk) |
| 6 | **API-Only** | Sadece REST/GraphQL/gRPC yüzey (~25 dk) |
| 7 | **Kimlik Doğrulamalı** | Login → token → tam tarama (~60 dk) |

Hedef, profil veya `--help` yazmanıza gerek yoktur; her şey ekrandan seçilir.

**İleri / otomasyon kullanımı (interaktif değil):**

```bash
# Hedefi ve profili doğrudan ver (soru sormaz)
python -m websecure --target https://hedef.com --profile stealth

# Tüm soruları atla, varsayılanlarla çalış (CI için)
python -m websecure --target https://hedef.com --batch

# Terminale ek olarak masaüstü canlı izleme penceresi aç
# (arka planda akan kod; önde fazlar, denenen parametre/payload'lar, bulgular)
python -m websecure --target https://hedef.com --monitor

# Tüm seçenekler
python -m websecure --help
```

Çıktılar varsayılan olarak `output/` (kaynak mod) veya kullanıcı veri dizini
(donmuş `.exe`) altına yazılır: `results.json`, `report.html`, SARIF, JUnit,
`compliance_report.md` (uyumluluk profilinde) ve kanıtlar.

---

## Kullanılan araçlar

WebSecure aşağıdaki sektör-standardı araçları orkestre eder. **Harici binary
araçlar ilk çalıştırmada otomatik indirilir** (kullanıcı veri dizinine; sistemde
ayrıca kurulu olmaları gerekmez).

**Harici güvenlik araçları:**

| Araç | Görev |
|------|-------|
| **nmap** | Port / servis / zafiyet-script taraması |
| **nuclei** | CVE & şablon tabanlı zafiyet tarayıcı (ProjectDiscovery) |
| **sqlmap** | SQL enjeksiyon keşfi + sömürü |
| **dalfox** | XSS doğrulama |
| **ffuf** + **feroxbuster** | İçerik / dizin / dosya fuzzing |
| **katana** | JS-farkında web crawler (endpoint keşfi) |
| **amass** + **subfinder** | Subdomain enumerasyonu |
| **httpx** | Toplu HTTP probe / parmak izi |
| **interactsh** | OAST / OOB callback (kör SSRF / XXE / RCE doğrulama) |

**Tarayıcı motorları:**

- **Playwright (Chromium)** — DOM XSS, SPA / JS-render form ve endpoint keşfi
- **Selenium (Chrome)** — dinamik gezinme

**Gizlilik:**

- **Tor** — SOCKS5 üzerinden anonim çıkış (interaktif Tor ekranından etkinleştirilir)

**Çekirdek Python kütüphaneleri** (`requirements.txt`): requests, beautifulsoup4,
lxml, cryptography, jinja2, cvss, `httpx[http2]`, curl-cffi / tls-client /
cloudscraper (WAF/TLS bypass), PySocks (Tor), rich. Opsiyonel: playwright (DOM XSS),
weasyprint / reportlab (PDF raporu).

---

## Yapılandırma

- `config.json` — tüm tarayıcı parametreleri, WAF bypass, OAST, rate limiting, auth.
- Kendi config'inizi kullanmak için: çalıştırma dizinine `config.json` koyun,
  veya `WEBSECURE_CONFIG=/yol/config.json` ortam değişkenini ayarlayın.
- Veri/çıktı dizinini taşımak için: `WEBSECURE_HOME=/yol` ayarlayın.

### İki adımlı doğrulama (2FA)

Parola adımından sonra hedef bir doğrulama kodu sayfası gösterirse, WebSecure kodu
kendisi üretir/alır ve gönderir (form ve tarayıcı girişinde). `config.json`:

```json
"auth": {
  "login": {"url": "/login"},
  "profiles": [{"username": "alice", "password": "..."}],
  "two_factor": {
    "method": "totp",
    "totp_secret": "BASE32GIZLI"
  }
}
```

- `method`: `totp` (doğrulayıcı uygulama gizli anahtarı) veya `email`
  (`imap_host`, `imap_user`, `imap_password`, `subject_hint`, `body_regex`).
- Gizli bilgileri dosyaya yazmak yerine ortam değişkeni: `TOTP_SECRET`, `IMAP_HOST`,
  `IMAP_USER`, `IMAP_PASS`, `OTP_METHOD`.
- Opsiyonel: `field` (kod alanının adı; verilmezse sayfadan bulunur), `url` (kod
  sayfası yönlendirmeyle gelmiyorsa adresi).

### Oturum düşerse otomatik yeniden giriş

Kimlikli taramada oturum süresi dolarsa ya da tarayıcı bir çıkış (`/logout`) adresine
dokunursa, WebSecure bunu fark eder (giriş sayfasına yönlendirme, `401` veya
`logged_out_marker`), oturumun gerçekten düştüğünü doğrular, yeniden giriş yapar ve
isteği bir kez tekrarlar. Böylece giriş arkasındaki sayfalar taramanın ortasında
kaybolmaz. Çıkış isteğinin kendisi tekrarlanmaz.

```json
"auth": {
  "type": "form",
  "login_url": "https://site/login",
  "username": "alice", "password": "...",
  "auth_check_url": "https://site/account",
  "max_relogins": 100
}
```

Tarama sonunda sayaçlar `auth_meta.reauth` içindedir (`relogins`, `drops_detected`,
`exhausted`).

### Bulgu güven seviyeleri

Her bulgu bir `confidence` değeri taşır:

| Seviye | Anlamı | Örnek kanıt |
|---|---|---|
| `high` | Kesin kanıt | DB hata mesajı, `/etc/passwd` içeriği, komut çıktısı, OOB geri çağrısı, çıkarılmış veri |
| `medium` | Güçlü dolaylı kanıt | Zaman gecikmesi, boolean (doğru/yanlış) yanıt farkı |
| `low` | Kanıt yok, yalnız şüphe | — |

`low` olan Critical/High bulgular bir kademe düşürülür ve raporda **"Manuel
Doğrulama Gerekli"** bölümünde listelenir; Düzeltme Matrisi'ne girmez. Asıl şiddet
`original_severity` alanında kalır. Kanıt tablosunda olmayan bulgu türleri (ör. eksik
güvenlik başlıkları) derecelendirilmez.

### Bilinen sınırlamalar

- **Kör SSRF/XXE** ancak bir OAST (Interactsh) sunucusuyla kesinleşir; yoksa bu
  bulgular `low` kalır ve manuel doğrulama ister.
- **"Manuel Doğrulama Gerekli" bölümü** şimdilik yalnız HTML raporda. Markdown raporda
  her bulgunun `confidence` değeri görünür ama ayrı bölüm yoktur; PDF raporda güven
  seviyesi gösterilmez.
- **Otomatik yeniden giriş** yalnız form girişinde çalışır; SSO/OAuth tarayıcı akışları
  oturum düşünce yeniden açılmaz.
- **Kimlikli taramada** tarayıcılar `/logout` adresini de ziyaret eder; oturum geri
  kazanılır ama her seferinde birkaç ek istek harcanır.
- **Süre:** yalnız varsayılan profil yerel test hedefinde ölçüldü (~5 dk). Stealth/Tor
  profilleri saatler sürebilir ve sistematik ölçülmedi.
- **Testler** herkese açık depoda bulunmaz; GitHub CI yalnız statik kontrolleri koşar,
  birim testleri ve benchmark geliştiricinin yerel kilidinde koşar.

---

## Opsiyonel özellikler

| Özellik | Gereksinim | Yoksa ne olur |
|---------|-----------|---------------|
| DOM XSS (gerçek tarayıcı) | Playwright + `playwright install chromium` | DOM XSS taraması atlanır |
| PDF raporu | weasyprint (+ Windows'ta GTK) veya reportlab | HTML raporu kullanılır |
| Cloudflare/Akamai bypass | `curl-cffi` | Standart TLS ile denenir (daha zayıf) |
