# KapiSafe

**Kodda unutulan API anahtarını, sızan sırrı ve KVKK kapsamındaki kişisel veriyi bul. Canlı mı diye sor. Ne yapacağını söyle.**

[Kudepi](https://github.com/kudepi)'nin ilk ürünü: Türkiye'deki yazılım ekipleri için, Türkçe çıktı veren ve KVKK'yı bilen bir sır tarayıcı. Komut satırı, web arayüzü ve CI/pre-commit entegrasyonuyla gelir.

> **Durum:** v0.2.0. Çekirdek motor ve CLI testli (41 test). Üretime hazır bir SaaS değil; neyin hazır, neyin henüz olmadığı aşağıda dürüstçe yazıyor.

## Web arayüzü

```bash
pip install -e ".[ui]"
kapisafe ui
```

Koyu temalı, tek vurgu renkli bir panel: dosya / ZIP yükle ya da metin yapıştır, risk skoru, öncelik dağılımı, her bulgu için açılır "ne yapmalı" kartı, anahtar sorgulama ve genel depo tarama sekmeleri; HTML / JSON / SARIF / KVKK taslağı indirme. Yüklenen dosyalar diske yazılmaz, bellekte taranır. "Örnek veriyle dene" düğmesi sahte verilerle her şeyi gösterir.

## Neden var

Gitleaks, TruffleHog ve GitGuardian iyi araçlar. KapiSafe'in eklediği:

| | Genel araçlar | KapiSafe |
|---|---|---|
| T.C. kimlik no, TR IBAN, kredi kartı | yok / sınırlı | **var; checksum, mod-97 ve Luhn ile doğrulanır, yanlış alarm azdır** |
| KVKK 72 saat uyarısı + Kurul bildirim taslağı | yok | **var** |
| Bulunca "ne yapmalıyım" | yok | **her tür için iptal adımları** |
| Tek sayıyla aciliyet | yok | **0-100 risk skoru** (canlı anahtar en ağır) |
| GitHub'ın resmî genel kod aramasında hedefli OSINT | yok | **var (`search-github`)** |
| 25 serviste canlı doğrulama | birkaçında | **var** |
| Çıktı dili | İngilizce | **Türkçe** |

## GitHub'da hedefli arama (OSINT)

GitHub'ın kendi, herkese açık **Code Search** API'si üzerinden tek bir sorguyla arama yapar — "şirketimin özel anahtar biçimi başka bir yerde public olarak göründü mü?" gibi. Kendi GitHub token'ını ister (kimliksiz arama GitHub tarafından çok sıkı sınırlanır). İnterneti rastgele dolaşmaz; yalnızca yazdığın sorguyu GitHub'a gönderir, dönen sonuçları aynı tespit motorundan geçirir.

```bash
kapisafe search-github '"SIRKET_API_" in:file' --token ghp_...
```

## Özellikler

**Bulma**
- 58 servis imzası: GitHub, AWS, Stripe, Slack, Google, GitLab, npm, SendGrid, Twilio, Telegram, Discord, Mailgun, OpenAI, Anthropic, Azure Storage, JWT, özel anahtar blokları, veritabanı bağlantı dizeleri...
- Yüksek entropili değerler; `your_api_key_here` gibi yer tutucular elenir
- **Base64 içine gizlenmiş sırlar**
- **Özel kurallar**: kendi şirket anahtar biçimin için `.kapisafe.toml`
- Kişisel veri: e-posta, TR telefon, **T.C. kimlik no, TR IBAN, kredi kartı** (kişisel veri ekranda hep maskelenir)
- **Git geçmişi**: silinmiş sırları yakalar ve **ilk ekleyen kişiyi ve tarihi** gösterir
- **ZIP** arşivleri diske çıkarılmadan taranır (zip-slip ve zip-bomba korumalı)

**Doğrulama** (`--verify`, `check-key`): anahtarı sağlayıcının *kendi, salt-okunur* kimlik uç noktasına sorar: canlı mı, kime ait, hangi yetkilere sahip?

**25 serviste canlı doğrulama:** GitHub, GitLab, Stripe, Slack, AWS, npm, SendGrid, OpenAI, Telegram, Discord, Cloudflare, DigitalOcean, Heroku, Notion, Linear, PagerDuty, CircleCI, Asana, Vercel, Datadog, New Relic.

**Doğrulama yok, nedeni belli:** Shopify / Supabase / Algolia / Okta / Mapbox / Zendesk / Docker Hub — doğrulamak için anahtarın kendisinde bulunmayan ek bilgi gerekir (mağaza adı, proje referansı, kiracı alan adı gibi); bunları uydurmak yerine arayüzde ve CLI'da açıkça "ek bilgi gerekiyor" diye işaretlenir. PyPI upload token'ları için sağlayıcı hiç "kimdir" uç noktası sunmuyor.

**Çalışma şekilleri**
- `scan`, `scan-repo`, `check-key`, **`watch`** (klasörü sürekli izle, yalnız yeni bulguları bildir)
- **Pre-commit kancası**: sır commit'e girmeden engellenir
- **CI**: `--fail-on high` ile pipeline'ı kırar, **SARIF** çıktısı GitHub Code Scanning'e girer
- **Baseline**: bilinenleri gizle, yalnızca yenileri göster (dosyada anahtarın kendisi saklanmaz)
- `.kapisafeignore` ve satır içi `# kapisafe:ignore`

**Raporlar**: terminal, HTML, JSON, SARIF, KVKK bildirim taslağı (.md)

## Kurulum

```bash
git clone https://github.com/kudepi/kapisafe.git && cd kapisafe
pip install -e .              # çekirdek + CLI
pip install -e ".[ui]"        # + web arayüzü
pip install -e ".[aws]"       # + AWS doğrulaması
kapisafe --version
```

## Kullanım

```bash
kapisafe scan ./proje --html rapor.html
kapisafe scan ./proje --verify                       # bulunanlar canlı mı?
kapisafe scan arsiv.zip
kapisafe scan . --sarif s.sarif --fail-on high       # CI
kapisafe scan . --kvkk-draft kvkk.md                 # Kurul bildirim taslağı
kapisafe scan . --write-baseline base.json           # mevcutları kaydet
kapisafe scan . --baseline base.json                 # yalnız yeniler
kapisafe scan . --rules .kapisafe.toml               # özel kurallar (örnek: .kapisafe.toml.example)

kapisafe scan-repo https://github.com/kullanici/depo     # tüm geçmişiyle
kapisafe scan-repo https://github.com/kullanici/depo --no-history

kapisafe check-key "ghp_..."                         # tek anahtarı sorgula
kapisafe check-key "AKIA..." --secret "aws-gizli"

kapisafe watch ./proje                               # sürekli izleme
kapisafe install-hook                                # pre-commit kancası
kapisafe ui                                          # web arayüzü
```

GitHub Actions:

```yaml
- run: pip install git+https://github.com/kudepi/kapisafe.git
- run: kapisafe scan . --sarif kapisafe.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: kapisafe.sarif }
```

## Kurallar: izinsiz erişim yok

KapiSafe **yalnızca** senin yerel dosyalarına, **herkese açık** depolara ve senin yapıştırdığın anahtarlara bakar.

- **Özel depolar** izinsiz taranmaz. Bu eksik bir özellik değil, kalıcı bir kuraldır. Özel depo desteği ancak sahibinin resmî GitHub App / OAuth izniyle gelir.
- `--verify` yalnızca `scan` komutundadır, `scan-repo`'da yoktur: başkasının deposunda bulunan anahtarlarla servislere kimlik doğrulaması denenmez.
- Doğrulama yalnızca sağlayıcıların yayınladığı salt-okunur kimlik uç noktalarını kullanır. Discord webhook doğrulaması mesaj **göndermez**, yalnızca bilgi okur.
- `scan-repo` yalnızca `https://github.com|gitlab.com|bitbucket.org/…` adreslerini kabul eder; yerel yol, `file://`, `ssh://` ve `ext::` reddedilir.

## Dürüst durum: neyin test edildiği

- **Motor, CLI, baseline, ZIP, git geçmişi, KVKK taslağı, risk skoru:** birim testlerle doğrulandı.
- **GitHub, Stripe doğrulayıcıları:** daha önce gerçek uç noktalara karşı denendi (Stripe sahte anahtarı doğru reddetti). GitHub için kendi makinende gerçek bir token'la bir kez denemen önerilir.
- **GitLab, npm, SendGrid, OpenAI, Telegram, Discord, Cloudflare, DigitalOcean, Heroku, Notion, Linear, PagerDuty, CircleCI, Asana, Vercel, Datadog, New Relic doğrulayıcıları:** yayınlanmış API belgelerine göre yazıldı ve **sahte HTTP yanıtlarıyla** test edildi; **gerçek servislerle henüz denenmedi.** Cloudflare ve Datadog, sağlayıcının *tam bu amaç için* sunduğu resmî "doğrula" uç noktasını kullanıyor (`/tokens/verify`, `/api/v1/validate`).
- **AWS doğrulayıcısı:** mantık yazıldı, gerçek hesapla denenmedi.
- **İyzico, PayTR, Netgsm:** desenler resmî belgelerle teyit edilmedi; değişken adı eşleşmesine dayanır, **düşük güven** olarak işaretlenir ve canlı doğrulama yoktur.
- **KVKK çıktıları** taslaktır, hukuki görüş değildir.

## Mimari

```
kapisafe/
  detectors.py    imzalar, entropi, base64, özel kurallar, KVKK / TCKN / IBAN / kart
  verifiers.py    sağlayıcının resmî API'sine canlılık sorgusu
  scanner.py      dosya, ZIP, git geçmişi, staged diff, genel depo, watch
  baseline.py     bilinen bulguları gizleme
  risk.py         0-100 risk skoru
  remediation.py  "ne yapmalı" rehberi, KVKK notu ve bildirim taslağı
  report.py       HTML rapor
  sarif.py        SARIF 2.1.0
  cli.py          komut satırı
  web/            Streamlit arayüzü (app.py, theme.py)
tests/            pytest (41 test)
```

Testler: `pip install -e ".[dev]" && pytest`

## Yol haritası

1. Genel GitHub'da sürekli, geniş çaplı izleme (GitHub Code Search API)
2. Özel depo desteği: müşteri onaylı GitHub App
3. Türkçe servisler için teyitli imzalar ve doğrulama
4. Yeni doğrulayıcıların gerçek servislerle denenmesi
5. Çok kullanıcılı web paneli, kalıcı geçmiş, e-posta/Slack bildirimi

## Lisans

Kudepi'ye özel, tüm hakları saklıdır. Açık kaynak değildir.
