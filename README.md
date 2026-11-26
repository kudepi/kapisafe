# KapiSafe

Kod depolarında ve yapıştırılan metinlerde unutulmuş API anahtarlarını,
sırları ve KVKK kapsamına girebilecek kişisel verileri bulan, bulduğunu
**canlı olup olmadığını sorgulayarak** doğrulayan bir tarama motoru.

Kudepi'nin ilk ürünüdür. Bu sürüm bir **spike / ilk çalışan prototip**tir —
üretime hazır bir SaaS değildir, ama çekirdek mantık gerçekten çalışır.

## Neden var

Genel araçlar (Gitleaks, TruffleHog) iyi iş görüyor, ama:
- Türkiye'ye özgü servisleri (İyzico, PayTR, Netgsm) tanımıyor
- KVKK açısından "bu bildirim gerektirir mi" diye işaretlemiyor
- Çıktısı Türkçe değil

KapiSafe bu boşluğu dolduruyor.

## Kurulum

```bash
pip install -r requirements.txt
```

## Kullanım

### 1. Yerel klasör veya dosya tara

```bash
python -m kapisafe.cli scan ./proje-klasoru --html rapor.html
```

### 2. Genel (public) GitHub deposu tara

```bash
python -m kapisafe.cli scan-repo https://github.com/kullanici/depo --html rapor.html
```

Bu komut **yalnızca genel depolarla çalışır**. Özel (private) bir depoyu
izinsiz taramaya çalışmaz — `git clone` yetkisiz erişimde zaten başarısız
olur ve bunun bir "bypass"ı yoktur. Özel depo desteği, müşterinin GitHub
üzerinden resmi bir GitHub App/OAuth yetkisi vermesiyle gelecek — bu,
teknik bir eksiklik değil, kasıtlı ve kalıcı bir kuraldır.

### 3. Tek bir anahtarı yapıştırıp sorgula

```bash
python -m kapisafe.cli check-key "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

Anahtarın türünü tanır, servisin kendi resmi API'sine sorarak **canlı
olup olmadığını**, **kime ait olduğunu** ve **nelere erişebildiğini**
gösterir. Şu an doğrulama desteği olan türler: GitHub token, AWS anahtar
çifti (`--secret` ile), Stripe anahtarı, Slack token.

AWS için ikinci parça gerekir:
```bash
python -m kapisafe.cli check-key "AKIA..." --secret "gizli-anahtar"
```

## Türkçe servis desteği — dürüst durum

`detectors.py` içinde İyzico, PayTR ve Netgsm için desen (regex) bazlı
tanıma var, ama bunlar **resmi API dokümantasyonuyla teyit edilmedi** —
alan/değişken adı eşleşmesine dayanıyor ve düşük güven seviyesiyle
işaretleniyor. Bu servisler için **doğrulama (canlı mı testi) henüz yok**;
eklemek için her sağlayıcının güvenli, salt-okunur bir API uç noktasına
ihtiyaç var. Bir sonraki adım budur.

## Mimari

```
kapisafe/
  detectors.py   — regex + entropi + KVKK/TCKN tespiti
  verifiers.py   — bulunan anahtarı sağlayıcının kendi API'sine sorma
  scanner.py     — dosya/klasör/genel depo tarama
  report.py      — HTML rapor üretimi
  cli.py         — komut satırı arayüzü
```

## Yol haritası (sırayla)

1. Genel GitHub'da sürekli, geniş çaplı tarama (GitHub Code Search API
   ile — anahtar, rate limit sahibi bir hesap gerekir)
2. Özel depo desteği: GitHub App ile müşteri onaylı bağlantı
3. Türkçe servisler için gerçek doğrulama uç noktaları
4. Web paneli (bu CLI + HTML rapor, üstüne arayüz)
5. Sürekli izleme + e-posta/Slack bildirimi

## Lisans

Kudepi'ye özel, tüm hakları saklıdır. Açık kaynak değildir.
