"""
Remediation: bulunan her anahtar turu icin "simdi ne yapmaliyim" rehberi
ve KVKK bildirim notu.

Onemli: bir anahtari koddan / git gecmisinden silmek onu GUVENLI yapmaz.
Anahtar bir kez sizdiysa kopyalanmis olabilir; tek dogru cozum IPTAL ETMEK
(rotate) ve yenisini uretmektir.
"""

GENERAL = [
    "Önce anahtarı İPTAL et / yenile (rotate). Koddan silmek tek başına yetmez.",
    "Anahtarın sızdığı süre içinde yapılan işlemleri hesabın erişim günlüklerinden kontrol et.",
    "Yeni anahtarı kodun içine değil, ortam değişkenine / gizli yönetim servisine koy.",
]

STEPS = {
    "github_pat": "GitHub → Settings → Developer settings → Personal access tokens → ilgili token'ı Delete et.",
    "github_oauth": "GitHub → Settings → Applications → Authorized OAuth Apps → erişimi Revoke et.",
    "github_fine": "GitHub → Settings → Developer settings → Fine-grained tokens → token'ı Delete et.",
    "aws_access_key": "AWS Console → IAM → Users → Security credentials → anahtarı Deactivate, sonra Delete et; yenisini üret.",
    "aws_secret_key": "AWS Console → IAM → Users → Security credentials → ilgili anahtar çiftini Deactivate/Delete et.",
    "stripe_live": "Stripe Dashboard → Developers → API keys → anahtarı Roll et (eskisini hemen geçersiz kıl).",
    "stripe_test": "Stripe Dashboard → Developers → API keys → test anahtarını Roll et.",
    "slack_token": "Slack uygulama ayarlarından token'ı yenile / uygulamayı yeniden yükle; eski token'ı iptal et.",
    "slack_webhook": "Slack → uygulama → Incoming Webhooks → URL'yi sil ve yenisini oluştur.",
    "google_api_key": "Google Cloud Console → APIs & Services → Credentials → anahtarı sil/yenile ve kısıtla.",
    "firebase_url": "Firebase Console → Realtime Database → Rules: herkese açık okuma/yazmayı kapat; URL tek başına sır değil, asıl risk açık kurallardır.",
    "tckn": "T.C. kimlik numarası içeren dosyayı herkese açık yerden kaldır; kimin verisi olduğunu belirle ve KVKK değerlendirmesi yap.",
    "iban_tr": "IBAN tek başına para çekmeye yetmez ama dolandırıcılık/oltalamada kullanılır; sahiplerini bilgilendirmeyi değerlendir.",
    "credit_card": "Kart numarası sızdıysa ilgili bankaya bildir, kartın iptal/yenilenmesini iste; PCI DSS yükümlülüklerini kontrol et.",
    "email": "E-posta adresleri kişisel veridir; toplu liste halinde sızdıysa KVKK değerlendirmesi yap.",
    "phone_tr": "Telefon numaraları kişisel veridir; toplu liste halinde sızdıysa KVKK değerlendirmesi yap.",
    "gitlab_pat": "GitLab → Preferences → Access Tokens → token'ı Revoke et.",
    "npm_token": "npmjs.com → Access Tokens → token'ı Revoke et.",
    "sendgrid_key": "SendGrid → Settings → API Keys → anahtarı sil ve yenisini oluştur.",
    "twilio_sid": "Twilio Console → Account → API keys & tokens → Auth Token'ı yenile.",
    "telegram_bot": "Telegram'da @BotFather → /revoke ile bot token'ını yenile.",
    "discord_webhook": "Discord → Kanal Ayarları → Entegrasyonlar → Webhook'u sil ve yenisini oluştur.",
    "mailgun_key": "Mailgun → Settings → API Security → anahtarı yenile.",
    "openai_key": "OpenAI platform → API keys → anahtarı Revoke et.",
    "anthropic_key": "Anthropic Console → API keys → anahtarı sil ve yenisini oluştur.",
    "azure_storage": "Azure Portal → Storage account → Access keys → anahtarı Rotate et.",
    "private_key": "Bu anahtar çiftini kullanan yerlerde (sunucu, CI, servis) açık anahtarı kaldır ve yeni çift üret.",
    "generic_db_conn": "Veritabanı kullanıcısının parolasını değiştir; mümkünse bağlantıyı IP ile kısıtla.",
    "jwt": "Token'ı imzalayan sırrı / oturumu iptal et; token süresi dolana kadar riskli say.",
    "iyzico_key_hint": "İyzico panelinden API / Secret Key'i yenile (resmî panel adımları için İyzico belgelerine bak).",
    "paytr_key_hint": "PayTR mağaza panelinden Merchant Key/Salt'ı yenile (PayTR belgelerine bak).",
    "netgsm_key_hint": "Netgsm hesabında API parolasını değiştir.",
    "generic_high_entropy": "Bunun gerçek bir sır olup olmadığını kontrol et; öyleyse ilgili servisten iptal et.",
}

KVKK_NOTE = (
    "Kişisel veri (e-posta, telefon, T.C. kimlik no) içeren bir dosya dışarı sızmış olabilir. "
    "Bu bir kişisel veri ihlali sayılıyorsa, veri sorumlusu olarak ihlali öğrendiğin andan itibaren "
    "KVKK Kurulu'na 72 saat içinde bildirim yükümlülüğün doğabilir. İhlal olup olmadığına ve "
    "bildirim gerekip gerekmediğine hukuk danışmanınla birlikte karar ver; KapiSafe hukuki görüş vermez."
)


PII_LABELS = {
    "tckn": "T.C. kimlik numarası", "iban_tr": "TR IBAN", "credit_card": "Kredi kartı numarası",
    "email": "E-posta adresi", "phone_tr": "Telefon numarası",
}


def kvkk_draft(result, company: str = "[Şirket Unvanı]") -> str:
    """
    KVKK Kurulu'na yapılacak ihlal bildiriminin TASLAĞINI üretir.
    Hukuki görüş değildir; eksik alanlar köşeli parantezle bırakılır ve
    gönderilmeden önce veri sorumlusu / hukuk danışmanı tarafından doldurulmalıdır.
    """
    from collections import Counter
    pii = [f for f in result.findings if f.category == "pii"]
    counts = Counter(f.type for f in pii)
    unique = {t: len({f.match for f in pii if f.type == t}) for t in counts}
    rows = "\n".join(f"- {PII_LABELS.get(t, t)}: {counts[t]} kayıt ({unique[t]} benzersiz değer)" for t in counts) or "- (kişisel veri bulgusu yok)"
    files = sorted({f.file.split("@")[0] for f in pii})[:15]
    file_rows = "\n".join(f"- {x}" for x in files) or "- (yok)"
    return f"""# KVKK Veri İhlali Bildirim TASLAĞI

> Bu taslak KapiSafe tarafından otomatik üretilmiştir ve **hukuki görüş değildir**.
> Kurul'a göndermeden önce [köşeli parantezli] alanları doldurun ve hukuk danışmanınıza onaylatın.
> Bildirim yükümlülüğü doğduysa, ihlalin öğrenilmesinden itibaren 72 saat içinde yapılmalıdır.

**Veri sorumlusu:** {company}
**İhlalin tespit tarihi/saati:** [GG.AA.YYYY SS:DD]
**İhlalin öğrenildiği kaynak:** KapiSafe taraması ({result.source})

## 1. İhlalin niteliği
Kaynak kod / yapılandırma / veri dosyalarında kişisel veri içeren kayıtlar tespit edilmiştir.
Verinin üçüncü kişilerce erişilip erişilmediği: [Evet / Hayır / Bilinmiyor]

## 2. Etkilenen veri kategorileri (otomatik tespit)
{rows}

Tespit edilen dosyalar (en fazla 15):
{file_rows}

## 3. Etkilenen kişi sayısı
[Tahmini sayı — otomatik tespit yalnızca teknik kayıt sayısını gösterir]

## 4. Olası sonuçlar
[Kimlik hırsızlığı, dolandırıcılık, itibar kaybı vb. değerlendirme]

## 5. Alınan ve alınacak önlemler
- Sızıntıya konu dosya/anahtarlar erişime kapatıldı: [Evet / Hayır / Tarih]
- İlgili anahtarlar iptal edildi ve yenilendi: [Evet / Hayır / Tarih]
- Etkilenen kişilere bildirim: [Planlanan tarih]

## 6. İletişim
[Veri sorumlusu iletişim kişisi, e-posta, telefon]
"""


def advice_for(finding_type: str) -> str:
    return STEPS.get(finding_type, "İlgili servisten bu anahtarı iptal et ve yenisini üret.")
