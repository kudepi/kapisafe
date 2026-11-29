"""
Verifiers: bulunan (veya kullanicinin dogrudan yapistirdigi) bir anahtari,
servis saglayicinin KENDI resmi API'sine sorarak canliligini ve
yetkilerini ogrenir.

Prensip: yalnizca saglayicinin yayinladigi, salt-okunur / kimlik dogrulama
amacli, resmi uc noktalari kullanilir (orn. GitHub /user, AWS
GetCallerIdentity, Stripe /v1/account, Slack auth.test). Baska hicbir
sisteme yetkisiz erisim denenmez.

Her verifier su sekli dondurur:
    {
        "live": True/False/None (None = kontrol edilemedi),
        "identity": "insan tarafindan okunabilir kimlik bilgisi",
        "capabilities": [...],   # bulunabilen yetki/kapsam listesi
        "raw_note": "..."        # varsa ek aciklama / hata
    }
"""

from typing import Optional

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

TIMEOUT = 6


def _unavailable(note: str) -> dict:
    return {"live": None, "identity": None, "capabilities": [], "raw_note": note}


def verify_github_pat(token: str) -> dict:
    if requests is None:
        return _unavailable("requests kütüphanesi kurulu değil")
    try:
        r = requests.get(
            "https://api.github.com/user",
            headers={"Authorization": f"token {token}"},
            timeout=TIMEOUT,
        )
    except Exception as e:
        return _unavailable(f"Bağlantı hatası: {e}")

    if r.status_code == 401:
        return {"live": False, "identity": None, "capabilities": [], "raw_note": "Token geçersiz veya iptal edilmiş"}
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")

    data = r.json()
    scopes = r.headers.get("X-OAuth-Scopes", "")
    caps = [s.strip() for s in scopes.split(",") if s.strip()] or ["(klasik token değil / ince-taneli token, kapsam başlıkta görünmüyor)"]
    return {
        "live": True,
        "identity": f"GitHub kullanıcısı: {data.get('login')} (hesap oluşturma: {data.get('created_at', '?')})",
        "capabilities": caps,
        "raw_note": "GET /user ile doğrulandı",
    }


def verify_slack_token(token: str) -> dict:
    if requests is None:
        return _unavailable("requests kütüphanesi kurulu değil")
    try:
        r = requests.post(
            "https://slack.com/api/auth.test",
            headers={"Authorization": f"Bearer {token}"},
            timeout=TIMEOUT,
        )
        data = r.json()
    except Exception as e:
        return _unavailable(f"Bağlantı hatası: {e}")

    if not data.get("ok"):
        return {"live": False, "identity": None, "capabilities": [], "raw_note": data.get("error", "bilinmeyen hata")}

    return {
        "live": True,
        "identity": f"Slack çalışma alanı: {data.get('team')} / kullanıcı: {data.get('user')}",
        "capabilities": ["auth.test ile doğrulandı — tam kapsam listesi için OAuth uygulaması ayarlarına bakılmalı"],
        "raw_note": "",
    }


def verify_stripe_key(key: str) -> dict:
    if requests is None:
        return _unavailable("requests kütüphanesi kurulu değil")
    try:
        r = requests.get(
            "https://api.stripe.com/v1/account",
            auth=(key, ""),
            timeout=TIMEOUT,
        )
    except Exception as e:
        return _unavailable(f"Bağlantı hatası: {e}")

    if r.status_code == 401:
        return {"live": False, "identity": None, "capabilities": [], "raw_note": "Anahtar geçersiz veya iptal edilmiş"}
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")

    data = r.json()
    caps = []
    for cap, val in (data.get("capabilities") or {}).items():
        caps.append(f"{cap}: {val}")
    if not caps:
        caps = ["Yetki listesi bu anahtarla görünür değil (kısıtlı anahtar olabilir)"]
    return {
        "live": True,
        "identity": f"Stripe hesabı: {data.get('id')} / ülke: {data.get('country', '?')}",
        "capabilities": caps,
        "raw_note": "GET /v1/account ile doğrulandı",
    }


def verify_aws_key(access_key_id: str, secret_access_key: Optional[str] = None) -> dict:
    if not secret_access_key:
        return _unavailable("AWS anahtarları çift halinde çalışır: Access Key ID tek başına doğrulanamaz, Secret Access Key de gerekli")
    try:
        import boto3
        from botocore.exceptions import ClientError
    except ImportError:
        return _unavailable("boto3 kurulu değil (pip install boto3)")

    try:
        client = boto3.client(
            "sts",
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
        )
        identity = client.get_caller_identity()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("InvalidClientTokenId", "SignatureDoesNotMatch"):
            return {"live": False, "identity": None, "capabilities": [], "raw_note": "Anahtar geçersiz"}
        return _unavailable(f"AWS hatası: {code}")
    except Exception as e:
        return _unavailable(f"Bağlantı hatası: {e}")

    return {
        "live": True,
        "identity": f"AWS hesap: {identity.get('Account')} / ARN: {identity.get('Arn')}",
        "capabilities": ["Kimlik doğrulandı (sts:GetCallerIdentity) — ek izinleri (IAM policy) görmek için ayrı sorgu ve izin gerekir"],
        "raw_note": "",
    }


def _simple_get(url, headers=None, **kw):
    """Ortak, salt-okunur GET. (yanit, hata_notu) dondurur."""
    if requests is None:
        return None, "requests kütüphanesi kurulu değil"
    try:
        return requests.get(url, headers=headers or {}, timeout=TIMEOUT, **kw), None
    except Exception as e:
        return None, f"Bağlantı hatası: {e}"


def _simple_post(url, headers=None, json_body=None, **kw):
    if requests is None:
        return None, "requests kütüphanesi kurulu değil"
    try:
        return requests.post(url, headers=headers or {}, json=json_body or {}, timeout=TIMEOUT, **kw), None
    except Exception as e:
        return None, f"Bağlantı hatası: {e}"


def _dead(note):
    return {"live": False, "identity": None, "capabilities": [], "raw_note": note}


def verify_gitlab_pat(token: str) -> dict:
    r, err = _simple_get("https://gitlab.com/api/v4/personal_access_tokens/self", {"PRIVATE-TOKEN": token})
    if err:
        return _unavailable(err)
    if r.status_code == 401:
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json()
    caps = [f"kapsam: {', '.join(d.get('scopes', [])) or '?'}"]
    if d.get("expires_at"):
        caps.append(f"son kullanma: {d['expires_at']}")
    return {"live": bool(d.get("active", True)), "identity": f"GitLab token: {d.get('name', '?')} (kullanıcı #{d.get('user_id', '?')})",
            "capabilities": caps, "raw_note": "GET /personal_access_tokens/self ile doğrulandı"}


def verify_npm_token(token: str) -> dict:
    r, err = _simple_get("https://registry.npmjs.org/-/whoami", {"Authorization": f"Bearer {token}"})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    return {"live": True, "identity": f"npm kullanıcısı: {r.json().get('username', '?')}",
            "capabilities": ["Bu token ile paket yayınlama yetkisi olabilir — npm hesabında token türünü kontrol et"],
            "raw_note": "GET /-/whoami ile doğrulandı"}


def verify_sendgrid_key(key: str) -> dict:
    r, err = _simple_get("https://api.sendgrid.com/v3/scopes", {"Authorization": f"Bearer {key}"})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    scopes = r.json().get("scopes", [])
    return {"live": True, "identity": "SendGrid hesabı (anahtar çalışıyor)",
            "capabilities": scopes[:25] + ([f"... +{len(scopes) - 25} yetki daha"] if len(scopes) > 25 else []),
            "raw_note": "GET /v3/scopes ile doğrulandı"}


def verify_openai_key(key: str) -> dict:
    r, err = _simple_get("https://api.openai.com/v1/models", {"Authorization": f"Bearer {key}"})
    if err:
        return _unavailable(err)
    if r.status_code == 401:
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    n = len(r.json().get("data", []))
    return {"live": True, "identity": "OpenAI hesabı (anahtar çalışıyor)",
            "capabilities": [f"{n} modele erişebiliyor — kullanım ve harcama sınırını panelden kontrol et"],
            "raw_note": "GET /v1/models ile doğrulandı"}


def verify_telegram_bot(token: str) -> dict:
    r, err = _simple_get(f"https://api.telegram.org/bot{token}/getMe")
    if err:
        return _unavailable(err.replace(token, "***"))
    if r.status_code in (401, 404):
        return _dead("Bot token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json().get("result", {})
    return {"live": True, "identity": f"Telegram botu: @{d.get('username', '?')}",
            "capabilities": ["Bot adına mesaj gönderebilir ve gelen mesajları okuyabilir"],
            "raw_note": "getMe ile doğrulandı"}


def verify_discord_webhook(url: str) -> dict:
    r, err = _simple_get(url)  # GET webhook bilgisini verir, mesaj GONDERMEZ
    if err:
        return _unavailable(err)
    if r.status_code in (401, 404):
        return _dead("Webhook silinmiş veya geçersiz")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json()
    return {"live": True, "identity": f"Discord webhook: {d.get('name', '?')} (kanal #{d.get('channel_id', '?')})",
            "capabilities": ["Bu kanala herkes adına mesaj gönderebilir"], "raw_note": "GET webhook ile doğrulandı (mesaj gönderilmedi)"}


def verify_cloudflare_token(token: str) -> dict:
    """Cloudflare'in TAM BU AMAÇ için sunduğu resmî uç noktası: token doğrulama."""
    r, err = _simple_get("https://api.cloudflare.com/client/v4/user/tokens/verify",
                          {"Authorization": f"Bearer {token}"})
    if err:
        return _unavailable(err)
    if r.status_code in (400, 401, 403):
        return _dead("Token geçersiz veya devre dışı")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json().get("result", {})
    status = d.get("status", "?")
    return {"live": status == "active", "identity": f"Cloudflare token: {d.get('id', '?')} (durum: {status})",
            "capabilities": ["Token geçerli — hangi bölge/izinlere sahip olduğunu Cloudflare panelinden kontrol et"],
            "raw_note": "GET /user/tokens/verify ile doğrulandı"}


def verify_digitalocean_token(token: str) -> dict:
    r, err = _simple_get("https://api.digitalocean.com/v2/account", {"Authorization": f"Bearer {token}"})
    if err:
        return _unavailable(err)
    if r.status_code == 401:
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    a = r.json().get("account", {})
    return {"live": True, "identity": f"DigitalOcean hesabı: {a.get('email', '?')} (durum: {a.get('status', '?')})",
            "capabilities": [f"Droplet limiti: {a.get('droplet_limit', '?')}"],
            "raw_note": "GET /v2/account ile doğrulandı"}


def verify_heroku_key(key: str) -> dict:
    r, err = _simple_get("https://api.heroku.com/account",
                          {"Authorization": f"Bearer {key}", "Accept": "application/vnd.heroku+json; version=3"})
    if err:
        return _unavailable(err)
    if r.status_code == 401:
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json()
    return {"live": True, "identity": f"Heroku hesabı: {d.get('email', '?')}",
            "capabilities": ["Hesaba tam erişim — acil iptal gerektirir"],
            "raw_note": "GET /account ile doğrulandı"}


def verify_notion_token(token: str) -> dict:
    r, err = _simple_get("https://api.notion.com/v1/users/me",
                          {"Authorization": f"Bearer {token}", "Notion-Version": "2022-06-28"})
    if err:
        return _unavailable(err)
    if r.status_code == 401:
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json()
    return {"live": True, "identity": f"Notion entegrasyonu: {d.get('name', '?')} (tür: {d.get('type', '?')})",
            "capabilities": ["Bağlı sayfalara okuma/yazma erişimi olabilir"],
            "raw_note": "GET /v1/users/me ile doğrulandı"}


def verify_linear_key(key: str) -> dict:
    r, err = _simple_post("https://api.linear.app/graphql", {"Authorization": key},
                          {"query": "{ viewer { id name email } }"})
    if err:
        return _unavailable(err)
    if r.status_code in (400, 401):
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    v = (r.json().get("data") or {}).get("viewer")
    if not v:
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    return {"live": True, "identity": f"Linear kullanıcısı: {v.get('name', '?')} ({v.get('email', '?')})",
            "capabilities": ["Takımın Linear verisine (iş akışları, yorumlar) erişebilir"],
            "raw_note": "GraphQL viewer sorgusuyla doğrulandı"}


def verify_pagerduty_key(key: str) -> dict:
    r, err = _simple_get("https://api.pagerduty.com/users/me", {"Authorization": f"Token token={key}"})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    u = r.json().get("user", {})
    return {"live": True, "identity": f"PagerDuty kullanıcısı: {u.get('name', '?')} ({u.get('email', '?')})",
            "capabilities": ["Nöbet/olay yönetimine erişebilir"], "raw_note": "GET /users/me ile doğrulandı"}


def verify_circleci_token(token: str) -> dict:
    r, err = _simple_get("https://circleci.com/api/v2/me", {"Circle-Token": token})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    return {"live": True, "identity": f"CircleCI kullanıcısı: {r.json().get('login', '?')}",
            "capabilities": ["Build geçmişine ve ortam değişkenlerine erişebilir"],
            "raw_note": "GET /me ile doğrulandı"}


def verify_asana_token(token: str) -> dict:
    r, err = _simple_get("https://app.asana.com/api/1.0/users/me", {"Authorization": f"Bearer {token}"})
    if err:
        return _unavailable(err)
    if r.status_code == 401:
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    d = r.json().get("data", {})
    return {"live": True, "identity": f"Asana kullanıcısı: {d.get('name', '?')} ({d.get('email', '?')})",
            "capabilities": ["Erişilen çalışma alanlarındaki tüm görevlere erişebilir"],
            "raw_note": "GET /users/me ile doğrulandı"}


def verify_vercel_token(token: str) -> dict:
    r, err = _simple_get("https://api.vercel.com/v2/user", {"Authorization": f"Bearer {token}"})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Token geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    u = r.json().get("user", {})
    return {"live": True, "identity": f"Vercel kullanıcısı: {u.get('username', '?')} ({u.get('email', '?')})",
            "capabilities": ["Projelere ve ortam değişkenlerine erişebilir"],
            "raw_note": "GET /v2/user ile doğrulandı"}


def verify_datadog_key(key: str) -> dict:
    """Datadog'un TAM BU AMAÇ için sunduğu resmî uç noktası: API key doğrulama."""
    r, err = _simple_get("https://api.datadoghq.com/api/v1/validate", {"DD-API-KEY": key})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    return {"live": bool(r.json().get("valid")), "identity": "Datadog hesabı (anahtar geçerli)",
            "capabilities": ["Metrik ve log gönderimi için kullanılabilir"],
            "raw_note": "GET /api/v1/validate ile doğrulandı"}


def verify_newrelic_key(key: str) -> dict:
    r, err = _simple_post("https://api.newrelic.com/graphql", {"Api-Key": key},
                          {"query": "{ actor { user { name email } } }"})
    if err:
        return _unavailable(err)
    if r.status_code in (401, 403):
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    if r.status_code != 200:
        return _unavailable(f"Beklenmeyen yanıt: {r.status_code}")
    u = (((r.json().get("data") or {}).get("actor") or {}).get("user") or {})
    if not u:
        return _dead("Anahtar geçersiz veya iptal edilmiş")
    return {"live": True, "identity": f"New Relic kullanıcısı: {u.get('name', '?')} ({u.get('email', '?')})",
            "capabilities": ["Hesabın tüm telemetri verisine (NerdGraph) erişebilir"],
            "raw_note": "NerdGraph actor.user sorgusuyla doğrulandı"}


VERIFIERS = {
    "github_pat": lambda key, **kw: verify_github_pat(key),
    "github_oauth": lambda key, **kw: verify_github_pat(key),
    "github_fine": lambda key, **kw: verify_github_pat(key),
    "slack_token": lambda key, **kw: verify_slack_token(key),
    "stripe_live": lambda key, **kw: verify_stripe_key(key),
    "stripe_test": lambda key, **kw: verify_stripe_key(key),
    "aws_access_key": lambda key, **kw: verify_aws_key(key, kw.get("secret")),
    "gitlab_pat": lambda key, **kw: verify_gitlab_pat(key),
    "npm_token": lambda key, **kw: verify_npm_token(key),
    "sendgrid_key": lambda key, **kw: verify_sendgrid_key(key),
    "openai_key": lambda key, **kw: verify_openai_key(key),
    "anthropic_key": lambda key, **kw: _unavailable("Anthropic için salt-okunur kimlik uç noktası doğrulanmadı; panelden kontrol et"),
    "shopify_token": lambda key, **kw: _unavailable("Doğrulama için mağaza adı (myshop.myshopify.com) gerekir; bu bilgi anahtardan çıkarılamaz"),
    "supabase_key": lambda key, **kw: _unavailable("Doğrulama için proje referansı (project ref) gerekir; bu bilgi anahtardan çıkarılamaz"),
    "algolia_admin_key": lambda key, **kw: _unavailable("Doğrulama için Application ID gerekir; bu bilgi anahtardan çıkarılamaz"),
    "okta_token": lambda key, **kw: _unavailable("Doğrulama için Okta kiracı (tenant) alan adı gerekir; bu bilgi anahtardan çıkarılamaz"),
    "mapbox_token": lambda key, **kw: _unavailable("Doğrulama için hesap kullanıcı adı gerekir; bu bilgi anahtardan çıkarılamaz"),
    "zendesk_token": lambda key, **kw: _unavailable("Doğrulama için Zendesk alt alan adı (subdomain) gerekir; bu bilgi anahtardan çıkarılamaz"),
    "pypi_token": lambda key, **kw: _unavailable("PyPI, upload token'ları için salt-okunur bir 'kimdir' uç noktası sunmuyor; token'ı PyPI hesabından kontrol et"),
    "dockerhub_token": lambda key, **kw: _unavailable("Doğrulama için Docker Hub kullanıcı adı gerekir; bu bilgi anahtardan çıkarılamaz"),
    "twitter_bearer": lambda key, **kw: _unavailable("X/Twitter bearer token doğrulaması kapsam gerektirir ve güvenilir tek-adımda yapılamıyor; panelden kontrol et"),
    "telegram_bot": lambda key, **kw: verify_telegram_bot(key),
    "discord_webhook": lambda key, **kw: verify_discord_webhook(key),
    "cloudflare_token": lambda key, **kw: verify_cloudflare_token(key),
    "digitalocean_token": lambda key, **kw: verify_digitalocean_token(key),
    "heroku_key": lambda key, **kw: verify_heroku_key(key),
    "notion_token": lambda key, **kw: verify_notion_token(key),
    "linear_api_key": lambda key, **kw: verify_linear_key(key),
    "pagerduty_key": lambda key, **kw: verify_pagerduty_key(key),
    "circleci_token": lambda key, **kw: verify_circleci_token(key),
    "asana_token": lambda key, **kw: verify_asana_token(key),
    "vercel_token": lambda key, **kw: verify_vercel_token(key),
    "datadog_api_key": lambda key, **kw: verify_datadog_key(key),
    "newrelic_key": lambda key, **kw: verify_newrelic_key(key),
}


def verify(finding_type: str, key: str, **kwargs) -> dict:
    fn = VERIFIERS.get(finding_type)
    if not fn:
        return _unavailable("Bu anahtar türü için doğrulama henüz desteklenmiyor")
    return fn(key, **kwargs)
