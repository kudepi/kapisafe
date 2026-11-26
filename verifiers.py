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


VERIFIERS = {
    "github_pat": lambda key, **kw: verify_github_pat(key),
    "github_oauth": lambda key, **kw: verify_github_pat(key),
    "github_fine": lambda key, **kw: verify_github_pat(key),
    "slack_token": lambda key, **kw: verify_slack_token(key),
    "stripe_live": lambda key, **kw: verify_stripe_key(key),
    "stripe_test": lambda key, **kw: verify_stripe_key(key),
    "aws_access_key": lambda key, **kw: verify_aws_key(key, kw.get("secret")),
}


def verify(finding_type: str, key: str, **kwargs) -> dict:
    fn = VERIFIERS.get(finding_type)
    if not fn:
        return _unavailable("Bu anahtar türü için doğrulama henüz desteklenmiyor")
    return fn(key, **kwargs)
