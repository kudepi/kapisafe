"""
Detectors: regex + entropy based secret/PII detection.

Her detector su sekli dondurur:
    {
        "type": "github_pat",
        "match": "ghp_xxx...",
        "confidence": "high" | "medium" | "low",
        "category": "secret" | "pii",
    }
"""

import base64
import math
import re
from dataclasses import dataclass
from typing import Iterator, Optional


@dataclass
class Finding:
    type: str
    label: str
    match: str
    confidence: str
    category: str
    line: int
    file: str = ""
    verified: Optional[dict] = None  # verifiers.verify() sonucu (--verify ile doldurulur)
    extra: Optional[dict] = None     # git gecmisi: commit / yazar / tarih

    def redacted(self) -> str:
        """Degerin tamamini degil, tanima yetecek kadarini goster.
        Kisisel veride (T.C. kimlik no, e-posta...) cok daha az gosterilir."""
        s = self.match
        if self.category == "pii":
            if self.type == "tckn":
                return "*" * 9 + s[-2:]
            if self.type == "email" and "@" in s:
                user, domain = s.split("@", 1)
                return user[:1] + "***@" + domain
            if self.type == "phone_tr":
                return "*" * (len(s) - 2) + s[-2:]
            if self.type == "iban_tr":
                c = s.replace(" ", "")
                return c[:4] + " **** **** **** **** " + c[-2:]
            if self.type == "credit_card":
                return s[:6] + "******" + s[-4:]  # PCI DSS'in izin verdigi bicim
        if len(s) <= 10:
            return s[:2] + "***"
        return s[:6] + "..." + s[-4:]


# ---------------------------------------------------------------------------
# Bilinen servis imzalari (regex ile dogrudan taninabilen formatlar)
# ---------------------------------------------------------------------------

SIGNATURES = [
    # (type, label, regex, confidence)
    ("github_pat", "GitHub Personal Access Token", r"\bghp_[A-Za-z0-9]{36}\b", "high"),
    ("github_oauth", "GitHub OAuth Token", r"\bgho_[A-Za-z0-9]{36}\b", "high"),
    ("github_fine", "GitHub Fine-Grained Token", r"\bgithub_pat_[A-Za-z0-9_]{70,}\b", "high"),
    ("aws_access_key", "AWS Access Key ID", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "high"),
    ("aws_secret_key", "AWS Secret Access Key (olasi)", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", "medium"),
    ("stripe_live", "Stripe Live Secret Key", r"\bsk_live_[A-Za-z0-9]{24,}\b", "high"),
    ("stripe_test", "Stripe Test Secret Key", r"\bsk_test_[A-Za-z0-9]{24,}\b", "medium"),
    ("slack_token", "Slack Token", r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b", "high"),
    ("slack_webhook", "Slack Webhook URL", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}", "high"),
    ("google_api_key", "Google API Key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "medium"),
    ("firebase_url", "Firebase Realtime DB URL", r"https://[a-z0-9-]+\.firebaseio\.com", "low"),
    ("jwt", "JSON Web Token (JWT)", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium"),
    ("private_key", "Private Key Bloğu", r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----", "high"),
    ("generic_db_conn", "Veritabanı Bağlantı Dizesi", r"(postgres|mysql|mongodb(\+srv)?)://[^\s'\"]{10,}", "high"),
    ("gitlab_pat", "GitLab Personal Access Token", r"\bglpat-[A-Za-z0-9_\-]{20}\b", "high"),
    ("npm_token", "npm Access Token", r"\bnpm_[A-Za-z0-9]{36}\b", "high"),
    ("sendgrid_key", "SendGrid API Key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", "high"),
    ("twilio_sid", "Twilio Account SID", r"\bAC[a-f0-9]{32}\b", "medium"),
    ("telegram_bot", "Telegram Bot Token", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", "medium"),
    ("discord_webhook", "Discord Webhook URL", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+", "high"),
    ("mailgun_key", "Mailgun API Key", r"\bkey-[0-9a-f]{32}\b", "medium"),
    ("openai_key", "OpenAI API Key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b", "medium"),
    ("anthropic_key", "Anthropic API Key", r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b", "high"),
    ("azure_storage", "Azure Storage Bağlantı Dizesi", r"DefaultEndpointsProtocol=https;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{40,}", "high"),

    # --- Genis imza paketi: yaygin SaaS / bulut servisleri ---
    ("heroku_key", "Heroku API Key (olası)", r"(?i)heroku[_-]?(api[_-]?)?key\s*[:=]\s*['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "medium"),
    ("digitalocean_token", "DigitalOcean Personal Access Token", r"\bdop_v1_[a-f0-9]{64}\b", "high"),
    ("cloudflare_token", "Cloudflare API Token", r"(?i)cloudflare[_-]?(api[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9_-]{40}\b", "high"),
    ("cloudflare_global_key", "Cloudflare Global API Key (olası)", r"(?i)cloudflare[_-]?(global[_-]?)?(api[_-]?)?key\s*[:=]\s*['\"]?[a-f0-9]{37}\b", "medium"),
    ("vault_token", "HashiCorp Vault Token", r"\b[hs]\.[A-Za-z0-9]{24,}\b", "medium"),
    ("supabase_key", "Supabase Service Role Key (JWT)", r"(?i)supabase[_-]?(service[_-]?role[_-]?|anon[_-]?)?key\s*[:=]\s*['\"]?eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "high"),
    ("vercel_token", "Vercel Token", r"(?i)vercel[_-]?(api[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9]{24}\b", "medium"),
    ("shopify_token", "Shopify Access Token", r"\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}\b", "high"),
    ("square_token", "Square Access Token", r"\bEAAA[A-Za-z0-9_-]{48,}\b", "high"),
    ("paypal_token", "PayPal/Braintree Access Token (olası)", r"(?i)access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}", "high"),
    ("okta_token", "Okta API Token (olası)", r"(?i)okta[_-]?(api[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9_-]{40}\b", "medium"),
    ("auth0_client_secret", "Auth0 Client Secret (olası)", r"(?i)auth0[_-]?client[_-]?secret\s*[:=]\s*['\"]?[A-Za-z0-9_-]{48,}\b", "medium"),
    ("algolia_admin_key", "Algolia Admin API Key (olası)", r"(?i)algolia[_-]?(admin[_-]?)?(api[_-]?)?key\s*[:=]\s*['\"]?[a-f0-9]{32}\b", "medium"),
    ("mapbox_token", "Mapbox Secret Token", r"\bsk\.eyJ1[A-Za-z0-9._-]{40,}\b", "high"),
    ("newrelic_key", "New Relic License/API Key (olası)", r"(?i)new[_-]?relic[_-]?(license[_-]?|api[_-]?)?key\s*[:=]\s*['\"]?[A-Za-z0-9]{40}\b", "medium"),
    ("datadog_api_key", "Datadog API Key (olası)", r"(?i)dd[_-]?api[_-]?key\s*[:=]\s*['\"]?[a-f0-9]{32}\b", "medium"),
    ("circleci_token", "CircleCI Personal Token (olası)", r"(?i)circleci[_-]?(api[_-]?)?token\s*[:=]\s*['\"]?[a-f0-9]{40}\b", "medium"),
    ("terraform_token", "Terraform Cloud Token", r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}\b", "high"),
    ("meta_access_token", "Facebook/Meta Access Token (olası)", r"\bEAA[A-Za-z0-9]{60,}\b", "medium"),
    ("linear_api_key", "Linear API Key", r"\blin_api_[A-Za-z0-9]{40}\b", "high"),
    ("notion_token", "Notion Integration Token", r"\bntn_[A-Za-z0-9]{40,}\b|\bsecret_[A-Za-z0-9]{43}\b", "high"),
    ("asana_token", "Asana Personal Access Token (olası)", r"(?i)asana[_-]?(pat|token)\s*[:=]\s*['\"]?\d/\d{10,}:[A-Za-z0-9]{32}", "medium"),
    ("zendesk_token", "Zendesk API Token (olası)", r"(?i)zendesk[_-]?(api[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9]{40}\b", "medium"),
    ("intercom_token", "Intercom Access Token (olası)", r"(?i)intercom[_-]?(access[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9=_-]{59,}", "medium"),
    ("segment_write_key", "Segment Write Key (olası)", r"(?i)segment[_-]?write[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9]{32}\b", "medium"),
    ("sentry_dsn", "Sentry DSN", r"https://[a-f0-9]{32}@[a-zA-Z0-9.-]+\.ingest\.sentry\.io/\d+", "medium"),
    ("pagerduty_key", "PagerDuty API Key (olası)", r"(?i)pagerduty[_-]?(api[_-]?)?key\s*[:=]\s*['\"]?[A-Za-z0-9+_-]{20}\b", "medium"),
    ("pypi_token", "PyPI Upload Token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b", "high"),
    ("dockerhub_token", "Docker Hub Personal Access Token", r"\bdckr_pat_[A-Za-z0-9_-]{27}\b", "high"),
    ("linkedin_token", "LinkedIn Access Token (olası)", r"(?i)linkedin[_-]?(access[_-]?)?token\s*[:=]\s*['\"]?[A-Za-z0-9]{60,}", "low"),
    ("twitter_bearer", "X/Twitter Bearer Token (olası)", r"\bAAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{20,}\b", "medium"),

    # --- Turkiye'ye ozgu servisler: FORMAT TAHMINI, dogrulama henuz yok ---
    # Bu imzalar servis saglayicilarin yayinlanmis resmi dokumantasyonuyla
    # teyit edilmedi; alan adi / değişken adı eslesmesine dayanir.
    # Bkz. README -> "Turkce Servis Destegi" bolumu.
    ("iyzico_key_hint", "İyzico Anahtarı (olası)", r"(?i)(iyzico[_-]?(api|secret)[_-]?key)\s*[:=]\s*['\"]?(sandbox-)?[A-Za-z0-9]{16,}", "low"),
    ("paytr_key_hint", "PayTR Merchant Bilgisi (olası)", r"(?i)(paytr[_-]?merchant[_-]?(key|salt))\s*[:=]\s*['\"]?[A-Za-z0-9]{10,}", "low"),
    ("netgsm_key_hint", "Netgsm Kimlik Bilgisi (olası)", r"(?i)netgsm[_-]?(usercode|password)\s*[:=]\s*['\"]?[A-Za-z0-9]{4,}", "low"),
]

GENERIC_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=]{20,})['\"]?"
)


IGNORE_MARK = "kapisafe:ignore"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


PLACEHOLDER_WORDS = (
    "example", "your", "xxxx", "changeme", "change_me", "placeholder", "dummy",
    "sample", "<", "${", "{{", "todo", "yourkey", "insert", "replace",
)


def looks_like_placeholder(value: str) -> bool:
    v = value.lower()
    return any(w in v for w in PLACEHOLDER_WORDS) or len(set(v)) <= 3


def add_custom_rules(rules) -> int:
    """Kullanici kurallarini imza listesine ekler. Her kural: id, label, regex, confidence."""
    n = 0
    for r in rules:
        re.compile(r["regex"])  # gecersiz regex'i hemen yakala
        SIGNATURES.append((r["id"], r.get("label", r["id"]), r["regex"], r.get("confidence", "medium")))
        n += 1
    return n


def load_custom_rules(path: str) -> int:
    """.kapisafe.toml dosyasindaki [[rule]] bloklarini yukler."""
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        import tomli as tomllib
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    return add_custom_rules(data.get("rule", []))


_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _b64_decoded(line: str):
    """Satirdaki base64 gibi gorunen parcalari cozer; yalniz okunur metin cikanlari dondurur."""
    for m in _B64_RE.finditer(line):
        tok = m.group(0)
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
        except Exception:
            continue
        if not raw:
            continue
        text = raw.decode("utf-8", errors="ignore")
        printable = sum(32 <= ord(c) < 127 for c in text)
        if len(text) >= 12 and printable / max(len(raw), 1) >= 0.9:
            yield tok, text


def _signature_findings(line, lineno, filename, label_suffix=""):
    spans = []
    for type_, label, pattern, confidence in SIGNATURES:
        for m in re.finditer(pattern, line):
            if type_ == "openai_key" and m.group(0).startswith("sk-ant-"):
                continue  # Anthropic anahtari OpenAI gibi tekrar raporlanmasin
            spans.append(m.span())
            yield Finding(
                type=type_, label=label + label_suffix, match=m.group(0),
                confidence=confidence, category="secret",
                line=lineno, file=filename,
            ), m.span()


def scan_text(text: str, filename: str = "") -> Iterator[Finding]:
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if IGNORE_MARK in line:
            continue  # kullanici bu satiri bilerek isaretledi
        sig_spans = []
        for f, span in _signature_findings(line, lineno, filename):
            sig_spans.append(span)
            yield f

        # Base64 ile gizlenmis sirlar (tek seviye)
        for tok, decoded in _b64_decoded(line):
            for f, _ in _signature_findings(decoded, lineno, filename, " (base64 içinde)"):
                yield f

        # Genel "anahtar gibi gorunen, entropisi yuksek deger" taramasi
        for m in GENERIC_ASSIGNMENT.finditer(line):
            value = m.group(2)
            vs = m.start(2)
            if any(a <= vs < b for a, b in sig_spans):
                continue  # zaten taninmis bir imzanin icinde
            if looks_like_placeholder(value):
                continue  # "your_api_key_here" gibi yer tutucular
            if shannon_entropy(value) >= 3.5:
                yield Finding(
                    type="generic_high_entropy", label="Yüksek Entropili Değer (olası anahtar)",
                    match=value, confidence="low", category="secret",
                    line=lineno, file=filename,
                )

        for f in scan_pii_line(line, lineno, filename):
            yield f


# ---------------------------------------------------------------------------
# KVKK / kisisel veri tespiti
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_TR_RE = re.compile(r"\b(0?5\d{2})[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b")
TCKN_RE = re.compile(r"\b[1-9]\d{10}\b")
IBAN_TR_RE = re.compile(r"\bTR\d{2}(?:[ ]?\d{4}){5}[ ]?\d{2}\b")
DIGIT_RUN_RE = re.compile(r"\d+(?:[ -]\d+)*")


def is_valid_iban_tr(iban: str) -> bool:
    """TR IBAN: 26 karakter + ISO 13616 mod-97 kontrolu."""
    iban = iban.replace(" ", "").upper()
    if len(iban) != 26 or not iban.startswith("TR") or not iban[2:].isdigit():
        return False
    rearranged = iban[4:] + iban[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return int(num) % 97 == 1


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number][::-1]
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return total % 10 == 0


def _card_prefix_ok(n: str) -> bool:
    return (n[0] == "4" or n[:2] in {"51", "52", "53", "54", "55", "34", "37"}
            or 2221 <= int(n[:4]) <= 2720 or n[:4] == "9792")  # Visa, MC, Amex, Troy


def is_valid_tckn(number: str) -> bool:
    """Turkiye Cumhuriyeti Kimlik Numarasi algoritma dogrulamasi (resmi, acik algoritma)."""
    if len(number) != 11 or not number.isdigit() or number[0] == "0":
        return False
    digits = [int(c) for c in number]
    odd_sum = sum(digits[0:9:2])   # 1,3,5,7,9
    even_sum = sum(digits[1:8:2])  # 2,4,6,8
    d10 = ((odd_sum * 7) - even_sum) % 10
    d11 = (sum(digits[0:10])) % 10
    return d10 == digits[9] and d11 == digits[10]


def scan_pii_line(line: str, lineno: int, filename: str) -> Iterator[Finding]:
    for m in EMAIL_RE.finditer(line):
        if re.search(r"://[^\s@]*$", line[:m.start()]):
            continue  # postgres://kullanici:parola@host gibi baglanti dizesi, e-posta degil
        yield Finding("email", "E-posta Adresi", m.group(0), "medium", "pii", lineno, filename)
    for m in PHONE_TR_RE.finditer(line):
        yield Finding("phone_tr", "Türkiye Telefon Numarası", m.group(0), "medium", "pii", lineno, filename)
    for m in TCKN_RE.finditer(line):
        candidate = m.group(0)
        if is_valid_tckn(candidate):
            yield Finding("tckn", "T.C. Kimlik Numarası (checksum geçti)", candidate, "high", "pii", lineno, filename)
    for m in IBAN_TR_RE.finditer(line):
        if is_valid_iban_tr(m.group(0)):
            yield Finding("iban_tr", "TR IBAN (mod-97 geçti)", m.group(0), "high", "pii", lineno, filename)
    for m in DIGIT_RUN_RE.finditer(line):
        # Bitisik rakam gruplari baska bir sayiyla (orn. IBAN sonu) yapisabilir:
        # her ardisik grup altdizisini dene, ilk gecerli karti al.
        groups = re.split(r"[ -]", m.group(0))
        found = False
        for i in range(len(groups)):
            for j in range(len(groups), i, -1):
                digits = "".join(groups[i:j])
                if 13 <= len(digits) <= 19 and _card_prefix_ok(digits) and luhn_ok(digits):
                    yield Finding("credit_card", "Kredi Kartı No (Luhn geçti)", digits, "high", "pii", lineno, filename)
                    found = True
                    break
            if found:
                break
