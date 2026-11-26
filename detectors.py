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

import math
import re
from dataclasses import dataclass
from typing import Iterator


@dataclass
class Finding:
    type: str
    label: str
    match: str
    confidence: str
    category: str
    line: int
    file: str = ""

    def redacted(self) -> str:
        """Anahtarin tamamini degil, tanima yetecek kadarini goster."""
        s = self.match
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


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def scan_text(text: str, filename: str = "") -> Iterator[Finding]:
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for type_, label, pattern, confidence in SIGNATURES:
            for m in re.finditer(pattern, line):
                yield Finding(
                    type=type_, label=label, match=m.group(0),
                    confidence=confidence, category="secret",
                    line=lineno, file=filename,
                )

        # Genel "anahtar gibi gorunen, entropisi yuksek deger" taramasi
        for m in GENERIC_ASSIGNMENT.finditer(line):
            value = m.group(2)
            ent = shannon_entropy(value)
            if ent >= 3.5:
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
        yield Finding("email", "E-posta Adresi", m.group(0), "medium", "pii", lineno, filename)
    for m in PHONE_TR_RE.finditer(line):
        yield Finding("phone_tr", "Türkiye Telefon Numarası", m.group(0), "medium", "pii", lineno, filename)
    for m in TCKN_RE.finditer(line):
        candidate = m.group(0)
        if is_valid_tckn(candidate):
            yield Finding("tckn", "T.C. Kimlik Numarası (checksum geçti)", candidate, "high", "pii", lineno, filename)
