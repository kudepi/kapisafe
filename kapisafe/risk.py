"""
Risk skoru (0-100). Tek bir sayıyla "ne kadar acil?" sorusunu yanıtlar.

Mantık: her bulgu bir ağırlık ekler; CANLI doğrulanmış bir anahtar çok daha
ağırdır, çünkü artık varsayım değil kanıtlanmış bir erişimdir. Toplam,
doygunluk eğrisiyle 0-100'e sıkıştırılır: ilk birkaç bulgu skoru hızla
yükseltir, ama skor 100'ü aşmaz.
"""

import math

BASE = {"high": 12, "medium": 5, "low": 1}
LIVE_BONUS = 35
PII_HEAVY = {"tckn", "iban_tr", "credit_card"}
PII_BONUS = 6

LEVELS = [(75, "Kritik", "#ff4d4f"), (50, "Yüksek", "#ff7a1a"), (25, "Orta", "#ffb020"), (0, "Düşük", "#4caf7d")]


def score(findings) -> int:
    raw = 0.0
    for f in findings:
        raw += BASE.get(f.confidence, 1)
        if f.verified and f.verified.get("live") is True:
            raw += LIVE_BONUS
        if f.category == "pii" and f.type in PII_HEAVY:
            raw += PII_BONUS
    return int(round(100 * (1 - math.exp(-raw / 60))))


def level(value: int):
    for limit, name, color in LEVELS:
        if value >= limit:
            return name, color
    return "Düşük", "#4caf7d"
