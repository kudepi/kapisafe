"""
Baseline: "bunları zaten biliyoruz, yalnızca YENİLERİ göster".

Gizlilik: baseline dosyasına anahtarın kendisi YAZILMAZ.
- Sırlar için tür + SHA-256 özeti kullanılır (yüksek entropili olduğu için
  özetten geri üretilemez).
- Kişisel veri (T.C. kimlik no, kart vb.) kısa ve tahmin edilebilir olduğundan
  özet de güvenli olmaz; bunlar için yalnızca tür + dosya + satır tutulur.
"""

import hashlib
import json


def fingerprint(f) -> str:
    if f.category == "pii":
        return f"pii|{f.type}|{f.file}|{f.line}"
    digest = hashlib.sha256(f.match.encode()).hexdigest()[:16]
    return f"secret|{f.type}|{digest}"


def write(findings, path: str) -> int:
    fps = sorted({fingerprint(f) for f in findings})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "fingerprints": fps}, fh, indent=2)
    return len(fps)


def load(path: str) -> set:
    with open(path, encoding="utf-8") as fh:
        return set(json.load(fh).get("fingerprints", []))


def filter_new(findings, known: set):
    return [f for f in findings if fingerprint(f) not in known]
