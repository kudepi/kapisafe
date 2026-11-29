"""
OSINT: GitHub'ın KENDİ resmî, herkese açık "Code Search" API'si üzerinden
HEDEFLİ arama yapar (ör. "şirketimin özel anahtar biçimi başka yerde public
olarak göründü mü?").

Bu modül:
- Yalnızca https://api.github.com/search/code uç noktasını kullanır
  (GitHub'ın kendi sunduğu, belgelenmiş, herkese açık arama).
- Kullanıcının KENDİ GitHub token'ını ister (arama hız sınırı hesaba bağlıdır).
- Tek, kullanıcı tarafından yazılan bir sorguyla sınırlıdır: rastgele, sınırsız
  biçimde "interneti tara" davranışı YAPMAZ.
- Üçüncü taraf sunuculara doğrudan istek atmaz, port/servis taraması yapmaz.

Bu nedenle KapiSafe'in "izinsiz erişim yok" kuralını ihlal etmez: GitHub zaten
bu aramayı herkese sunuyor, biz yalnızca sonucu okuyup aynı tespit motorundan
geçiriyoruz.
"""

from dataclasses import dataclass
from typing import List, Optional

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

from . import detectors

API_URL = "https://api.github.com/search/code"
TIMEOUT = 15


@dataclass
class CodeHit:
    repo: str
    path: str
    html_url: str
    findings: List[detectors.Finding]


def search_public_code(query: str, token: str, max_results: int = 30) -> List[CodeHit]:
    """
    GitHub'ın herkese açık kod aramasında `query` geçen dosyaları bulur ve
    (snippet üzerinden) bilinen sır/KVKK desenlerine karşı tarar.

    `query`: GitHub arama söz dizimi (ör. '"SIRKET_API_" in:file').
    `token`: kullanıcının KENDİ GitHub Personal Access Token'ı (zorunlu —
             kimliksiz arama GitHub tarafından çok sıkı sınırlanır ve bu
             fonksiyon kasıtlı olarak anonim/toplu kullanım için tasarlanmadı).
    """
    if requests is None:
        raise RuntimeError("requests kütüphanesi kurulu değil")
    if not token:
        raise ValueError("GitHub Code Search için kendi GitHub token'ını girmen gerekir.")
    if not query or not query.strip():
        raise ValueError("Boş sorguyla arama yapılamaz.")

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.text-match+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    params = {"q": query, "per_page": min(max_results, 50)}
    try:
        r = requests.get(API_URL, headers=headers, params=params, timeout=TIMEOUT)
    except Exception as e:
        raise RuntimeError(f"GitHub'a bağlanılamadı: {e}") from e

    if r.status_code == 401:
        raise RuntimeError("Token geçersiz. Kendi GitHub Personal Access Token'ını kontrol et.")
    if r.status_code == 403:
        raise RuntimeError("GitHub arama hız sınırına takıldı (dakikada ~10 istek). Biraz bekleyip tekrar dene.")
    if r.status_code == 422:
        raise RuntimeError("Sorgu GitHub'ın arama söz dizimine uymuyor. Örnek: \"SIRKET_API_\" in:file")
    if r.status_code != 200:
        raise RuntimeError(f"GitHub beklenmeyen yanıt verdi: {r.status_code}")

    data = r.json()
    hits: List[CodeHit] = []
    for item in data.get("items", [])[:max_results]:
        snippets = []
        for tm in item.get("text_matches", []) or []:
            frag = tm.get("fragment", "")
            if frag:
                snippets.append(frag)
        text = "\n".join(snippets) or item.get("name", "")
        loc = f"{item['repository']['full_name']}/{item['path']}"
        findings = list(detectors.scan_text(text, filename=loc))
        hits.append(CodeHit(
            repo=item["repository"]["full_name"],
            path=item["path"],
            html_url=item.get("html_url", ""),
            findings=findings,
        ))
    return hits


def rate_limit_status(token: str) -> Optional[dict]:
    """Kalan arama hakkını gösterir (GitHub'ın kendi /rate_limit uç noktası)."""
    if requests is None or not token:
        return None
    try:
        r = requests.get("https://api.github.com/rate_limit",
                          headers={"Authorization": f"Bearer {token}"}, timeout=TIMEOUT)
        if r.status_code == 200:
            return r.json().get("resources", {}).get("search")
    except Exception:
        return None
    return None
