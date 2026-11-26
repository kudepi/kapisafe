"""
Scanner: dosya sistemi, tek dosya veya genel (public) GitHub depolari
uzerinde tarama calistirir.

Ozel (private) depo taramasi KASITLI olarak burada YOK: bir deponun
"ozel" olmasi, sahibinin disinda kimsenin erismemesi gerektigi anlamina
gelir. KapiSafe ozel bir depoyu ancak musterinin kendisi GitHub'in resmi
OAuth / GitHub App yetkilendirmesiyle baglanti izni verirse tarayabilir.
Bu bir "henuz yapilmadi" degil, kalici bir kuraldir.
"""

import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
import tempfile
from dataclasses import dataclass, field
from typing import List

from . import detectors


@dataclass
class ScanResult:
    source: str
    findings: List[detectors.Finding] = field(default_factory=list)

    @property
    def secret_findings(self):
        return [f for f in self.findings if f.category == "secret"]

    @property
    def pii_findings(self):
        return [f for f in self.findings if f.category == "pii"]


TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php",
    ".env", ".yml", ".yaml", ".json", ".txt", ".md", ".ini", ".cfg",
    ".toml", ".sh", ".xml", ".properties", ".conf", ".gradle",
}

SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "dist", "build", "__pycache__"}


def scan_path(path: str, workers: int = 8) -> ScanResult:
    """Yerel bir klasoru veya tek dosyayi tarar (cok is parcacikli)."""
    result = ScanResult(source=path)

    if os.path.isfile(path):
        _scan_file(path, result)
        return result

    targets = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext in TEXT_EXTENSIONS or name in (".env", "Dockerfile") or name.startswith(".env"):
                targets.append(os.path.join(root, name))

    def work(full):
        sub = ScanResult(source=full)
        _scan_file(full, sub)
        return sub.findings

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for found in pool.map(work, targets):
            result.findings.extend(found)
    return result


def _scan_file(full_path: str, result: ScanResult, max_bytes: int = 2_000_000) -> None:
    try:
        if os.path.getsize(full_path) > max_bytes:
            return
        with open(full_path, "r", errors="ignore") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return

    for finding in detectors.scan_text(text, filename=full_path):
        result.findings.append(finding)


def scan_git_history(repo_dir: str, max_commits: int = 2000) -> ScanResult:
    """
    Bir deponun GECMIS commit'lerinde eklenen satirlari tarar. Silinmis
    ama git gecmisinde duran anahtarlar sizintinin en yaygin kaynagidir.
    """
    result = ScanResult(source=repo_dir + " (git geçmişi)")
    try:
        out = subprocess.run(
            ["git", "-C", repo_dir, "log", "-p", f"-n{max_commits}", "--no-color", "--format=commit %h"],
            capture_output=True, text=True, errors="ignore", timeout=300,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return result

    commit, fname, seen = "", "", set()
    added = []
    def flush():
        if added:
            for f in detectors.scan_text("\n".join(added), filename=f"{fname}@{commit}"):
                key = (f.type, f.match)
                if key not in seen:
                    seen.add(key)
                    result.findings.append(f)
            added.clear()
    for line in out.splitlines():
        if line.startswith("commit "):
            flush(); commit = line[7:]
        elif line.startswith("+++ b/"):
            flush(); fname = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    flush()
    return result


def scan_public_github_repo(repo_url: str, history: bool = True) -> ScanResult:
    """
    Genel (public) bir GitHub deposunu klonlayip tarar.
    Bu tamamen yasaldir: genel depo zaten herkese acik.
    Ozel depo icin bu fonksiyon KULLANILAMAZ (git clone yetkisiz erisimle
    basarisiz olur; bu kasitli bir sinirdir, workaround yoktur).
    """
    with tempfile.TemporaryDirectory() as tmp:
        try:
            subprocess.run(
                ["git", "clone"] + ([] if history else ["--depth", "1"]) + [repo_url, tmp],
                check=True, capture_output=True, timeout=120,
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(
                "Depo klonlanamadı. Depo özel (private) olabilir — "
                "KapiSafe özel depoları ancak sahibinin GitHub üzerinden "
                "verdiği resmi izinle tarar."
            ) from e
        res = scan_path(tmp)
        if history:
            res.findings.extend(scan_git_history(tmp).findings)
        res.source = repo_url
        return res


def check_single_key(key: str, finding_type: str = None) -> List[detectors.Finding]:
    """
    Kullanicinin dogrudan yapistirdigi tek bir anahtari / metni tarar.
    `kullanıcı apisini yazacaksa sorgulama için apiyi sorgulasın` ozelligi
    bunun uzerine kurulur (bkz. cli.py check-key komutu).
    """
    return list(detectors.scan_text(key, filename="<yapıştırılan-metin>"))
