"""
Scanner: dosya sistemi, tek dosya veya genel (public) GitHub depolari
uzerinde tarama calistirir.

Ozel (private) depo taramasi KASITLI olarak burada YOK: bir deponun
"ozel" olmasi, sahibinin disinda kimsenin erismemesi gerektigi anlamina
gelir. KapiSafe ozel bir depoyu ancak musterinin kendisi GitHub'in resmi
OAuth / GitHub App yetkilendirmesiyle baglanti izni verirse tarayabilir.
Bu bir "henuz yapilmadi" degil, kalici bir kuraldir.
"""

import fnmatch
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
import tempfile
import time
import zipfile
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
    ".tf", ".tfvars", ".ipynb", ".pem", ".key", ".cs", ".kt", ".swift",
    ".rs", ".c", ".cpp", ".h", ".sql", ".csv", ".log", ".html", ".vue",
}

SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "dist", "build", "__pycache__"}


def load_ignore_patterns(root: str):
    """Klasor kokundeki .kapisafeignore dosyasindan glob desenlerini okur."""
    f = os.path.join(root, ".kapisafeignore")
    try:
        with open(f, encoding="utf-8") as fh:
            return [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def _ignored(rel: str, patterns) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p) for p in patterns)


def scan_staged() -> ScanResult:
    """git'te sahnelenmis (staged) degisikliklerde eklenen satirlari tarar (pre-commit)."""
    out = subprocess.run(["git", "diff", "--cached", "-U0", "--no-color"],
                         capture_output=True, text=True, errors="ignore").stdout
    result = ScanResult(source="staged değişiklikler")
    fname, lineno = "", 0
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            fname = line[6:]
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            lineno = int(m.group(1)) if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            for f in detectors.scan_text(line[1:], filename=fname):
                f.line = lineno
                result.findings.append(f)
            lineno += 1
    return result


def scan_path(path: str, workers: int = 8) -> ScanResult:
    """Yerel bir klasoru veya tek dosyayi tarar (cok is parcacikli)."""
    result = ScanResult(source=path)

    if os.path.isfile(path):
        _scan_file(path, result)
        return result

    patterns = load_ignore_patterns(path)
    targets = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if _text_ext_ok(name):
                full = os.path.join(root, name)
                if not _ignored(os.path.relpath(full, path), patterns):
                    targets.append(full)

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
    Her bulgu icin sirrin ILK eklendigi commit, yazar ve tarih bulunur.
    """
    result = ScanResult(source=repo_dir + " (git geçmişi)")
    try:
        out = subprocess.run(
            ["git", "-C", repo_dir, "log", "-p", f"-n{max_commits}", "--no-color",
             "--format=commit %h|%an|%aI"],
            capture_output=True, text=True, errors="ignore", timeout=300,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return result

    commit = author = date = fname = ""
    first_seen = {}          # (tur, deger) -> Finding; log yeniden eskiye gider, sonuncu yazim = en eski
    added = []

    def flush():
        if not added:
            return
        for f in detectors.scan_text("\n".join(added), filename=f"{fname}@{commit}"):
            f.extra = {"commit": commit, "author": author, "date": date}
            first_seen[(f.type, f.match)] = f
        added.clear()

    for line in out.splitlines():
        if line.startswith("commit "):
            flush()
            parts = line[7:].split("|", 2)
            commit, author, date = (parts + ["", ""])[:3]
        elif line.startswith("+++ b/"):
            flush(); fname = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    flush()
    result.findings = list(first_seen.values())
    return result


def _text_ext_ok(name: str) -> bool:
    ext = os.path.splitext(name)[1].lower()
    base = os.path.basename(name)
    return ext in TEXT_EXTENSIONS or base in (".env", "Dockerfile") or base.startswith(".env")


def scan_zip(source, max_member: int = 2_000_000, max_total: int = 200_000_000) -> ScanResult:
    """
    ZIP icindeki dosyalari DISARI CIKARMADAN, bellekte tarar (zip-slip yok).
    Tek dosya ve toplam boyut siniri zip-bomba'ya karsi korur.
    `source`: dosya yolu veya dosya benzeri nesne (Streamlit yuklemesi).
    """
    name = source if isinstance(source, str) else getattr(source, "name", "arsiv.zip")
    result = ScanResult(source=name)
    total = 0
    with zipfile.ZipFile(source) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > max_member or not _text_ext_ok(info.filename):
                continue
            if any(d in info.filename.split("/") for d in SKIP_DIRS):
                continue
            total += info.file_size
            if total > max_total:
                break
            text = zf.read(info).decode("utf-8", errors="ignore")
            result.findings.extend(detectors.scan_text(text, filename=info.filename))
    return result


def scan_bytes(data: bytes, filename: str) -> ScanResult:
    """Yuklenen tek bir dosyanin icerigini (diske yazmadan) tarar."""
    result = ScanResult(source=filename)
    result.findings.extend(detectors.scan_text(data.decode("utf-8", errors="ignore"), filename=filename))
    return result


def scan_text_blob(text: str, name: str = "<yapıştırılan-metin>") -> ScanResult:
    result = ScanResult(source=name)
    result.findings.extend(detectors.scan_text(text, filename=name))
    return result


def watch(path: str, on_new, interval: float = 3.0, stop=lambda: False):
    """
    Klasoru surekli izler: degisen/yeni dosyalari yeniden tarar, yalniz YENI
    bulgulari `on_new(findings)` ile bildirir. `stop()` True donunce biter.
    """
    patterns = load_ignore_patterns(path)
    mtimes, known = {}, set()
    while not stop():
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in files:
                full = os.path.join(root, n)
                if not _text_ext_ok(n) or _ignored(os.path.relpath(full, path), patterns):
                    continue
                try:
                    m = os.path.getmtime(full)
                except OSError:
                    continue
                if mtimes.get(full) == m:
                    continue
                mtimes[full] = m
                sub = ScanResult(source=full)
                _scan_file(full, sub)
                fresh = [f for f in sub.findings if (f.type, f.match, f.file) not in known]
                known.update((f.type, f.match, f.file) for f in sub.findings)
                if fresh:
                    on_new(fresh)
        time.sleep(interval)


REPO_URL_RE = re.compile(r"^https://(github\.com|gitlab\.com|bitbucket\.org)/[\w.-]+/[\w.-]+?(\.git)?/?$")


def validate_repo_url(url: str) -> str:
    """
    Yalnizca bilinen servislerin https depo adreslerine izin verir.
    Yerel yol (/etc, file://), ssh://, ext:: gibi tasiyicilar reddedilir:
    web arayuzunde kullanici girdisiyle sunucudaki dosyalarin taranmasini onler.
    """
    url = (url or "").strip()
    if not REPO_URL_RE.match(url):
        raise ValueError("Yalnızca https://github.com/kullanici/depo biçiminde (GitHub, GitLab, Bitbucket) genel depo adresleri kabul edilir.")
    return url


def scan_public_github_repo(repo_url: str, history: bool = True) -> ScanResult:
    """
    Genel (public) bir GitHub deposunu klonlayip tarar.
    Bu tamamen yasaldir: genel depo zaten herkese acik.
    Ozel depo icin bu fonksiyon KULLANILAMAZ (git clone yetkisiz erisimle
    basarisiz olur; bu kasitli bir sinirdir, workaround yoktur).
    """
    repo_url = validate_repo_url(repo_url)
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")  # ozel depoda parola sorup takilmasin
    with tempfile.TemporaryDirectory() as tmp:
        try:
            subprocess.run(
                ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "clone"]
                + ([] if history else ["--depth", "1"]) + ["--", repo_url, tmp],
                check=True, capture_output=True, timeout=180, env=env,
            )
        except subprocess.TimeoutExpired as e:
            raise RuntimeError("Depo klonlama zaman aşımına uğradı (çok büyük olabilir). --no-history ile dene.") from e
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
