import json
import subprocess

from kapisafe import detectors, scanner, report, sarif, remediation


# Sahte değerler çalışma anında üretilir: depoda gerçek görünümlü sır bulunmasın.
def fake_ghp():
    return "ghp_" + "A1b2C3d4E5" * 3 + "F6g7h8"


def types(text):
    return {f.type for f in detectors.scan_text(text)}


def test_github_token_detected():
    assert "github_pat" in types("T=" + fake_ghp())


def test_gitlab_npm_sendgrid():
    assert "gitlab_pat" in types("glpat-" + "a" * 20)
    assert "npm_token" in types("npm_" + "A1" * 18)
    assert "sendgrid_key" in types("SG." + "a" * 22 + "." + "b" * 43)


def test_anthropic_not_double_reported_as_openai():
    t = types("sk-ant-" + "a1B2" * 10)
    assert "anthropic_key" in t and "openai_key" not in t


def test_generic_entropy_not_duplicated_for_known_signature():
    assert "generic_high_entropy" not in types("token=" + fake_ghp())


def test_inline_ignore():
    assert not types("T=" + fake_ghp() + "  # kapisafe:ignore")


def test_tckn_checksum():
    assert detectors.is_valid_tckn("10000000146")
    assert not detectors.is_valid_tckn("10000000147")
    assert "tckn" not in types("no 12345678901")


def test_pii_categories():
    cats = {(f.type, f.category) for f in detectors.scan_text("a@b.com 0532 123 45 67")}
    assert ("email", "pii") in cats and ("phone_tr", "pii") in cats


def test_scan_path_respects_kapisafeignore(tmp_path):
    (tmp_path / "a.env").write_text("T=" + fake_ghp())
    (tmp_path / "skip.env").write_text("T=" + fake_ghp())
    (tmp_path / ".kapisafeignore").write_text("skip.env\n")
    r = scanner.scan_path(str(tmp_path))
    assert len(r.secret_findings) == 1


def test_git_history_finds_deleted_secret(tmp_path):
    def sh(c):
        subprocess.run(c, shell=True, cwd=tmp_path, check=True, capture_output=True)
    sh("git init -q && git config user.email a@b.c && git config user.name t")
    (tmp_path / "x.env").write_text("T=" + fake_ghp() + "\n")
    sh("git add . && git commit -qm a && git rm -q x.env && git commit -qm b")
    r = scanner.scan_git_history(str(tmp_path))
    assert any(f.type == "github_pat" for f in r.findings)


def test_report_and_sarif_never_contain_full_secret(tmp_path):
    (tmp_path / "a.env").write_text("T=" + fake_ghp() + "\nM=a@b.com\n")
    r = scanner.scan_path(str(tmp_path))
    assert fake_ghp() not in report.render(r)
    assert fake_ghp() not in json.dumps(sarif.to_sarif(r))
    assert "KVKK notu" in report.render(r)


def test_every_signature_has_advice():
    for t, *_ in detectors.SIGNATURES:
        assert t in remediation.STEPS, t
