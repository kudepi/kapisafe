import base64
import io
import zipfile

import pytest

from kapisafe import baseline, detectors, risk, remediation, scanner, verifiers
from kapisafe.detectors import Finding


def ghp():
    return "ghp_" + "A1b2C3d4E5" * 3 + "F6g7h8"


# ---------- PII doğrulamaları ----------
def test_iban_and_card_checksums():
    assert detectors.is_valid_iban_tr("TR33 0006 1005 1978 6457 8413 26")
    assert not detectors.is_valid_iban_tr("TR33 0006 1005 1978 6457 8413 27")
    assert detectors.luhn_ok("4111111111111111") and not detectors.luhn_ok("4111111111111112")


def test_card_found_even_when_glued_to_iban():
    t = {f.type for f in detectors.scan_text("TR33 0006 1005 1978 6457 8413 26 4111 1111 1111 1111")}
    assert {"iban_tr", "credit_card"} <= t


def test_random_16_digit_number_is_not_a_card():
    assert not any(f.type == "credit_card" for f in detectors.scan_text("siparis 1234 5678 9012 3456"))


def test_email_inside_connection_string_is_not_pii():
    fs = list(detectors.scan_text("DB=postgres://admin:s3cret@db.sirket.com/prod"))
    assert not any(f.type == "email" for f in fs)
    assert any(f.type == "generic_db_conn" for f in fs)


def test_pii_redaction_hides_most_of_value():
    tc = next(f for f in detectors.scan_text("10000000146") if f.type == "tckn")
    assert tc.redacted() == "*********46"
    em = next(f for f in detectors.scan_text("ahmet@ornek.com"))
    assert "ahmet" not in em.redacted()


# ---------- base64 / placeholder / özel kural ----------
def test_secret_hidden_in_base64_is_found():
    enc = base64.b64encode(("token=glpat-" + "a" * 20).encode()).decode()
    assert any("base64" in f.label for f in detectors.scan_text("x=" + enc))


def test_placeholder_values_are_ignored():
    assert not list(detectors.scan_text("api_key=your_api_key_here_replace_me"))


def test_custom_rules(tmp_path):
    f = tmp_path / "k.toml"
    f.write_text('[[rule]]\nid="sirket_x"\nlabel="Şirket anahtarı"\nregex="SIRKET-[A-Z0-9]{8}"\nconfidence="high"\n')
    n = detectors.load_custom_rules(str(f))
    try:
        assert n == 1
        assert any(x.type == "sirket_x" for x in detectors.scan_text("k=SIRKET-AB12CD34"))
    finally:
        detectors.SIGNATURES[:] = [s for s in detectors.SIGNATURES if s[0] != "sirket_x"]


# ---------- baseline ----------
def test_baseline_hides_known_and_never_stores_secret(tmp_path):
    fs = list(detectors.scan_text("T=" + ghp() + "\nTC 10000000146"))
    path = tmp_path / "b.json"
    baseline.write(fs, str(path))
    raw = path.read_text()
    assert ghp() not in raw and "10000000146" not in raw
    assert baseline.filter_new(fs, baseline.load(str(path))) == []
    new = list(detectors.scan_text("T=glpat-" + "b" * 20))
    assert len(baseline.filter_new(new, baseline.load(str(path)))) == 1


# ---------- risk ----------
def test_risk_score_bounds_and_live_weight():
    assert risk.score([]) == 0
    f = Finding("github_pat", "x", "m", "high", "secret", 1)
    base = risk.score([f])
    f.verified = {"live": True}
    assert risk.score([f]) > base + 20
    assert risk.score([Finding("a", "x", "m", "high", "secret", 1)] * 200) <= 100


# ---------- ZIP ----------
def test_zip_scanned_in_memory_without_extracting():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("proje/.env", "T=" + ghp())
        z.writestr("../evil.env", "x=1")  # zip-slip denemesi: cikarma yok, sorun degil
        z.writestr("node_modules/x.env", "T=" + ghp())
    buf.seek(0)
    r = scanner.scan_zip(buf)
    assert len(r.secret_findings) == 1 and r.secret_findings[0].file == "proje/.env"


# ---------- depo URL güvenliği ----------
@pytest.mark.parametrize("bad", ["/etc", "file:///etc", "ext::sh -c id", "git@github.com:a/b.git",
                                 "https://evil.com/a/b", "https://github.com/a/b;rm", "--upload-pack=x"])
def test_repo_url_rejects_dangerous_inputs(bad):
    with pytest.raises(ValueError):
        scanner.validate_repo_url(bad)


@pytest.mark.parametrize("ok", ["https://github.com/a/b", "https://github.com/a/b.git", "https://gitlab.com/a/b"])
def test_repo_url_accepts_public_hosts(ok):
    assert scanner.validate_repo_url(ok) == ok


# ---------- git geçmişi: yazar ve en eski commit ----------
def test_history_reports_author_and_first_commit(tmp_path):
    import subprocess

    def sh(c):
        subprocess.run(c, shell=True, cwd=tmp_path, check=True, capture_output=True)
    sh("git init -q && git config user.email a@b.c && git config user.name Ayse")
    (tmp_path / "x.env").write_text("T=" + ghp() + "\n")
    sh("git add . && git commit -qm ilk")
    (tmp_path / "y.txt").write_text("baska\n")
    sh("git add . && git config user.name Mehmet && git commit -qm ikinci")
    sh("git rm -q x.env && git commit -qm sil")
    r = scanner.scan_git_history(str(tmp_path))
    f = next(x for x in r.findings if x.type == "github_pat")
    assert f.extra["author"] == "Ayse" and f.extra["date"][:2] == "20"


# ---------- doğrulayıcılar (sahte HTTP yanıtlarıyla) ----------
class FakeResp:
    def __init__(self, code, body=None):
        self.status_code, self._b, self.headers = code, body or {}, {}

    def json(self):
        return self._b


class FakeRequests:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        return self.resp

    post = get


@pytest.mark.parametrize("fn,body,expect", [
    (verifiers.verify_gitlab_pat, {"name": "ci", "scopes": ["api"], "active": True, "user_id": 7}, "api"),
    (verifiers.verify_npm_token, {"username": "kudepi"}, "kudepi"),
    (verifiers.verify_sendgrid_key, {"scopes": ["mail.send"]}, "mail.send"),
    (verifiers.verify_openai_key, {"data": [1, 2, 3]}, "3 modele"),
    (verifiers.verify_telegram_bot, {"result": {"username": "kbot"}}, "kbot"),
    (verifiers.verify_discord_webhook, {"name": "log", "channel_id": "9"}, "log"),
])
def test_new_verifiers_live_and_dead(monkeypatch, fn, body, expect):
    monkeypatch.setattr(verifiers, "requests", FakeRequests(FakeResp(200, body)))
    arg = "https://discord.com/api/webhooks/1/abc" if fn is verifiers.verify_discord_webhook else "tok"
    v = fn(arg)
    assert v["live"] is True and expect in (str(v["identity"]) + str(v["capabilities"]))
    monkeypatch.setattr(verifiers, "requests", FakeRequests(FakeResp(401)))
    assert fn(arg)["live"] is False


def test_discord_verify_only_reads_never_posts(monkeypatch):
    fake = FakeRequests(FakeResp(200, {"name": "x"}))
    monkeypatch.setattr(verifiers, "requests", fake)
    verifiers.verify_discord_webhook("https://discord.com/api/webhooks/1/abc")
    assert [c[0] for c in fake.calls] == ["GET"]


# ---------- KVKK taslağı ----------
def test_kvkk_draft_counts_and_disclaimer():
    r = scanner.scan_text_blob("a@b.com\n10000000146\n")
    d = remediation.kvkk_draft(r, company="Kudepi A.Ş.")
    assert "Kudepi A.Ş." in d and "hukuki görüş değildir" in d and "T.C. kimlik numarası: 1" in d


# ---------- OSINT: GitHub genel kod araması ----------
def test_osint_requires_own_token():
    from kapisafe import osint
    with pytest.raises(ValueError):
        osint.search_public_code("foo", token="")


def test_osint_parses_hits_and_scans_snippets(monkeypatch):
    from kapisafe import osint

    class R:
        status_code = 200
        def json(self):
            return {"items": [{
                "repository": {"full_name": "someone/repo"},
                "path": "config/.env",
                "html_url": "https://github.com/someone/repo/blob/main/config/.env",
                "text_matches": [{"fragment": "GITHUB_TOKEN=" + ghp()}],
            }]}

    class FakeReqs:
        def get(self, url, headers=None, params=None, timeout=None):
            assert headers["Authorization"] == "Bearer kendi-token"
            return R()

    monkeypatch.setattr(osint, "requests", FakeReqs())
    hits = osint.search_public_code('"foo" in:file', token="kendi-token")
    assert hits[0].repo == "someone/repo"
    assert any(f.type == "github_pat" for f in hits[0].findings)


def test_osint_rejects_bad_token(monkeypatch):
    from kapisafe import osint

    class R:
        status_code = 401
        def json(self):
            return {}

    class FakeReqs:
        def get(self, *a, **k):
            return R()

    monkeypatch.setattr(osint, "requests", FakeReqs())
    with pytest.raises(RuntimeError):
        osint.search_public_code("x", token="kötü")


def test_every_new_signature_has_advice_and_valid_regex():
    import re
    for t, _, pattern, _ in detectors.SIGNATURES:
        re.compile(pattern)
        assert t in remediation.STEPS, t
    assert len(detectors.SIGNATURES) >= 55


# ---------- v0.3.0'da eklenen yeni doğrulayıcılar ----------
class FakePostResp:
    def __init__(self, code, body=None):
        self.status_code, self._b = code, body or {}
    def json(self):
        return self._b


class FakeReqs2:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def get(self, url, headers=None, **kw):
        self.calls.append(("GET", url, headers))
        return self.resp

    def post(self, url, headers=None, json=None, **kw):
        self.calls.append(("POST", url, headers, json))
        return self.resp


@pytest.mark.parametrize("fn,body,expect", [
    (verifiers.verify_cloudflare_token, {"result": {"id": "t1", "status": "active"}}, "active"),
    (verifiers.verify_digitalocean_token, {"account": {"email": "a@b.com", "status": "active", "droplet_limit": 10}}, "a@b.com"),
    (verifiers.verify_heroku_key, {"email": "a@b.com"}, "a@b.com"),
    (verifiers.verify_notion_token, {"name": "Entegrasyon X", "type": "bot"}, "Entegrasyon X"),
    (verifiers.verify_pagerduty_key, {"user": {"name": "Ayşe", "email": "a@b.com"}}, "Ayşe"),
    (verifiers.verify_circleci_token, {"login": "kudepi"}, "kudepi"),
    (verifiers.verify_asana_token, {"data": {"name": "Mehmet", "email": "a@b.com"}}, "Mehmet"),
    (verifiers.verify_vercel_token, {"user": {"username": "kudepi", "email": "a@b.com"}}, "kudepi"),
    (verifiers.verify_datadog_key, {"valid": True}, "Datadog"),
])
def test_get_based_verifiers_live_and_dead(monkeypatch, fn, body, expect):
    monkeypatch.setattr(verifiers, "requests", FakeReqs2(FakePostResp(200, body)))
    v = fn("tok")
    assert v["live"] is True
    assert expect in (str(v["identity"]) + str(v["capabilities"]))
    monkeypatch.setattr(verifiers, "requests", FakeReqs2(FakePostResp(401)))
    assert fn("tok")["live"] is False


def test_linear_and_newrelic_graphql_verifiers(monkeypatch):
    monkeypatch.setattr(verifiers, "requests", FakeReqs2(FakePostResp(200, {"data": {"viewer": {"name": "Ayşe", "email": "a@b.com"}}})))
    v = verifiers.verify_linear_key("tok")
    assert v["live"] is True and "Ayşe" in v["identity"]

    monkeypatch.setattr(verifiers, "requests", FakeReqs2(FakePostResp(200, {"data": {"viewer": None}})))
    assert verifiers.verify_linear_key("tok")["live"] is False

    monkeypatch.setattr(verifiers, "requests", FakeReqs2(FakePostResp(200, {"data": {"actor": {"user": {"name": "Mehmet", "email": "a@b.com"}}}})))
    v = verifiers.verify_newrelic_key("tok")
    assert v["live"] is True and "Mehmet" in v["identity"]


def test_linear_uses_raw_authorization_header_not_bearer(monkeypatch):
    fake = FakeReqs2(FakePostResp(200, {"data": {"viewer": {"name": "x", "email": "y"}}}))
    monkeypatch.setattr(verifiers, "requests", fake)
    verifiers.verify_linear_key("lin_api_abc")
    _, _, headers, _ = fake.calls[0]
    assert headers["Authorization"] == "lin_api_abc"  # Bearer onekli degil


def test_cloudflare_verify_endpoint_is_the_official_one():
    import inspect
    assert "tokens/verify" in inspect.getsource(verifiers.verify_cloudflare_token)


def test_every_verifier_type_exists_in_signatures():
    sig_types = {t for t, *_ in detectors.SIGNATURES}
    for t in verifiers.VERIFIERS:
        assert t in sig_types, t
