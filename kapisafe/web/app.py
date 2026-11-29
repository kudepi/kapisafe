"""KapiSafe web arayüzü (Streamlit).

Çalıştırma:  kapisafe ui     veya     streamlit run kapisafe/web/app.py

Gizlilik: yüklenen dosyalar diske yazılmaz, bellekte taranır. Raporlarda
anahtarın yalnızca kısaltılmış hali bulunur.
"""

import json
import os
import sys

import streamlit as st

# `streamlit run app.py` ile dogrudan calistirildiginda paket yolunu ekle
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from kapisafe import __version__, detectors, osint, remediation, report, risk, sarif, scanner, verifiers  # noqa: E402
from kapisafe.web import theme  # noqa: E402

FAVICON = os.path.join(os.path.dirname(__file__), "favicon.png")

st.set_page_config(
    page_title="KapiSafe · Sır tarayıcı",
    page_icon=FAVICON if os.path.exists(FAVICON) else None,
    layout="wide",
    initial_sidebar_state="collapsed",
)
st.markdown(f"<style>{theme.CSS}</style>", unsafe_allow_html=True)


# ---------------------------------------------------------------- yardımcılar
def demo_text() -> str:
    """Tanıtım verisi: çalışma anında üretilen, tamamen SAHTE değerler."""
    return "\n".join([
        "# demo: bu değerlerin hiçbiri gerçek değil",
        "GITHUB_TOKEN=ghp_" + "A1b2C3d4E5" * 3 + "F6g7h8",
        "AWS_ACCESS_KEY_ID=AKIA" + "FAKEEXAMPLE12345",
        "STRIPE_KEY=sk_test_" + "FAKE1234567890FAKE1234567890",
        "DATABASE_URL=postgres://admin:s3cret@db.sirket.com:5432/prod",
        "iyzico_api_key = 'prod" + "A1b2C3d4E5f6G7h8I9'",
        "musteri: ahmet@ornek.com, 0532 123 45 67, TC 10000000146",
        "iban: TR33 0006 1005 1978 6457 8413 26",
        "kart: 4111 1111 1111 1111",
    ])


def run_verify(result):
    n = 0
    for f in result.findings:
        if f.category == "secret" and f.type in verifiers.VERIFIERS and f.type != "aws_access_key":
            f.verified = verifiers.verify(f.type, f.match)
            n += 1
    return n


def apply_min(result, level):
    keep = {"Tümü": 0, "Orta ve üstü": 2, "Yalnızca yüksek": 3}[level]
    rank = {"low": 1, "medium": 2, "high": 3}
    result.findings = [f for f in result.findings if rank[f.confidence] >= keep]


def render_results(result, key: str):
    if not result.findings:
        st.markdown(theme.empty_state("Temiz görünüyor", "Bu kaynakta tanınan bir sır ya da kişisel veri bulunamadı."), unsafe_allow_html=True)
        return
    score = risk.score(result.findings)
    st.markdown(f'<div class="ks-grid">{theme.risk_ring(score)}{theme.stats_panel(result)}</div>', unsafe_allow_html=True)

    live = [f for f in result.findings if f.verified and f.verified.get("live") is True]
    if live:
        st.markdown(theme.note("Acil.", f"{len(live)} anahtar şu anda çalışıyor. Önce bunları iptal et, sonra koddan temizle."), unsafe_allow_html=True)
    if result.pii_findings:
        st.markdown(theme.note("KVKK.", remediation.KVKK_NOTE), unsafe_allow_html=True)

    view = st.segmented_control("Göster", ["Tümü", "Sırlar", "Kişisel veri"], default="Tümü", key=f"view_{key}", label_visibility="collapsed")
    shown = {"Sırlar": result.secret_findings, "Kişisel veri": result.pii_findings}.get(view, result.findings)
    st.markdown(theme.findings_list(shown), unsafe_allow_html=True)

    st.markdown('<div style="height:1.2rem"></div>', unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns(4)
    c1.download_button("Rapor (HTML)", report.render(result), "kapisafe-rapor.html", "text/html", key=f"dl_html_{key}", use_container_width=True)
    c2.download_button("Veri (JSON)", json.dumps(
        [{k: v for k, v in f.__dict__.items() if k != "match"} | {"redacted": f.redacted()} for f in result.findings],
        ensure_ascii=False, indent=2), "kapisafe.json", "application/json", key=f"dl_json_{key}", use_container_width=True)
    c3.download_button("SARIF", json.dumps(sarif.to_sarif(result), ensure_ascii=False, indent=2), "kapisafe.sarif",
                       "application/json", key=f"dl_sarif_{key}", use_container_width=True)
    if result.pii_findings:
        c4.download_button("KVKK bildirim taslağı", remediation.kvkk_draft(result), "kvkk-taslak.md", "text/markdown",
                           key=f"dl_kvkk_{key}", use_container_width=True)


# ---------------------------------------------------------------- sayfa
st.markdown(theme.topbar(__version__) + theme.hero(), unsafe_allow_html=True)
tab_scan, tab_key, tab_repo, tab_osint, tab_how = st.tabs(
    ["Tara", "Anahtar sorgula", "Genel depo", "GitHub'da ara (OSINT)", "Nasıl çalışır"]
)

# ---- 1) Tara -------------------------------------------------------------
with tab_scan:
    st.markdown('<div style="height:.8rem"></div>', unsafe_allow_html=True)
    mode = st.segmented_control("Kaynak", ["Dosya / ZIP yükle", "Metin yapıştır"], default="Dosya / ZIP yükle", key="mode", label_visibility="collapsed")
    uploads, pasted = None, ""
    if mode == "Metin yapıştır":
        pasted = st.text_area("Taranacak metin", height=190, placeholder="Kod, .env içeriği, log ya da yapılandırma yapıştır…", label_visibility="collapsed")
    else:
        uploads = st.file_uploader("Dosyalar", accept_multiple_files=True, label_visibility="collapsed",
                                   help="Tek tek dosyalar ya da bir .zip arşivi. Dosyalar diske yazılmaz.")
    o1, o2, o3 = st.columns([1.2, 1, 1])
    with o1:
        do_verify = st.toggle("Canlı doğrula", value=False, help="Bulunan anahtarları sağlayıcıların resmî kimlik uç noktalarına sorar. Yalnızca KENDİ anahtarların için kullan.")
    with o2:
        min_level = st.selectbox("Gösterilecek öncelik", ["Tümü", "Orta ve üstü", "Yalnızca yüksek"])
    with o3:
        st.markdown('<div style="height:.1rem"></div>', unsafe_allow_html=True)
    if do_verify:
        st.caption("Doğrulama açıkken bulunan anahtarlar ilgili servise (GitHub, Stripe, Slack…) gönderilir. Başkasına ait anahtarlarla bunu yapma.")

    b1, b2, _ = st.columns([1, 1, 3])
    go = b1.button("Taramayı başlat", type="primary", use_container_width=True)
    demo = b2.button("Örnek veriyle dene", use_container_width=True)

    if demo:
        res = scanner.scan_text_blob(demo_text(), "örnek-veri.env")
        apply_min(res, min_level)
        st.session_state["scan"] = res
    elif go:
        res = None
        with st.spinner("Taranıyor…"):
            if pasted.strip():
                res = scanner.scan_text_blob(pasted)
            elif uploads:
                merged = scanner.ScanResult(source=f"{len(uploads)} dosya")
                for up in uploads:
                    data = up.getvalue()
                    sub = scanner.scan_zip(up) if up.name.lower().endswith(".zip") else scanner.scan_bytes(data, up.name)
                    merged.findings.extend(sub.findings)
                if len(uploads) == 1:
                    merged.source = uploads[0].name
                res = merged
            if res is not None:
                apply_min(res, min_level)
                if do_verify:
                    with st.spinner("Anahtarlar sağlayıcılara soruluyor…"):
                        run_verify(res)
        if res is None:
            st.warning("Önce bir dosya yükle ya da metin yapıştır.")
        else:
            st.session_state["scan"] = res

    if st.session_state.get("scan") is not None:
        st.markdown('<div style="height:.6rem"></div>', unsafe_allow_html=True)
        render_results(st.session_state["scan"], "scan")
    else:
        st.markdown(theme.empty_state("Henüz tarama yok", "Dosya yükle, metin yapıştır ya da örnek veriyle dene."), unsafe_allow_html=True)

# ---- 2) Anahtar sorgula ---------------------------------------------------
with tab_key:
    st.markdown('<div style="height:.8rem"></div>', unsafe_allow_html=True)
    st.markdown("Bir anahtarı yapıştır: türünü tanır, sağlayıcıya sorar ve **canlı mı, kime ait, nelere erişebiliyor** gösterir.")
    key_in = st.text_input("Anahtar", type="password", placeholder="ghp_…  sk_live_…  xoxb-…  glpat-…  AKIA…", label_visibility="collapsed")
    aws_secret = st.text_input("AWS Secret Access Key (yalnızca AKIA… için)", type="password")
    st.caption("Yapıştırdığın anahtar yalnızca ilgili servise kimlik sorgusu için gönderilir; kaydedilmez.")
    if st.button("Sorgula", type="primary", key="q"):
        if not key_in.strip():
            st.warning("Bir anahtar yapıştır.")
        else:
            found = scanner.check_single_key(key_in.strip())
            if not found:
                st.markdown(theme.empty_state("Tanınmadı", "Bu metin bilinen bir servis imzasına uymuyor. Bu, anahtarın geçersiz olduğu anlamına gelmez."), unsafe_allow_html=True)
            for f in found:
                if f.category != "secret":
                    continue
                with st.spinner(f"{f.label} sorgulanıyor…"):
                    v = verifiers.verify(f.type, f.match, secret=aws_secret or None)
                st.markdown(theme.verdict(v["live"], v["identity"], v["capabilities"], remediation.advice_for(f.type), f.label, f.redacted()), unsafe_allow_html=True)
                if v["live"] is None and v.get("raw_note"):
                    st.caption(v["raw_note"])

# ---- 3) Genel depo ---------------------------------------------------------
with tab_repo:
    st.markdown('<div style="height:.8rem"></div>', unsafe_allow_html=True)
    st.markdown("Herkese açık bir deponun **tüm git geçmişini** tarar: dosyadan silinmiş ama geçmişte duran sırlar ve onları **kimin, ne zaman eklediği** gösterilir.")
    url = st.text_input("Depo adresi", placeholder="https://github.com/kullanici/depo", label_visibility="collapsed")
    hist = st.toggle("Tüm geçmişi tara", value=True)
    st.caption("Yalnızca herkese açık depolar. Özel depolar izinsiz taranmaz; bu kalıcı bir kuraldır. Bu sekmede canlı doğrulama yoktur.")
    if st.button("Depoyu tara", type="primary", key="r"):
        try:
            with st.spinner("Depo klonlanıyor ve taranıyor…"):
                st.session_state["repo"] = scanner.scan_public_github_repo(url, history=hist)
        except (ValueError, RuntimeError) as err:
            st.session_state.pop("repo", None)
            st.error(str(err))
    if st.session_state.get("repo") is not None:
        render_results(st.session_state["repo"], "repo")

# ---- 4) GitHub'da ara (OSINT) ----------------------------------------------
with tab_osint:
    st.markdown('<div style="height:.8rem"></div>', unsafe_allow_html=True)
    st.markdown(
        "GitHub'ın **kendi resmî, herkese açık kod arama** servisinde hedefli arama yapar — "
        "örneğin şirketinin özel anahtar ön ekinin başka birinin genel deposunda görünüp görünmediğini kontrol et."
    )
    st.markdown(
        theme.note(
            "Kapsam.",
            "Bu, interneti rastgele taramaz. Yalnızca SENİN yazdığın tek bir sorguyu GitHub'ın kendi arama "
            "uç noktasına gönderir ve dönen sonuçları aynı tespit motorundan geçirir. Kimliksiz arama GitHub "
            "tarafından çok sıkı sınırlandığı için kendi GitHub token'ın gerekir.",
        ),
        unsafe_allow_html=True,
    )
    gh_token = st.text_input("GitHub Personal Access Token (kendi token'ın)", type="password",
                             placeholder="ghp_… ya da github_pat_…")
    gh_query = st.text_input("Arama sorgusu", placeholder='"SIRKET_API_" in:file  ·  "sirket.com" filename:.env')
    st.caption('GitHub arama söz dizimini kullanır: `in:file`, `filename:`, `extension:`, `org:` gibi. '
               'Token oluşturmak için: GitHub → Settings → Developer settings → Personal access tokens (kapsam seçmen gerekmez, salt-okunur arama için yeterli).')
    if st.button("GitHub'da ara", type="primary", key="osint_btn"):
        if not gh_token.strip():
            st.warning("Kendi GitHub token'ını gir — kimliksiz arama desteklenmiyor.")
        elif not gh_query.strip():
            st.warning("Bir arama sorgusu yaz.")
        else:
            try:
                with st.spinner("GitHub'da aranıyor…"):
                    hits = osint.search_public_code(gh_query.strip(), gh_token.strip())
            except (ValueError, RuntimeError) as e:
                st.error(str(e))
            else:
                merged = scanner.ScanResult(source=f"GitHub arama: {gh_query}")
                for h in hits:
                    for f in h.findings:
                        f.file = f"{h.repo}/{f.file.split(chr(47),1)[-1] if chr(47) in f.file else h.path}"
                    merged.findings.extend(h.findings)
                st.caption(f"{len(hits)} dosya tarandı.")
                st.session_state["osint_result"] = merged
    if st.session_state.get("osint_result") is not None:
        render_results(st.session_state["osint_result"], "osint")


# ---- 5) Nasıl çalışır ------------------------------------------------------
with tab_how:
    st.markdown(theme.how_it_works(), unsafe_allow_html=True)
    a, b = st.columns(2)
    with a:
        st.markdown("##### Yaptıkları")
        st.markdown(
            f"- {len(detectors.SIGNATURES)} servis imzası, entropi ve base64 taraması\n"
            "- T.C. kimlik no (checksum), TR IBAN (mod-97), kredi kartı (Luhn) doğrulaması\n"
            "- Git geçmişi: sırrı ilk ekleyen kişi ve tarih\n"
            "- 25 serviste canlı doğrulama: GitHub, GitLab, Stripe, Slack, npm, SendGrid, OpenAI, Telegram, Discord, AWS, "
        "Cloudflare, DigitalOcean, Heroku, Notion, Linear, PagerDuty, CircleCI, Asana, Vercel, Datadog, New Relic\n"
            "- Risk skoru, SARIF, KVKK bildirim taslağı"
        )
    with b:
        st.markdown("##### Yapmadıkları")
        st.markdown(
            "- Özel depolara izinsiz erişmez, sızıntı sitelerine saldırmaz\n"
            "- Başkasının deposunda bulunan anahtarlarla servislere giriş denemez\n"
            "- Yüklenen dosyaları diske yazmaz, raporda anahtarın tamamını göstermez\n"
            "- Hukuki görüş vermez; KVKK çıktıları taslaktır"
        )
    st.markdown(
        "<div class='ks-note'><b>Dürüst durum.</b> İyzico, PayTR ve Netgsm desenleri resmî belgelerle teyit edilmedi, "
        "düşük güvenle işaretlenir ve bu servisler için canlı doğrulama yoktur. GitLab, npm, SendGrid, OpenAI, Telegram ve Discord "
        "doğrulayıcıları yayınlanmış API belgelerine göre yazıldı ve sahte yanıtlarla test edildi; gerçek servislerle henüz denenmedi.</div>",
        unsafe_allow_html=True,
    )

st.markdown('<div class="ks-foot">KapiSafe · Kudepi · Tüm hakları saklıdır</div>', unsafe_allow_html=True)
