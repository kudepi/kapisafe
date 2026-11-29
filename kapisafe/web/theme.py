"""KapiSafe web arayüzü: tema, logo ve HTML yapı taşları.

Tasarım ilkeleri: koyu lacivert zemin, tek vurgu rengi (turuncu), ince
çizgiler, küçük büyük-harf etiketler, bol boşluk. Gradyan, parıltı ve
emoji yok. Anahtarlar her zaman kısaltılmış gösterilir.
"""

import html

from .. import risk
from ..remediation import advice_for

LOGO_SVG = (
    '<svg width="34" height="38" viewBox="0 0 34 38" fill="none" xmlns="http://www.w3.org/2000/svg">'
    '<path d="M17 1.5 31 6.6v10.9c0 9.1-5.6 16.1-14 19-8.4-2.9-14-9.9-14-19V6.6L17 1.5Z" '
    'fill="#12161f" stroke="#2a3342" stroke-width="1.4"/>'
    '<path d="M12 11v16" stroke="#e8ecf2" stroke-width="2.6" stroke-linecap="round"/>'
    '<path d="M12 19.5 22 11M12 19.5 22 27" stroke="#e8ecf2" stroke-width="2.6" stroke-linecap="round"/>'
    '<circle cx="24.2" cy="19.5" r="2.5" fill="#ff7a1a"/></svg>'
)

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
  --bg: #0b0e14; --panel: #12161f; --panel2: #0f131b; --border: #1f2733; --border2: #2a3342;
  --text: #d7dce3; --strong: #e8ecf2; --muted: #7c8696; --accent: #ff7a1a;
  --high: #ff4d4f; --medium: #ffb020; --low: #5b8def; --ok: #4caf7d;
  --mono: 'JetBrains Mono', 'SF Mono', Consolas, monospace;
}

html, body, [class*="css"], .stApp { font-family: 'Inter', -apple-system, 'Segoe UI', sans-serif !important; }
.stApp { background: var(--bg); color: var(--text); }
#MainMenu, footer, [data-testid="stToolbar"], [data-testid="stDecoration"], [data-testid="stStatusWidget"] { display: none !important; }
[data-testid="stHeader"] { background: transparent; height: 0; }
.block-container { max-width: 1160px; padding: 2.2rem 2rem 5rem 2rem; }
h1, h2, h3, h4 { color: var(--strong); letter-spacing: -0.01em; }
p, li, label, .stMarkdown { color: var(--text); }
a { color: var(--accent); }

/* ---------- üst bar ---------- */
.ks-top { display: flex; align-items: center; justify-content: space-between; padding-bottom: 1.6rem; border-bottom: 1px solid var(--border); }
.ks-brand { display: flex; align-items: center; gap: 0.85rem; }
.ks-word { font-size: 1.45rem; font-weight: 700; color: var(--strong); letter-spacing: -0.02em; line-height: 1; }
.ks-sub { color: var(--muted); font-size: 0.78rem; margin-top: 0.3rem; letter-spacing: 0.01em; }
.ks-chips { display: flex; gap: 0.5rem; }
.ks-chip { border: 1px solid var(--border2); color: var(--muted); border-radius: 999px; padding: 0.22rem 0.7rem; font-size: 0.72rem; font-family: var(--mono); }
.ks-chip.on { color: var(--accent); border-color: rgba(255,122,26,0.45); }

.ks-hero { padding: 2.6rem 0 1.4rem 0; }
.ks-hero h1 { font-size: 2.35rem; font-weight: 700; line-height: 1.12; margin: 0 0 0.9rem 0; max-width: 26ch; }
.ks-hero h1 em { font-style: normal; color: var(--accent); }
.ks-hero p { color: var(--muted); font-size: 1.02rem; line-height: 1.6; max-width: 62ch; margin: 0; }

/* ---------- sekmeler ---------- */
.stTabs [data-baseweb="tab-list"] { gap: 1.9rem; border-bottom: 1px solid var(--border); }
.stTabs [data-baseweb="tab"] { height: 2.8rem; padding: 0; background: transparent; color: var(--muted); font-weight: 500; font-size: 0.93rem; }
.stTabs [aria-selected="true"] { color: var(--strong) !important; }
.stTabs [data-baseweb="tab-highlight"] { background: var(--accent); height: 2px; }
.stTabs [data-baseweb="tab-border"] { display: none; }

/* ---------- form elemanları ---------- */
.stTextArea textarea, .stTextInput input, .stSelectbox [data-baseweb="select"] > div {
  background: var(--panel2) !important; border: 1px solid var(--border) !important; border-radius: 9px !important;
  color: var(--text) !important; font-family: var(--mono) !important; font-size: 0.86rem !important;
}
.stTextArea textarea:focus, .stTextInput input:focus { border-color: var(--accent) !important; box-shadow: 0 0 0 1px var(--accent) !important; }
[data-testid="stFileUploaderDropzone"] { background: var(--panel2); border: 1px dashed var(--border2); border-radius: 12px; padding: 1.6rem; }
[data-testid="stFileUploaderDropzone"]:hover { border-color: var(--accent); }
[data-testid="stFileUploaderDropzone"] button { background: transparent; border: 1px solid var(--border2); color: var(--text); font-size: 0 !important; }
[data-testid="stFileUploaderDropzone"] button * { font-size: 0 !important; }
[data-testid="stFileUploaderDropzone"] button::after { content: "Dosya seç"; font-size: 0.85rem; }
[data-testid="stFileUploaderDropzoneInstructions"] span, [data-testid="stFileUploaderDropzoneInstructions"] small { display: none !important; }
[data-testid="stFileUploaderDropzoneInstructions"]::after { content: "Dosyaları buraya sürükle ya da seç · .zip arşivleri desteklenir · dosya başına 200 MB"; color: var(--muted); font-size: 0.85rem; }
.stSelectbox label p, .stToggle label p { font-size: 0.82rem; color: var(--muted); }
.stButton > button, .stDownloadButton > button {
  border-radius: 9px; font-weight: 600; font-size: 0.88rem; padding: 0.55rem 1.2rem;
  background: var(--panel); border: 1px solid var(--border2); color: var(--text);
}
.stButton > button:hover, .stDownloadButton > button:hover { border-color: var(--accent); color: var(--strong); }
.stButton > button[kind="primary"] { background: var(--accent); border-color: var(--accent); color: #0b0e14; }
.stButton > button[kind="primary"] p, .stButton > button[kind="primary"] div { color: #0b0e14 !important; }
.stButton > button[kind="primary"]:hover { background: #ff8c38; border-color: #ff8c38; color: #0b0e14; }
[data-testid="stCaptionContainer"], .stCaption { color: var(--muted) !important; }
/* Segmented control (Kaynak / Göster seçicileri): varsayılan beyaz zemin burada eziliyor */
[data-testid="stSegmentedControl"] { background: var(--panel2); border: 1px solid var(--border); border-radius: 10px; padding: 3px; gap: 3px; }
[data-testid="stSegmentedControl"] label,
[data-testid="stSegmentedControl"] button,
[data-testid="stBaseButton-segmented_control"],
[data-testid="stBaseButton-segmentedControlActive"] {
  background: transparent !important; border: none !important; color: var(--muted) !important;
  font-size: 0.85rem !important; border-radius: 7px !important; box-shadow: none !important;
}
[data-testid="stSegmentedControl"] label:hover,
[data-testid="stSegmentedControl"] button:hover { background: rgba(255,255,255,0.04) !important; color: var(--text) !important; }
[data-testid="stSegmentedControl"] label[data-checked="true"],
[data-testid="stSegmentedControl"] label:has(input:checked),
[data-testid="stBaseButton-segmentedControlActive"] {
  background: var(--panel) !important; color: var(--strong) !important;
  border: 1px solid var(--border2) !important; font-weight: 600 !important;
}
[data-testid="stSegmentedControl"] label[data-checked="true"] p,
[data-testid="stSegmentedControl"] button[aria-checked="true"] p { color: var(--strong) !important; }
[data-testid="stSegmentedControl"] p { color: inherit !important; font-size: 0.85rem !important; margin: 0 !important; }
/* Streamlit toggle ve genel radio/checkbox etiketleri her zeminde okunur olsun */
.stToggle label p, .stCheckbox label p, .stRadio label p { color: var(--text) !important; }
[data-baseweb="select"] * { color: var(--text) !important; }
[data-baseweb="popover"] { background: var(--panel) !important; }
[data-baseweb="menu"] { background: var(--panel) !important; border: 1px solid var(--border) !important; }
[data-baseweb="menu"] li { color: var(--text) !important; }
[data-baseweb="menu"] li:hover { background: rgba(255,122,26,0.12) !important; }

/* ---------- kartlar ---------- */
.ks-card { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 1.3rem 1.4rem; }
.ks-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.09em; color: var(--muted); font-weight: 600; margin-bottom: 0.7rem; }
.ks-grid { display: grid; grid-template-columns: 220px 1fr; gap: 1rem; margin: 1.4rem 0 1rem 0; }
.ks-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; }
.ks-stat .n { font-size: 2rem; font-weight: 700; color: var(--strong); line-height: 1; font-variant-numeric: tabular-nums; }
.ks-stat .t { color: var(--muted); font-size: 0.8rem; margin-top: 0.45rem; }
.ks-sevbar { display: flex; height: 8px; border-radius: 99px; overflow: hidden; background: var(--border); margin: 0.2rem 0 0.7rem 0; }
.ks-legend { display: flex; gap: 1.1rem; font-size: 0.78rem; color: var(--muted); }
.ks-legend i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 0.4rem; }
.ks-types { margin-top: 1.1rem; }
.ks-trow { display: grid; grid-template-columns: 1fr 120px 28px; gap: 0.8rem; align-items: center; font-size: 0.8rem; padding: 0.22rem 0; color: var(--text); }
.ks-tbar { height: 4px; background: var(--border); border-radius: 99px; overflow: hidden; }
.ks-tbar b { display: block; height: 100%; background: rgba(255,122,26,0.55); }
.ks-tnum { color: var(--muted); text-align: right; font-family: var(--mono); font-size: 0.75rem; }

/* ---------- bulgu satırları ---------- */
.ks-list { margin-top: 0.4rem; }
details.ks-f { background: var(--panel); border: 1px solid var(--border); border-left: 3px solid var(--border2); border-radius: 10px; margin: 0.5rem 0; }
details.ks-f.high { border-left-color: var(--high); } details.ks-f.medium { border-left-color: var(--medium); } details.ks-f.low { border-left-color: var(--low); }
details.ks-f summary { list-style: none; cursor: pointer; display: grid; grid-template-columns: 74px 1.5fr 1.1fr 1.3fr auto; gap: 1rem; align-items: center; padding: 0.8rem 1rem; font-size: 0.86rem; }
details.ks-f summary::-webkit-details-marker { display: none; }
details.ks-f summary:hover { background: rgba(255,255,255,0.02); }
.ks-b { font-size: 0.66rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; padding: 0.2rem 0.5rem; border-radius: 99px; text-align: center; }
.ks-b.high { background: rgba(255,77,79,0.14); color: var(--high); } .ks-b.medium { background: rgba(255,176,32,0.14); color: var(--medium); } .ks-b.low { background: rgba(91,141,239,0.14); color: var(--low); }
.ks-key { font-family: var(--mono); color: #ffd9b3; font-size: 0.8rem; }
.ks-loc { font-family: var(--mono); color: var(--muted); font-size: 0.76rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ks-st { font-size: 0.74rem; font-weight: 600; }
.ks-st.live { color: var(--high); } .ks-st.dead { color: var(--ok); } .ks-st.unk { color: var(--muted); font-weight: 400; }
.ks-det { padding: 0.2rem 1.1rem 1rem 1.1rem; color: var(--text); font-size: 0.85rem; line-height: 1.6; border-top: 1px solid var(--border); }
.ks-det b { color: var(--accent); font-weight: 600; }
.ks-who { color: var(--muted); font-size: 0.78rem; }

.ks-note { border: 1px solid rgba(255,122,26,0.35); background: rgba(255,122,26,0.06); border-radius: 12px; padding: 1rem 1.2rem; font-size: 0.88rem; line-height: 1.6; margin: 1.2rem 0; }
.ks-note b { color: var(--accent); }
.ks-empty { text-align: center; padding: 3.4rem 1rem; color: var(--muted); border: 1px dashed var(--border2); border-radius: 14px; margin-top: 1rem; }
.ks-empty b { color: var(--strong); display: block; font-size: 1.05rem; margin-bottom: 0.4rem; }

/* anahtar sorgu sonucu */
.ks-verdict { border: 1px solid var(--border); border-radius: 14px; padding: 1.4rem 1.5rem; background: var(--panel); margin-top: 1rem; }
.ks-verdict .big { font-size: 1.25rem; font-weight: 700; margin-bottom: 0.2rem; }
.ks-verdict.live { border-color: rgba(255,77,79,0.5); } .ks-verdict.live .big { color: var(--high); }
.ks-verdict.dead { border-color: rgba(76,175,125,0.45); } .ks-verdict.dead .big { color: var(--ok); }
.ks-cap { display: inline-block; font-family: var(--mono); font-size: 0.74rem; border: 1px solid var(--border2); color: var(--text); border-radius: 6px; padding: 0.15rem 0.5rem; margin: 0.2rem 0.3rem 0 0; }

/* nasıl çalışır */
.ks-steps { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 1.2rem 0; }
.ks-step { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 1.2rem; }
.ks-step .no { font-family: var(--mono); color: var(--accent); font-size: 0.78rem; }
.ks-step h4 { margin: 0.5rem 0 0.4rem 0; font-size: 0.98rem; }
.ks-step p { margin: 0; color: var(--muted); font-size: 0.83rem; line-height: 1.55; }
.ks-foot { color: var(--muted); font-size: 0.76rem; text-align: center; margin-top: 3rem; }

@media (max-width: 860px) {
  .ks-grid, .ks-steps, .ks-stats { grid-template-columns: 1fr 1fr; }
  details.ks-f summary { grid-template-columns: 70px 1fr; }
  .ks-hero h1 { font-size: 1.8rem; }
}
"""


def e(x) -> str:
    return html.escape(str(x), quote=True)


def topbar(version: str) -> str:
    return (
        f'<div class="ks-top"><div class="ks-brand">{LOGO_SVG}<div>'
        '<div class="ks-word">KapiSafe</div>'
        '<div class="ks-sub">Sır ve anahtar sızıntı tarayıcı · Kudepi</div></div></div>'
        f'<div class="ks-chips"><span class="ks-chip on">KVKK duyarlı</span><span class="ks-chip">v{e(version)}</span></div></div>'
    )


def hero() -> str:
    return (
        '<div class="ks-hero"><h1>Kodundaki sırları saldırgandan <em>önce</em> bul.</h1>'
        '<p>API anahtarlarını, kimlik bilgilerini ve KVKK kapsamındaki kişisel verileri bulur, '
        'anahtarın hâlâ çalışıp çalışmadığını sağlayıcıya sorar ve iptal için tam olarak ne yapman gerektiğini söyler.</p></div>'
    )


def risk_ring(score: int) -> str:
    name, color = risk.level(score)
    c = 2 * 3.14159265 * 56
    return (
        '<div class="ks-card" style="text-align:center"><div class="ks-label">Risk skoru</div>'
        '<svg width="140" height="140" viewBox="0 0 132 132">'
        '<circle cx="66" cy="66" r="56" fill="none" stroke="#1f2733" stroke-width="9"/>'
        f'<circle cx="66" cy="66" r="56" fill="none" stroke="{color}" stroke-width="9" stroke-linecap="round" '
        f'stroke-dasharray="{c * score / 100:.1f} {c:.1f}" transform="rotate(-90 66 66)"/>'
        f'<text x="66" y="70" text-anchor="middle" font-size="34" font-weight="700" fill="#e8ecf2" '
        f'font-family="Inter,sans-serif">{score}</text>'
        '<text x="66" y="90" text-anchor="middle" font-size="11" fill="#7c8696" font-family="Inter,sans-serif">/ 100</text></svg>'
        f'<div style="color:{color};font-weight:600;font-size:0.95rem;margin-top:0.2rem">{e(name)}</div></div>'
    )


def stats_panel(result) -> str:
    fs = result.findings
    n = {k: sum(1 for f in fs if f.confidence == k) for k in ("high", "medium", "low")}
    total = max(len(fs), 1)
    live = sum(1 for f in fs if f.verified and f.verified.get("live") is True)

    def seg(k, col):
        return f'<div style="width:{100 * n[k] / total:.1f}%;background:{col}"></div>' if n[k] else ""

    from collections import Counter
    top = Counter(f.label.replace(" (olasi)", "").replace(" (olası)", "") for f in fs).most_common(6)
    mx = top[0][1] if top else 1
    rows = "".join(
        f'<div class="ks-trow"><span>{e(l)}</span><div class="ks-tbar"><b style="width:{100 * c / mx:.0f}%"></b></div>'
        f'<span class="ks-tnum">{c}</span></div>' for l, c in top
    )
    return (
        '<div class="ks-card"><div class="ks-label">Özet</div><div class="ks-stats">'
        f'<div class="ks-stat"><div class="n">{len(result.secret_findings)}</div><div class="t">Sır / anahtar</div></div>'
        f'<div class="ks-stat"><div class="n">{len(result.pii_findings)}</div><div class="t">Kişisel veri</div></div>'
        f'<div class="ks-stat"><div class="n" style="color:var(--high)">{n["high"]}</div><div class="t">Yüksek öncelik</div></div>'
        f'<div class="ks-stat"><div class="n" style="color:{"var(--high)" if live else "var(--muted)"}">{live}</div><div class="t">Canlı doğrulanan</div></div></div>'
        f'<div style="height:1.1rem"></div><div class="ks-sevbar">{seg("high","var(--high)")}{seg("medium","var(--medium)")}{seg("low","var(--low)")}</div>'
        '<div class="ks-legend"><span><i style="background:var(--high)"></i>Yüksek</span>'
        '<span><i style="background:var(--medium)"></i>Orta</span><span><i style="background:var(--low)"></i>Düşük</span></div>'
        f'<div class="ks-types">{rows}</div></div>'
    )


def _status(f) -> str:
    v = f.verified
    if not v:
        return '<span class="ks-st unk">—</span>'
    if v.get("live") is True:
        return '<span class="ks-st live">● CANLI</span>'
    if v.get("live") is False:
        return '<span class="ks-st dead">iptal / geçersiz</span>'
    return '<span class="ks-st unk">doğrulanamadı</span>'


def finding_row(f) -> str:
    who = ""
    if f.extra and f.extra.get("author"):
        who = f'<div class="ks-who">İlk ekleyen: {e(f.extra["author"])} · {e(f.extra["date"][:10])} · commit {e(f.extra["commit"])}</div>'
    detail = ""
    if f.verified and f.verified.get("live") is True:
        caps = "".join(f'<span class="ks-cap">{e(c)}</span>' for c in f.verified.get("capabilities", [])[:12])
        detail += f'<div style="margin-top:.7rem"><b>Kimlik:</b> {e(f.verified.get("identity"))}</div><div>{caps}</div>'
    if f.category == "secret":
        detail += f'<div style="margin-top:.7rem"><b>Ne yapmalı:</b> {e(advice_for(f.type))}</div>'
    else:
        detail += f'<div style="margin-top:.7rem"><b>Ne yapmalı:</b> {e(advice_for(f.type))}</div>'
    loc = f"{f.file}:{f.line}"
    return (
        f'<details class="ks-f {f.confidence}"><summary><span class="ks-b {f.confidence}">{e(f.confidence)}</span>'
        f'<span>{e(f.label)}</span><span class="ks-key">{e(f.redacted())}</span>'
        f'<span class="ks-loc" title="{e(loc)}">{e(loc)}</span>{_status(f)}</summary>'
        f'<div class="ks-det">{who}{detail}</div></details>'
    )


def findings_list(findings, limit: int = 200) -> str:
    order = {"high": 0, "medium": 1, "low": 2}
    fs = sorted(findings, key=lambda f: (order[f.confidence], f.category, f.file))
    body = "".join(finding_row(f) for f in fs[:limit])
    more = f'<div class="ks-who" style="margin-top:.6rem">… ve {len(fs) - limit} bulgu daha (tam liste için raporu indir).</div>' if len(fs) > limit else ""
    return f'<div class="ks-list">{body}{more}</div>'


def empty_state(title: str, text: str) -> str:
    return f'<div class="ks-empty"><b>{e(title)}</b>{e(text)}</div>'


def note(title: str, text: str) -> str:
    return f'<div class="ks-note"><b>{e(title)}</b> {e(text)}</div>'


def verdict(live, identity, caps, advice, label, redacted) -> str:
    cls = {True: "live", False: "dead", None: ""}[live]
    head = {True: "Canlı: bu anahtar şu anda çalışıyor", False: "İptal edilmiş ya da geçersiz", None: "Doğrulanamadı"}[live]
    capshtml = "".join(f'<span class="ks-cap">{e(c)}</span>' for c in (caps or []))
    ident = f'<div style="margin:.5rem 0"><b style="color:var(--strong)">Kimlik:</b> {e(identity)}</div>' if identity else ""
    capblock = f'<div class="ks-label" style="margin-top:1rem">Erişebildikleri</div>{capshtml}' if caps else ""
    return (
        f'<div class="ks-verdict {cls}"><div class="ks-label">{e(label)} · <span style="font-family:var(--mono)">{e(redacted)}</span></div>'
        f'<div class="big">{head}</div>{ident}{capblock}'
        f'<div class="ks-note" style="margin-bottom:0"><b>Ne yapmalı:</b> {e(advice)}</div></div>'
    )


def how_it_works() -> str:
    steps = [
        ("01", "Bul", "58 servis imzası, yüksek entropili değerler, base64 içine gizlenmiş sırlar ve kendi özel kuralların taranır."),
        ("02", "Doğrula", "Bulunan anahtar sağlayıcının resmî, salt-okunur kimlik uç noktasına sorulur: canlı mı, kime ait, nelere erişir?"),
        ("03", "Puanla", "Bulgular tek bir 0–100 risk skoruna indirilir. Canlı doğrulanmış anahtar skoru en çok yükseltendir."),
        ("04", "Harekete geç", "Her bulgu için iptal adımı, KVKK 72 saat uyarısı ve Kurul bildirim taslağı hazır gelir."),
    ]
    cards = "".join(f'<div class="ks-step"><div class="no">{n}</div><h4>{t}</h4><p>{d}</p></div>' for n, t, d in steps)
    return f'<div class="ks-steps">{cards}</div>'
