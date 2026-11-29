"""HTML rapor uretimi — sade, koyu tema, marka rengi turuncu vurgu."""

import html
from datetime import datetime

from . import risk
from .remediation import KVKK_NOTE, advice_for
from .scanner import ScanResult

CSS = """
:root {
  --bg: #0b0e14;
  --panel: #12161f;
  --border: #1f2733;
  --text: #d7dce3;
  --muted: #7c8696;
  --accent: #ff7a1a;
  --high: #ff4d4f;
  --medium: #ffb020;
  --low: #5b8def;
  --mono: 'SF Mono', 'Fira Code', Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, 'Segoe UI', Roboto, sans-serif;
  margin: 0;
  padding: 0 0 4rem 0;
}
header {
  padding: 2.5rem 3rem 1.5rem 3rem;
  border-bottom: 1px solid var(--border);
}
header .brand { display: flex; align-items: center; gap: 0.6rem; }
header .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent); }
header h1 { font-size: 1.4rem; margin: 0; letter-spacing: 0.02em; }
header .sub { color: var(--muted); margin-top: 0.3rem; font-size: 0.9rem; }

.summary {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 1px;
  background: var(--border);
  margin: 2rem 3rem;
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
}
.summary .cell { background: var(--panel); padding: 1.2rem 1.4rem; }
.summary .num { font-size: 1.8rem; font-weight: 600; }
.summary .label { color: var(--muted); font-size: 0.8rem; margin-top: 0.2rem; }
.summary .num.high { color: var(--high); }
.summary .num.medium { color: var(--medium); }

main { margin: 0 3rem; }
table {
  width: 100%;
  border-collapse: collapse;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
}
th {
  text-align: left;
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  padding: 0.8rem 1rem;
  border-bottom: 1px solid var(--border);
}
td {
  padding: 0.75rem 1rem;
  border-bottom: 1px solid var(--border);
  font-size: 0.88rem;
  vertical-align: top;
}
tr:last-child td { border-bottom: none; }
.badge {
  display: inline-block;
  padding: 0.15rem 0.55rem;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: uppercase;
}
.badge.high { background: rgba(255,77,79,0.15); color: var(--high); }
.badge.medium { background: rgba(255,176,32,0.15); color: var(--medium); }
.badge.low { background: rgba(91,141,239,0.15); color: var(--low); }
code.key { font-family: var(--mono); color: #ffd9b3; }
.file { font-family: var(--mono); color: var(--muted); font-size: 0.8rem; }
.empty { color: var(--muted); padding: 3rem; text-align: center; }
.live { color: var(--high); font-weight: 600; }
.dead { color: #4caf7d; }
.unk { color: var(--muted); }
.advice { background: var(--panel); border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 8px; padding: 0.9rem 1.1rem; margin: 0.6rem 0; font-size: 0.88rem; }
.advice b { color: var(--accent); }
.kvkk { background: rgba(255,122,26,0.08); border: 1px solid rgba(255,122,26,0.35); border-radius: 8px; padding: 1rem 1.2rem; margin: 1.2rem 0; font-size: 0.9rem; line-height: 1.5; }
h2.section { font-size: 1rem; color: var(--muted); margin: 2.5rem 0 0.8rem 0; text-transform: uppercase; letter-spacing: 0.05em; }
"""


def _badge(level: str) -> str:
    return f'<span class="badge {level}">{level}</span>'


def _status(f) -> str:
    v = f.verified
    if not v:
        return '<span class="unk">—</span>'
    if v.get("live") is True:
        return '<span class="live">CANLI</span>'
    if v.get("live") is False:
        return '<span class="dead">iptal / geçersiz</span>'
    return '<span class="unk">kontrol edilemedi</span>'


def _who(f) -> str:
    if f.extra and f.extra.get("author"):
        return f"<br><span class='unk'>{html.escape(f.extra['author'])} · {html.escape(f.extra['date'][:10])}</span>"
    return ""


def _rows(findings) -> str:
    if not findings:
        return '<tr><td colspan="5" class="empty">Bulunan kayıt yok</td></tr>'
    out = []
    for f in findings:
        out.append(
            f"<tr><td>{html.escape(f.label)}</td>"
            f"<td>{_badge(f.confidence)}</td>"
            f"<td>{_status(f)}</td>"
            f"<td><code class='key'>{html.escape(f.redacted())}</code></td>"
            f"<td class='file'>{html.escape(f.file)}:{f.line}{_who(f)}</td></tr>"
        )
    return "\n".join(out)


def render(result: ScanResult) -> str:
    secrets = result.secret_findings
    pii = result.pii_findings
    high_count = sum(1 for f in result.findings if f.confidence == "high")
    medium_count = sum(1 for f in result.findings if f.confidence == "medium")

    risk_score = risk.score(result.findings)
    risk_name, risk_color = risk.level(risk_score)
    seen, advice_html = set(), []
    for f in sorted(secrets, key=lambda x: {"high": 0, "medium": 1, "low": 2}[x.confidence]):
        if f.type in seen:
            continue
        seen.add(f.type)
        advice_html.append(f"<div class='advice'><b>{html.escape(f.label)}</b><br>{html.escape(advice_for(f.type))}</div>")
    advice_block = ("<h2 class='section'>Şimdi ne yapmalı</h2>" + "".join(advice_html)) if advice_html else ""
    kvkk_block = f"<div class='kvkk'><b>KVKK notu.</b> {html.escape(KVKK_NOTE)}</div>" if pii else ""

    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>KapiSafe Tarama Raporu</title>
<style>{CSS}</style>
</head>
<body>
<header>
  <div class="brand"><span class="dot"></span><h1>KapiSafe</h1></div>
  <div class="sub">Kaynak: {html.escape(result.source)} · {datetime.now().strftime('%d.%m.%Y %H:%M')}</div>
</header>

<div class="summary">
  <div class="cell"><div class="num" style="color:{risk_color}">{risk_score}<span style="font-size:.9rem;color:var(--muted)">/100</span></div><div class="label">Risk · {risk_name}</div></div>
  <div class="cell"><div class="num high">{high_count}</div><div class="label">Yüksek Öncelik</div></div>
  <div class="cell"><div class="num medium">{medium_count}</div><div class="label">Orta Öncelik</div></div>
  <div class="cell"><div class="num">{len(secrets)}</div><div class="label">Olası Anahtar / Sır</div></div>
  <div class="cell"><div class="num">{len(pii)}</div><div class="label">Kişisel Veri (KVKK)</div></div>
</div>

<main>
  <h2 class="section">Sızan Anahtar ve Sırlar</h2>
  <table>
    <tr><th>Tür</th><th>Öncelik</th><th>Durum</th><th>Değer (kısaltılmış)</th><th>Konum</th></tr>
    {_rows(secrets)}
  </table>

  <h2 class="section">Kişisel Veri (KVKK kapsamı olabilir)</h2>
  <table>
    <tr><th>Tür</th><th>Öncelik</th><th>Durum</th><th>Değer (kısaltılmış)</th><th>Konum</th></tr>
    {_rows(pii)}
  </table>
  {advice_block}
  {kvkk_block}
</main>
</body>
</html>
"""


def write_report(result: ScanResult, out_path: str) -> None:
    with open(out_path, "w") as fh:
        fh.write(render(result))
