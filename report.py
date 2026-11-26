"""HTML rapor uretimi — sade, koyu tema, marka rengi turuncu vurgu."""

import html
from datetime import datetime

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
  grid-template-columns: repeat(4, 1fr);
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
h2.section { font-size: 1rem; color: var(--muted); margin: 2.5rem 0 0.8rem 0; text-transform: uppercase; letter-spacing: 0.05em; }
"""


def _badge(level: str) -> str:
    return f'<span class="badge {level}">{level}</span>'


def _rows(findings) -> str:
    if not findings:
        return '<tr><td colspan="5" class="empty">Bulunan kayıt yok</td></tr>'
    out = []
    for f in findings:
        out.append(
            f"<tr><td>{html.escape(f.label)}</td>"
            f"<td>{_badge(f.confidence)}</td>"
            f"<td><code class='key'>{html.escape(f.redacted())}</code></td>"
            f"<td class='file'>{html.escape(f.file)}:{f.line}</td></tr>"
        )
    return "\n".join(out)


def render(result: ScanResult) -> str:
    secrets = result.secret_findings
    pii = result.pii_findings
    high_count = sum(1 for f in result.findings if f.confidence == "high")
    medium_count = sum(1 for f in result.findings if f.confidence == "medium")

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
  <div class="cell"><div class="num high">{high_count}</div><div class="label">Yüksek Öncelik</div></div>
  <div class="cell"><div class="num medium">{medium_count}</div><div class="label">Orta Öncelik</div></div>
  <div class="cell"><div class="num">{len(secrets)}</div><div class="label">Olası Anahtar / Sır</div></div>
  <div class="cell"><div class="num">{len(pii)}</div><div class="label">Kişisel Veri (KVKK)</div></div>
</div>

<main>
  <h2 class="section">Sızan Anahtar ve Sırlar</h2>
  <table>
    <tr><th>Tür</th><th>Öncelik</th><th>Değer (kısaltılmış)</th><th>Konum</th></tr>
    {_rows(secrets)}
  </table>

  <h2 class="section">Kişisel Veri (KVKK kapsamı olabilir)</h2>
  <table>
    <tr><th>Tür</th><th>Öncelik</th><th>Değer (kısaltılmış)</th><th>Konum</th></tr>
    {_rows(pii)}
  </table>
</main>
</body>
</html>
"""


def write_report(result: ScanResult, out_path: str) -> None:
    with open(out_path, "w") as fh:
        fh.write(render(result))
