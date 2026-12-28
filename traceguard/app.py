"""Local web dashboard. Run: python -m traceguard.app"""
import os
import tempfile
from urllib.parse import quote

import plotly.graph_objects as go
from flask import Flask, render_template_string, request

from traceguard.analyzer import read_pcap
from traceguard.main import investigate
from traceguard.report import CAUSES, build_report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TraceGuard</title>
<style>
body{font-family:"Segoe UI",sans-serif;margin:0;background:#eef2f4;color:#14262e}
header{background:#14262e;color:#fff;padding:18px 24px}header h1{margin:0}header p{margin:4px 0 0}
main{max-width:1040px;margin:auto;padding:24px}
form,.card,details,.chart{background:#fff;border-radius:8px;padding:16px}
form{display:flex;flex-wrap:wrap;gap:12px;align-items:end}
button,.button{background:#2f6173;color:#fff;border:0;border-radius:6px;padding:10px 16px;text-decoration:none;cursor:pointer}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.card b{display:block;font-size:28px}
details{border-left:8px solid #5b7c8a;margin:8px 0}
details.HIGH{border-color:#a3212b}details.MEDIUM{border-color:#c77700}
summary{cursor:pointer;font-weight:600}
.scroll{overflow:auto;max-height:320px}td,th{text-align:left;padding:4px 14px 4px 0;font-size:14px}
.chart{margin-top:16px}
</style></head><body>
<header><h1>TraceGuard</h1><p>Detection, evidence and explanation</p></header><main>
<form method="post" enctype="multipart/form-data">
<label>Capture file (.pcap or .pcapng, up to 50 MB)<br>
<input type="file" name="capture" accept=".pcap,.pcapng" required></label>
<button>Analyze capture</button></form>
{% if error %}<p role="alert">{{ error }}</p>{% endif %}
{% if result %}
<h2>{{ result.name }}</h2>
<div class="cards">
{% for label, value in result.cards %}<div class="card"><b>{{ value }}</b>{{ label }}</div>{% endfor %}
</div>
<p><a class="button" download="report.md" href="{{ result.report }}">Download report</a></p>
<h3>Alerts</h3>
{% for a in result.alerts %}
<details class="{{ a.severity }}">
<summary>{{ a.severity }}: {{ a.type }} from {{ a.source }} to {{ a.target }}</summary>
<p>Why this severity: {{ a.reason }}</p><p>Possible innocent causes: {{ a.causes }}</p><p>Rule: {{ a.rule }}</p>
<p>Evidence: {{ a.packet_numbers|length }} packets (first 100 shown)</p>
<div class="scroll"><table><tr><th>No.</th><th>Time (UTC)</th><th>Source port</th><th>Destination</th><th>Destination port</th><th>Flags</th></tr>
{% for p in a.evidence %}<tr><td>{{ p.number }}</td><td>{{ p.time.strftime("%H:%M:%S.%f") }}</td>
<td>{{ p.src_port }}</td><td>{{ p.dst_ip }}</td><td>{{ p.dst_port }}</td><td>{{ p.tcp_flags }}</td></tr>{% endfor %}
</table></div></details>
{% else %}<p>No detection rule matched. This does not prove the traffic is safe.</p>
{% endfor %}
{% for chart in result.charts %}<div class="chart">{{ chart|safe }}</div>{% endfor %}
{% endif %}
</main></body></html>"""


def bar_chart(series, title, include_js):
    figure = go.Figure(go.Bar(x=series.index.tolist(), y=series.tolist(), marker_color="#2f6173"))
    figure.update_layout(title=title, height=340, yaxis_title="Packets", margin=dict(l=50, r=10, t=50, b=40))
    if len(series) and isinstance(series.index[0], str):
        figure.update_xaxes(type="category")
    return figure.to_html(full_html=False, include_plotlyjs=include_js)


def analyze(path, name):
    packets = read_pcap(path)
    if packets.empty:
        raise ValueError("empty capture")
    alerts = investigate(packets)
    for a in alerts:
        a.setdefault("rule", "6+ connections, average gap 5 s or more, variation 0.1 or less")
        rows = packets[packets["number"].isin(a["packet_numbers"][:100])]
        a["evidence"] = rows.to_dict("records")
        a["causes"] = CAUSES[a["type"]]
    duration = round((packets["time"].max() - packets["time"].min()).total_seconds(), 2)
    # Packets per time slice, using at most about 100 slices.
    step = max(1, int(duration // 100) + 1)
    timeline = packets.set_index("time").resample(f"{step}s").size()
    return {
        "name": name, "alerts": alerts,
        "cards": [("Packets", len(packets)), ("Seconds", duration),
                  ("Source addresses", packets["src_ip"].nunique()), ("Alerts", len(alerts))],
        "report": "data:text/markdown;charset=utf-8," + quote(build_report(name, packets, alerts)),
        "charts": [
            bar_chart(timeline, f"Traffic over time (UTC, {step} s slices)", True),
            bar_chart(packets["protocol"].value_counts(), "Protocols", False),
            bar_chart(packets["src_ip"].value_counts().head(10), "Top sources", False),
            bar_chart(packets["dst_port"].dropna().astype(str).value_counts().head(10),
                      "Top destination ports", False),
        ],
    }


@app.route("/", methods=["GET", "POST"])
def index():
    result = error = None
    if request.method == "POST":
        upload = request.files.get("capture")
        if not upload or not upload.filename.lower().endswith((".pcap", ".pcapng")):
            error = "Choose a .pcap or .pcapng file."
        else:
            # The upload is analyzed from a temporary folder that is deleted afterwards.
            with tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, "capture")
                upload.save(path)
                try:
                    result = analyze(path, upload.filename)
                except Exception:
                    app.logger.exception("Analysis failed")
                    error = "Could not read that capture. Check that it opens in Wireshark."
    return render_template_string(PAGE, result=result, error=error)


@app.errorhandler(413)
def too_large(_):
    return render_template_string(PAGE, result=None, error="That file is over 50 MB."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)