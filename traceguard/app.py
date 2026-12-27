"""Local web dashboard. Run: python -m traceguard.app"""
import os
import tempfile

import plotly.graph_objects as go
from flask import Flask, render_template_string, request

from traceguard.analyzer import read_pcap
from traceguard.main import investigate

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TraceGuard</title>
<style>
body{font-family:"Segoe UI",sans-serif;max-width:960px;margin:auto;padding:24px;background:#f3f6f7;color:#14262e}
h1{border-bottom:4px solid #14262e;padding-bottom:8px}
details{background:#fff;border-left:8px solid #5b7c8a;margin:8px 0;padding:12px}
details.HIGH{border-color:#a3212b}details.MEDIUM{border-color:#c77700}
summary{cursor:pointer;font-weight:600}
.scroll{overflow-x:auto}td,th{text-align:left;padding:4px 14px 4px 0;font-size:14px}
</style></head><body>
<h1>TraceGuard</h1>
<form method="post" enctype="multipart/form-data">
<label>Capture file (.pcap or .pcapng, up to 20 MB)<br>
<input type="file" name="capture" accept=".pcap,.pcapng" required></label>
<button>Analyze capture</button></form>
{% if error %}<p role="alert">{{ error }}</p>{% endif %}
{% if result %}
<h2>{{ result.name }}</h2>
<p>{{ result.packets }} packets, {{ result.duration }} seconds, {{ result.alerts|length }} alerts</p>
{% for a in result.alerts %}
<details class="{{ a.severity }}">
<summary>{{ a.severity }}: {{ a.type }} from {{ a.source }} to {{ a.target }}</summary>
<p>Why this severity: {{ a.reason }}</p><p>Rule: {{ a.rule }}</p>
<p>Evidence: {{ a.packet_numbers|length }} packets (first 100 shown)</p>
<div class="scroll"><table><tr><th>No.</th><th>Time (UTC)</th><th>Source port</th><th>Destination port</th><th>Flags</th></tr>
{% for p in a.evidence %}<tr><td>{{ p.number }}</td><td>{{ p.time.strftime("%H:%M:%S.%f") }}</td>
<td>{{ p.src_port }}</td><td>{{ p.dst_port }}</td><td>{{ p.tcp_flags }}</td></tr>{% endfor %}
</table></div></details>
{% else %}<p>No port scan or beaconing rule matched. This does not prove the traffic is safe.</p>
{% endfor %}
{% for chart in result.charts %}{{ chart|safe }}{% endfor %}
{% endif %}
</body></html>"""


def bar_chart(series, title, include_js):
    figure = go.Figure(go.Bar(x=series.index.tolist(), y=series.tolist(), marker_color="#2f6173"))
    figure.update_layout(title=title, height=340, yaxis_title="Packets")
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
    return {
        "name": name, "packets": len(packets), "alerts": alerts,
        "duration": round((packets["time"].max() - packets["time"].min()).total_seconds(), 2),
        "charts": [
            bar_chart(packets["protocol"].value_counts(), "Protocols", True),
            bar_chart(packets["src_ip"].value_counts().head(10), "Top sources", False),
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
    return render_template_string(PAGE, result=None, error="That file is over 20 MB."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
    