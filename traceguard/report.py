"""Write a Markdown investigation report for one capture."""
import argparse
import os

from traceguard.analyzer import read_pcap
from traceguard.main import investigate

CAUSES = {
    "Port scan": "authorised vulnerability scanner or monitoring tool",
    "Horizontal scan": "peer-to-peer apps, service outage or authorised scanner",
    "Beaconing": "update checks, monitoring agents or cloud sync",
}


def build_report(name, packets, alerts):
    lines = ["# TraceGuard investigation report", "", f"- Capture: {name}",
             f"- Packets: {len(packets)}"]
    if not packets.empty:
        lines.append(f"- Time range (UTC): {packets['time'].min()} to {packets['time'].max()}")
    lines.append(f"- Alerts: {len(alerts)}")
    if not alerts:
        lines += ["", "No detection rule matched. This does not prove the traffic is safe."]
    for number, a in enumerate(alerts, start=1):
        evidence = packets[packets["number"].isin(a["packet_numbers"])]
        rule = a.get("rule", "6+ connections, average gap 5 s or more, variation 0.1 or less")
        lines += ["", f"## {number}. [{a['severity']}] {a['type']}", "",
                  f"- Source: {a['source']}", f"- Target: {a['target']}",
                  f"- Rule: {rule}", f"- Why this severity: {a['reason']}",
                  f"- First evidence: {evidence['time'].min()}",
                  f"- Last evidence: {evidence['time'].max()}",
                  f"- Packet numbers (first 50 of {len(a['packet_numbers'])}): "
                  f"{a['packet_numbers'][:50]}",
                  f"- Possible innocent causes: {CAUSES[a['type']]}",
                  "- Analyst verdict: not yet reviewed"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="TraceGuard report")
    parser.add_argument("pcap")
    parser.add_argument("--out", default="report.md")
    args = parser.parse_args()
    packets = read_pcap(args.pcap)
    text = build_report(os.path.basename(args.pcap), packets, investigate(packets))
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(text)
    print(f"Report saved to {args.out}")


if __name__ == "__main__":
    main()