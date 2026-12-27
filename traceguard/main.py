"""Run all detectors on one capture and rank the alerts."""
import argparse
import json

from traceguard.analyzer import read_pcap
from traceguard.beacon import detect_beacons
from traceguard.portscan import detect_port_scans

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def investigate(packets):
    alerts = []
    for a in detect_port_scans(packets):
        many = len(a["ports"]) >= 100
        alerts.append({**a, "type": "Port scan",
                       "severity": "HIGH" if many else "MEDIUM",
                       "reason": f"{len(a['ports'])} ports tried (100 or more is HIGH)"})
    for a in detect_beacons(packets):
        alerts.append({**a, "type": "Beaconing", "severity": "LOW",
                       "reason": "regular timing alone is weak evidence"})
    return sorted(alerts, key=lambda a: ORDER[a["severity"]])


def main():
    parser = argparse.ArgumentParser(description="TraceGuard investigation")
    parser.add_argument("pcap")
    parser.add_argument("--json", help="save the alerts to this file")
    args = parser.parse_args()
    packets = read_pcap(args.pcap)
    alerts = investigate(packets)
    print(f"Packets checked: {len(packets)}\nAlerts: {len(alerts)}")
    for a in alerts:
        print(f"\n[{a['severity']}] {a['type']}: {a['source']} -> {a['target']}")
        print(f"  Why this severity: {a['reason']}")
        print(f"  Evidence packets: {a['packet_numbers'][:20]} ({len(a['packet_numbers'])} total)")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(alerts, f, indent=2, default=str)


if __name__ == "__main__":
    main()