"""Detect TCP port scans: one source trying many ports on one host."""
import argparse

import pandas as pd

from traceguard.analyzer import read_pcap


def detect_port_scans(packets, min_ports=10, window=10.0):
    # A SYN without ACK is a new connection attempt, not a reply.
    flags = packets["tcp_flags"].fillna("")
    syns = packets[(packets["protocol"] == "TCP")
                   & flags.str.contains("S") & ~flags.str.contains("A")]
    alerts = []
    for (src, dst), group in syns.groupby(["src_ip", "dst_ip"]):
        rows = group.sort_values("time").to_dict("records")
        start, best = 0, []
        for end, row in enumerate(rows):
            while (row["time"] - rows[start]["time"]).total_seconds() > window:
                start += 1
            current = rows[start:end + 1]
            if len({r["dst_port"] for r in current}) > len({r["dst_port"] for r in best}):
                best = current
        ports = sorted({int(r["dst_port"]) for r in best})
        if len(ports) >= min_ports:
            alerts.append({
                "source": src, "target": dst, "ports": ports,
                "rule": f"at least {min_ports} ports within {window:g} s",
                "first_seen": best[0]["time"], "last_seen": best[-1]["time"],
                "packet_numbers": [int(r["number"]) for r in best],
            })
    return alerts


def main():
    parser = argparse.ArgumentParser(description="TraceGuard port scan detector")
    parser.add_argument("pcap")
    parser.add_argument("--min-ports", type=int, default=10)
    parser.add_argument("--window", type=float, default=10.0)
    args = parser.parse_args()
    alerts = detect_port_scans(read_pcap(args.pcap), args.min_ports, args.window)
    print(f"Alerts: {len(alerts)}")
    for a in alerts:
        print(f"\nPossible port scan: {a['source']} -> {a['target']}")
        print(f"  Rule: {a['rule']}")
        print(f"  Observed: {len(a['ports'])} ports {a['ports']}")
        print(f"  Time: {a['first_seen']} to {a['last_seen']}")
        print(f"  Evidence packets: {a['packet_numbers']}")
        print("  Innocent causes: authorised vulnerability scanner or monitoring tool")


if __name__ == "__main__":
    main()