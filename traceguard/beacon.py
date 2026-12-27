"""Detect beaconing: new TCP connections to one service at regular intervals."""
import argparse

from traceguard.analyzer import read_pcap


def detect_beacons(packets, min_connections=6, min_interval=5.0, max_variation=0.1):
    flags = packets["tcp_flags"].fillna("")
    syns = packets[(packets["protocol"] == "TCP")
                   & flags.str.contains("S") & ~flags.str.contains("A")].sort_values("time")
    # A repeated SYN from the same source port is a retry, not a new connection.
    syns = syns.drop_duplicates(["src_ip", "src_port", "dst_ip", "dst_port"])
    alerts = []
    for (src, dst, port), group in syns.groupby(["src_ip", "dst_ip", "dst_port"]):
        if len(group) < min_connections:
            continue
        gaps = group["time"].diff().dropna().dt.total_seconds()
        mean = gaps.mean()
        if mean < min_interval:
            continue
        variation = gaps.std(ddof=0) / mean
        if variation <= max_variation:
            alerts.append({
                "source": src, "target": dst, "port": int(port),
                "connections": len(group), "interval": round(float(mean), 2),
                "variation": round(float(variation), 3),
                "packet_numbers": [int(n) for n in group["number"]],
            })
    return alerts


def main():
    parser = argparse.ArgumentParser(description="TraceGuard beacon detector")
    parser.add_argument("pcap")
    args = parser.parse_args()
    alerts = detect_beacons(read_pcap(args.pcap))
    print(f"Alerts: {len(alerts)}")
    for a in alerts:
        print(f"\nPossible beaconing: {a['source']} -> {a['target']}:{a['port']}")
        print("  Rule: 6+ connections, average gap 5 s or more, variation 0.1 or less")
        print(f"  Observed: {a['connections']} connections, every {a['interval']} s, "
              f"variation {a['variation']}")
        print(f"  Evidence packets: {a['packet_numbers']}")
        print("  Innocent causes: update checks, monitoring agents, cloud sync")


if __name__ == "__main__":
    main()