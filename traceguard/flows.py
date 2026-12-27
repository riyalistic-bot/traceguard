"""Group packets into two-way conversations (flows)."""
import argparse

import pandas as pd

from traceguard.analyzer import read_pcap


def build_flows(packets):
    flows = {}
    for p in packets.dropna(subset=["src_ip", "dst_ip"]).sort_values("time").to_dict("records"):
        src = (p["src_ip"], None if pd.isna(p["src_port"]) else int(p["src_port"]))
        dst = (p["dst_ip"], None if pd.isna(p["dst_port"]) else int(p["dst_port"]))
        # Same key for both directions; the first sender is recorded as the source.
        key = (p["protocol"], frozenset([src, dst]))
        flow = flows.setdefault(key, {
            "src_ip": src[0], "src_port": src[1], "dst_ip": dst[0], "dst_port": dst[1],
            "protocol": p["protocol"], "start": p["time"], "end": p["time"],
            "packets": 0, "bytes": 0, "packet_numbers": [],
        })
        flow["end"] = p["time"]
        flow["packets"] += 1
        flow["bytes"] += p["length"]
        flow["packet_numbers"].append(p["number"])
    df = pd.DataFrame(list(flows.values()))
    if not df.empty:
        df["duration"] = (df["end"] - df["start"]).dt.total_seconds()
        df = df.astype({"src_port": "Int64", "dst_port": "Int64"})
    return df


def main():
    parser = argparse.ArgumentParser(description="TraceGuard flow analyzer")
    parser.add_argument("pcap")
    parser.add_argument("--csv", help="save the flow table to this CSV file")
    args = parser.parse_args()
    flows = build_flows(read_pcap(args.pcap))
    print(f"Flows: {len(flows)}")
    if not flows.empty:
        cols = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "packets", "bytes", "duration"]
        print(flows[cols].head(20).to_string(index=False))
    if args.csv:
        flows.to_csv(args.csv, index=False)


if __name__ == "__main__":
    main()