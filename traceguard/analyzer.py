"""Read a PCAP/PCAPNG file into a table, one row per packet."""
import argparse

import pandas as pd
from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, PcapReader

COLUMNS = ["number", "time", "src_ip", "dst_ip", "protocol",
           "src_port", "dst_port", "tcp_flags", "length"]


def parse_packet(number, pkt):
    row = dict.fromkeys(COLUMNS)
    row.update(number=number, protocol="OTHER", length=len(pkt),
               time=pd.to_datetime(float(pkt.time), unit="s", utc=True))
    if IP in pkt or IPv6 in pkt:
        ip = pkt[IP] if IP in pkt else pkt[IPv6]
        row.update(src_ip=ip.src, dst_ip=ip.dst, protocol="IP")
    elif ARP in pkt:
        row.update(src_ip=pkt[ARP].psrc, dst_ip=pkt[ARP].pdst, protocol="ARP")

    if TCP in pkt:
        row.update(protocol="TCP", src_port=pkt[TCP].sport,
                   dst_port=pkt[TCP].dport, tcp_flags=str(pkt[TCP].flags))
    elif UDP in pkt:
        row.update(protocol="UDP", src_port=pkt[UDP].sport,
                   dst_port=pkt[UDP].dport)
    elif ICMP in pkt:
        row["protocol"] = "ICMP"
    return row


def read_pcap(path):
    # PcapReader reads one packet at a time; "number" matches Wireshark's "No."
    with open(path, "rb") as handle, PcapReader(handle) as reader:
        rows = [parse_packet(i, p) for i, p in enumerate(reader, start=1)]
    df = pd.DataFrame(rows, columns=COLUMNS)
    return df.astype({"src_port": "Int64", "dst_port": "Int64"})


def summarize(df):
    if df.empty:
        return "No packets found."
    return "\n".join([
        f"Packets: {len(df)}",
        f"Bytes: {df['length'].sum()}",
        f"Duration: {(df['time'].max() - df['time'].min()).total_seconds():.2f} s",
        "\nProtocols:\n" + df["protocol"].value_counts().to_string(header=False),
        "\nTop sources:\n" + df["src_ip"].value_counts().head(5).to_string(header=False),
    ])


def main():
    parser = argparse.ArgumentParser(description="TraceGuard packet analyzer")
    parser.add_argument("pcap")
    parser.add_argument("--csv", help="save the packet table to this CSV file")
    args = parser.parse_args()
    df = read_pcap(args.pcap)
    print(summarize(df))
    if args.csv:
        df.to_csv(args.csv, index=False)


if __name__ == "__main__":
    main()