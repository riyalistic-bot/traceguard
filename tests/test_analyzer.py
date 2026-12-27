from scapy.all import IP, TCP, Ether, wrpcap

from traceguard.analyzer import read_pcap, summarize


def test_reads_tcp_packet(tmp_path):
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                       / IP(src="10.0.0.1", dst="10.0.0.2")
                       / TCP(sport=1234, dport=80, flags="S")])
    row = read_pcap(path).iloc[0]
    assert (row["number"], row["protocol"], row["dst_port"], row["tcp_flags"]) == (1, "TCP", 80, "S")
    assert row["src_ip"] == "10.0.0.1"


def test_empty_summary():
    import pandas as pd
    assert summarize(pd.DataFrame()) == "No packets found."
