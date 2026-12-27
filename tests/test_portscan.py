import pandas as pd

from traceguard.portscan import detect_port_scans


def syns(count, gap=0.1, flags="S"):
    return pd.DataFrame([{
        "number": i + 1, "time": pd.Timestamp(i * gap, unit="s", tz="UTC"),
        "src_ip": "10.0.0.9", "dst_ip": "10.0.0.5", "protocol": "TCP",
        "dst_port": 20 + i, "tcp_flags": flags} for i in range(count)])


def test_detects_scan():
    alert = detect_port_scans(syns(10))[0]
    assert len(alert["ports"]) == 10
    assert alert["packet_numbers"] == list(range(1, 11))


def test_ignores_few_slow_or_reply_packets():
    assert detect_port_scans(syns(9)) == []
    assert detect_port_scans(syns(10, gap=5)) == []
    assert detect_port_scans(syns(10, flags="SA")) == []