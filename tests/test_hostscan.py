import pandas as pd

from traceguard.hostscan import detect_host_scans


def traffic(hosts, answered=False):
    rows = []
    for i in range(hosts):
        base = {"time": pd.Timestamp(i, unit="s", tz="UTC"), "protocol": "TCP"}
        rows.append({**base, "number": len(rows) + 1, "src_ip": "10.0.0.9", "src_port": 40000 + i,
                     "dst_ip": f"10.0.1.{i}", "dst_port": 6667, "tcp_flags": "S"})
        if answered:
            rows.append({**base, "number": len(rows) + 1, "src_ip": f"10.0.1.{i}", "src_port": 6667,
                         "dst_ip": "10.0.0.9", "dst_port": 40000 + i, "tcp_flags": "SA"})
    return pd.DataFrame(rows)


def test_detects_many_unanswered_hosts():
    alert = detect_host_scans(traffic(15))[0]
    assert (alert["hosts"], alert["port"]) == (15, 6667)


def test_ignores_few_or_answered_hosts():
    assert detect_host_scans(traffic(14)) == []
    assert detect_host_scans(traffic(30, answered=True)) == []