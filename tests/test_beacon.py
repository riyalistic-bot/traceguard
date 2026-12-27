import pandas as pd

from traceguard.beacon import detect_beacons


def connections(times):
    return pd.DataFrame([{
        "number": i + 1, "time": pd.Timestamp(t, unit="s", tz="UTC"),
        "src_ip": "10.0.0.9", "src_port": 40000 + i, "dst_ip": "10.0.0.5",
        "dst_port": 443, "protocol": "TCP", "tcp_flags": "S"} for i, t in enumerate(times)])


def test_detects_regular_connections():
    alert = detect_beacons(connections([0, 30, 60, 90, 120, 150]))[0]
    assert alert["interval"] == 30
    assert alert["packet_numbers"] == [1, 2, 3, 4, 5, 6]


def test_ignores_irregular_or_too_few():
    assert detect_beacons(connections([0, 7, 60, 71, 140, 150])) == []
    assert detect_beacons(connections([0, 30, 60])) == []