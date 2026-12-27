import pandas as pd

from traceguard.flows import build_flows


def packet(number, src, sport, dst, dport):
    return {"number": number, "time": pd.Timestamp(number, unit="s", tz="UTC"),
            "src_ip": src, "src_port": sport, "dst_ip": dst, "dst_port": dport,
            "protocol": "TCP", "length": 60}


def test_both_directions_are_one_flow():
    flows = build_flows(pd.DataFrame([
        packet(1, "10.0.0.1", 1234, "10.0.0.2", 80),
        packet(2, "10.0.0.2", 80, "10.0.0.1", 1234),
    ]))
    assert len(flows) == 1
    row = flows.iloc[0]
    assert (row["src_ip"], row["packets"], row["bytes"], row["duration"]) == ("10.0.0.1", 2, 120, 1.0)
    assert row["packet_numbers"] == [1, 2]