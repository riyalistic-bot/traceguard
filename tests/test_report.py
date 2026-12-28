import pandas as pd

from traceguard.report import build_report


def test_report_lists_alert_and_evidence():
    packets = pd.DataFrame({"number": [1, 2], "time": pd.to_datetime([1, 2], unit="s", utc=True)})
    alert = {"severity": "LOW", "type": "Beaconing", "source": "10.0.0.9", "target": "10.0.0.5",
             "reason": "weak evidence", "packet_numbers": [1, 2]}
    text = build_report("x.pcap", packets, [alert])
    assert "[LOW] Beaconing" in text and "[1, 2]" in text
    assert "No detection rule matched" in build_report("x.pcap", packets, [])