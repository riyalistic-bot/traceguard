import io

from scapy.all import IP, TCP, Ether, wrpcap

from traceguard.app import app


def post(data, name):
    return app.test_client().post("/", data={"capture": (io.BytesIO(data), name)})


def test_upload_shows_alert(tmp_path):
    path = tmp_path / "scan.pcap"
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    wrpcap(str(path), [eth / IP(src="10.0.0.9", dst="10.0.0.5") / TCP(dport=p, flags="S")
                       for p in range(20, 30)])
    page = post(path.read_bytes(), "scan.pcap").get_data(as_text=True)
    assert "MEDIUM: Port scan" in page
    assert "Download report" in page and "Top destination ports" in page


def test_rejects_bad_files():
    assert b"Choose a .pcap" in post(b"x", "notes.txt").data
    assert b"Could not read" in post(b"not a capture", "bad.pcap").data