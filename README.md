# TraceGuard

## Demo

https://github.com/user-attachments/assets/c59af2a8-b9a4-4b4c-a4f2-357ceb14f614

The dashboard runs locally. Follow the setup steps, then start it on your own computer. See the demo video for a preview.

A Python tool that analyzes PCAP/PCAPNG files and explains suspicious network activity: **detection + evidence + explanation**. It has a command line and a local web dashboard.

## Features
- Packet and two-way flow analysis
- Three rule-based detectors, with evidence packet numbers that match Wireshark
- Severity levels for alerts
- Markdown investigation reports
- Flask dashboard with protocol and top-source charts

| Detector | Rule |
|---|---|
| Port scan | SYNs to 10+ ports on one host within 10 s |
| Horizontal scan | Connections not accepted by 15+ hosts on one port within 60 s |
| Beaconing | 6+ TCP connections to one service, average gap 5 s or more, variation 0.1 or less |

## Setup (Windows PowerShell)

    py -3.13 -m venv .venv
    .venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt

## Usage

    python make_sample.py
    python -m traceguard.main sample.pcap --json alerts.json
    python -m traceguard.analyzer sample.pcap --csv packets.csv
    python -m traceguard.flows sample.pcap --csv flows.csv
    python -m traceguard.report sample.pcap --out report.md
    python -m pytest

The sample is synthetic and should produce one MEDIUM port scan alert.

**Dashboard:** run `python -m traceguard.app`, then open http://127.0.0.1:5000. It accepts files up to 50 MB and is meant for local use only.

## Evaluation
- 12 automated tests pass (Python 3.13, Windows).
- **Normal home traffic** (2,265 packets, about 5 minutes): no alerts.
- **CTU-13 scenario 5** from the Stratosphere lab (botnet-only, 45,853 packets, about 20 minutes): one LOW beaconing alert, verified in Wireshark. No scan alerts.

**Verified alert:** the infected host made six connection attempts to 60.190.223.75 on port 88, about 26 seconds apart, with no reply. Verdict: suspicious, possibly retries to an unreachable control server. Purpose unconfirmed.

**A miss worth noting:** the infected host tried 106 destinations on port 6667, and 101 never accepted. The attempts were slow (at most 8 new hosts per minute), below the horizontal scan threshold of 15 hosts in 60 seconds.

These results do not measure overall detection accuracy.

## Limitations
- Misses slow scans and UDP scans.
- Beaconing covers only new TCP connections, not long-lived connections, UDP/QUIC or heavily randomised timing.
- Possible false positives: authorised scanners and monitoring tools (port scans), peer-to-peer apps and service outages (horizontal scans), update checks and cloud sync (beaconing).
- Flows have no timeout.
- The packet table is held in memory, so large captures may be a problem.
- Thresholds and severity levels are my own starting values, not a standard.

Only analyze traffic you own or have permission to inspect.
