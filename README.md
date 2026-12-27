# TraceGuard (milestone 1: Packet Analyzer)

Setup (Windows PowerShell, inside this folder):

    py -3.12 -m venv .venv
    .venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt

If activation is blocked, run: Set-ExecutionPolicy -Scope Process RemoteSigned

Run:

    python make_sample.py
    python -m traceguard.analyzer sample.pcap --csv packets.csv
    python -m pytest

Limits: the whole packet table is held in memory, so start with small captures.
