"""Write a small synthetic capture (nothing is sent on the network)."""
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, wrpcap

eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
packets = [eth / IP(src="10.0.0.5", dst="10.0.0.1") / UDP(sport=50000, dport=53)
           / DNS(qd=DNSQR(qname="example.com"))]
packets += [eth / IP(src="10.0.0.9", dst="10.0.0.5") / TCP(sport=40000, dport=p, flags="S")
            for p in range(20, 30)]
for i, pkt in enumerate(packets):
    pkt.time = 1_700_000_000 + i * 0.1
wrpcap("sample.pcap", packets)
