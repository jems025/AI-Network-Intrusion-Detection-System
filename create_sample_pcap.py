
from scapy.all import Ether, IP, TCP, UDP, wrpcap

packets = []
base_time = 1700000000.0

def add_packet(pkt, timestamp):
    pkt.time = timestamp
    packets.append(pkt)

# 1. Normal traffic
for i in range(20):
    pkt = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.1")
        / TCP(sport=50000 + i, dport=443)
        / b"normal-data"
    )
    add_packet(pkt, base_time + i * 0.1)

# 2. Simulated DoS-like traffic
for i in range(900):
    pkt = (
        Ether()
        / IP(src="192.168.1.20", dst="192.168.1.1")
        / TCP(sport=40000 + i, dport=80, flags="S")
    )
    add_packet(pkt, base_time + 10 + i * 0.001)

# 3. Simulated port-scan-like traffic
for i in range(120):
    pkt = (
        Ether()
        / IP(src="192.168.1.30", dst="192.168.1.1")
        / TCP(sport=30000 + i, dport=1 + i, flags="S")
    )
    add_packet(pkt, base_time + 20 + i * 0.01)

packets.sort(key=lambda p: float(p.time))

wrpcap("sample_traffic.pcap", packets)

print("Sample PCAP created successfully!")
print("Total packets:", len(packets))
print("File: sample_traffic.pcap")
