from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, raw

from core.packet_analyzer import PacketAnalyzer
from core.database_manager import DatabaseManager

print("\n========== DATABASE FILTERING TEST ==========")

TEST_DB = "data/netsentry_filter_test.db"

Path(TEST_DB).unlink(missing_ok=True)

database = DatabaseManager(TEST_DB)
analyzer = PacketAnalyzer()

print("\n[TEST 1] Creating test packets...")

packets = [
    Ether() / IP(src="192.0.2.10", dst="192.0.2.20") /
    TCP(sport=12001, dport=443, flags="S"),

    Ether() / IP(src="192.0.2.10", dst="192.0.2.30") /
    UDP(sport=12002, dport=5000),

    Ether() / IP(src="192.0.2.10", dst="8.8.8.8") /
    UDP(sport=12003, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
]

packets = [Ether(raw(packet)) for packet in packets]

print("[PASS] Three packets created")


print("\n[TEST 2] Analyzing and saving packets...")

results = [analyzer.analyze(packet) for packet in packets]

database.save_packets(results)

print("[PASS] Three packets analyzed and saved")


print("\n[TEST 3] Checking total packet count...")

count = database.get_packet_count()

assert count == 3, f"Expected 3, got {count}"

print(f"[PASS] Total packet count: {count}")


print("\n[TEST 4] Filtering TCP packets...")

tcp_rows = database.get_filtered_packets(
    protocol="TCP",
    limit=100
)

assert len(tcp_rows) == 1
assert tcp_rows[0]["protocol"] == "TCP"

print("[PASS] TCP filtering verified")


print("\n[TEST 5] Filtering UDP packets...")

udp_rows = database.get_filtered_packets(
    protocol="UDP",
    limit=100
)

assert len(udp_rows) == 1
assert udp_rows[0]["protocol"] == "UDP"

print("[PASS] UDP filtering verified")


print("\n[TEST 6] Filtering DNS packets...")

dns_rows = database.get_filtered_packets(
    protocol="DNS",
    limit=100
)

assert len(dns_rows) == 1
assert dns_rows[0]["protocol"] == "DNS"

print("[PASS] DNS filtering verified")


print("\n[TEST 7] Checking ALL protocol filter...")

all_rows = database.get_filtered_packets(
    protocol="ALL",
    limit=100
)

assert len(all_rows) == 3

print("[PASS] ALL protocol filter verified")


print("\n[TEST 8] Searching by IP address...")

search_rows = database.get_filtered_packets(
    protocol="ALL",
    search_text="192.0.2.10",
    limit=100
)

assert len(search_rows) == 3

print("[PASS] IP address search verified")


print("\n========== FINAL RESULTS ==========")
print("Packet count: PASS")
print("TCP filter: PASS")
print("UDP filter: PASS")
print("DNS filter: PASS")
print("ALL filter: PASS")
print("IP search: PASS")

print("\nDATABASE FILTERING TEST PASSED")