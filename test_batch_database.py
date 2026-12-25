from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, raw

from core.packet_analyzer import PacketAnalyzer
from core.database_manager import DatabaseManager

print("\n========== BATCH DATABASE TEST ==========")

TEST_DB = "data/netsentry_batch_test.db"

Path(TEST_DB).unlink(missing_ok=True)

database = DatabaseManager(TEST_DB)
analyzer = PacketAnalyzer()

print("\n[TEST 1] Creating packets...")

packets = [
    Ether() / IP(src="192.0.2.1", dst="192.0.2.2") /
    TCP(sport=10001, dport=443, flags="S"),

    Ether() / IP(src="192.0.2.1", dst="192.0.2.3") /
    UDP(sport=10002, dport=5000),

    Ether() / IP(src="192.0.2.1", dst="8.8.8.8") /
    UDP(sport=10003, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
]

packets = [Ether(raw(packet)) for packet in packets]

print("[PASS] Three packets created")


print("\n[TEST 2] Analyzing packets...")

results = [analyzer.analyze(packet) for packet in packets]

assert len(results) == 3

print("[PASS] Three packets analyzed")


print("\n[TEST 3] Saving packets in batch...")

database.save_packets(results)

print("[PASS] Batch save executed")


print("\n[TEST 4] Retrieving saved packets...")

rows = database.get_packets(limit=100)

assert len(rows) == 3, (
    f"Expected 3 records, found {len(rows)}"
)

print(f"[PASS] Retrieved {len(rows)} records")


print("\n[TEST 5] Verifying protocols...")

protocols = [row["protocol"] for row in rows]

assert protocols.count("TCP") == 1
assert protocols.count("UDP") == 1
assert protocols.count("DNS") == 1

print("[PASS] TCP record verified")
print("[PASS] UDP record verified")
print("[PASS] DNS record verified")


print("\n========== FINAL RESULTS ==========")
print("Batch insertion: PASS")
print("Database retrieval: PASS")
print("Protocol verification: PASS")

print("\nBATCH DATABASE TEST PASSED")
