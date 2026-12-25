import time
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, raw

from core.capture_engine import CaptureEngine
from core.packet_analyzer import PacketAnalyzer
from core.database_manager import DatabaseManager

print("\n========== NETSENTRY END-TO-END TEST ==========")

TEST_DB = "data/netsentry_e2e_test.db"

# Remove only the dedicated test database.
Path(TEST_DB).unlink(missing_ok=True)

database = DatabaseManager(TEST_DB)
analyzer = PacketAnalyzer()

print("\n[TEST 1] Creating test packets...")

packets = [
    Ether() / IP(src="192.0.2.10", dst="192.0.2.20") /
    TCP(sport=12345, dport=443, flags="S"),

    Ether() / IP(src="192.0.2.10", dst="8.8.8.8") /
    UDP(sport=53000, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
]

packets = [Ether(raw(packet)) for packet in packets]

print("[PASS] TCP and DNS packets created")


print("\n[TEST 2] Analyzing packets...")

results = []

for packet in packets:
    result = analyzer.analyze(packet)
    assert isinstance(result, dict)
    results.append(result)

assert results[0]["protocol"] == "TCP"
assert results[1]["protocol"] == "DNS"

print("[PASS] TCP packet analyzed")
print("[PASS] DNS packet analyzed")


print("\n[TEST 3] Saving packets to database...")

for result in results:
    database.save_packet(result)

print("[PASS] TCP packet submitted")
print("[PASS] DNS packet submitted")


print("\n[TEST 4] Retrieving database records...")

time.sleep(0.5)

rows = database.get_packets(limit=100)

assert len(rows) >= 2, (
    f"Expected at least 2 records, found {len(rows)}"
)

print(f"[PASS] Retrieved {len(rows)} records")


print("\n[TEST 5] Verifying stored protocols...")

stored_protocols = {
    row["protocol"] for row in rows
}

assert "TCP" in stored_protocols
assert "DNS" in stored_protocols

print("[PASS] TCP record verified")
print("[PASS] DNS record verified")


print("\n========== FINAL RESULTS ==========")
print("Packet creation: PASS")
print("Packet analysis: PASS")
print("Database insertion: PASS")
print("Database retrieval: PASS")
print("Protocol verification: PASS")

print("\nNETSENTRY END-TO-END TEST PASSED")