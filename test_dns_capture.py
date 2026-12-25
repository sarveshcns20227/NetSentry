
from threading import Thread

from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, raw

from core.capture_engine import CaptureEngine

print("\n========== DNS CAPTURE TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create DNS query
print("\n[TEST 1] Creating DNS query and response...")

query = (
    IP(src="192.0.2.10", dst="8.8.8.8")
    / UDP(sport=53000, dport=53)
    / DNS(
        id=1234,
        qr=0,
        rd=1,
        qd=DNSQR(qname="example.com")
    )
)

response = (
    IP(src="8.8.8.8", dst="192.0.2.10")
    / UDP(sport=53, dport=53000)
    / DNS(
        id=1234,
        qr=1,
        rd=1,
        ra=1,
        qd=DNSQR(qname="example.com"),
        an=DNSRR(
            rrname="example.com",
            type="A",
            ttl=300,
            rdata="93.184.216.34"
        )
    )
)

packets = [query, response]

for packet in packets:
    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] DNS query and response submitted")

# TEST 2: Process packets
print("\n[TEST 2] Processing DNS packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 2

print("[PASS] Both DNS packets processed")

# TEST 3: Verify packet integrity
print("\n[TEST 3] Checking DNS packet integrity...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]

    assert raw(preserved) == raw(original_packets[index])
    assert DNS in preserved
    assert UDP in preserved

print("[PASS] Original DNS packet bytes preserved")

# TEST 4: Verify DNS fields
print("\n[TEST 4] Checking DNS fields...")

request_dns = results[0]["_raw_packet"][DNS]
response_dns = results[1]["_raw_packet"][DNS]

assert request_dns.qr == 0
assert response_dns.qr == 1

assert request_dns.id == 1234
assert response_dns.id == 1234

assert request_dns.qd.qname.decode().rstrip(".") == "example.com"
assert response_dns.qd.qname.decode().rstrip(".") == "example.com"

assert response_dns.an.rdata == "93.184.216.34"

print("[PASS] DNS query verified")
print("[PASS] DNS response verified")
print("[PASS] Transaction ID verified")
print("[PASS] Domain name verified")
print("[PASS] DNS answer verified")

# TEST 5: Verify analyzer output
print("\n[TEST 5] Checking analyzer output...")

for result in results:
    assert isinstance(result, dict)
    assert "_raw_packet" in result

print("[PASS] Analyzer returned valid dictionaries")

# Stop worker
print("\n[TEST 6] Stopping worker...")

engine.raw_queue.put(engine.STOP_SIGNAL)
engine.raw_queue.join()
worker.join(timeout=5)

assert not worker.is_alive()

print("[PASS] Worker stopped cleanly")

# Final verification
stats = engine.get_statistics()

print("\nFinal statistics:")
print(stats)

assert stats["total_packets"] == 2
assert stats["processed_packets"] == 2
assert stats["dropped_packets"] == 0
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

print("\nDNS CAPTURE TEST PASSED")
