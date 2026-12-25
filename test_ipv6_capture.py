
from threading import Thread

from scapy.all import IPv6, TCP, UDP, ICMPv6EchoRequest, raw

from core.capture_engine import CaptureEngine

print("\n========== IPV6 CAPTURE TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create IPv6 packets
print("\n[TEST 1] Creating IPv6 packets...")

packets = [
    IPv6(src="2001:db8::1", dst="2001:db8::2")
    / TCP(sport=12345, dport=443, flags="S"),

    IPv6(src="2001:db8::3", dst="2001:db8::4")
    / UDP(sport=53000, dport=53),

    IPv6(src="2001:db8::5", dst="2001:db8::6")
    / ICMPv6EchoRequest()
]

for packet in packets:
    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] Three IPv6 packets created and submitted")

# TEST 2: Process packets
print("\n[TEST 2] Processing IPv6 packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 3

print("[PASS] All IPv6 packets processed")

# TEST 3: Verify IPv6 preservation
print("\n[TEST 3] Checking IPv6 packet integrity...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]
    original = original_packets[index]

    assert IPv6 in preserved
    assert raw(preserved) == raw(original)

    assert preserved[IPv6].src == original[IPv6].src
    assert preserved[IPv6].dst == original[IPv6].dst

print("[PASS] IPv6 source addresses preserved")
print("[PASS] IPv6 destination addresses preserved")
print("[PASS] Original packet bytes preserved")

# TEST 4: Verify transport protocols
print("\n[TEST 4] Checking transport protocols...")

assert TCP in results[0]["_raw_packet"]
assert UDP in results[1]["_raw_packet"]
assert ICMPv6EchoRequest in results[2]["_raw_packet"]

print("[PASS] IPv6 TCP packet preserved")
print("[PASS] IPv6 UDP packet preserved")
print("[PASS] IPv6 ICMP packet preserved")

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

# Final statistics
stats = engine.get_statistics()

print("\nFinal statistics:")
print(stats)

assert stats["total_packets"] == 3
assert stats["processed_packets"] == 3
assert stats["dropped_packets"] == 0
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

print("\nIPV6 CAPTURE TEST PASSED")
