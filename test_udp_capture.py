
from threading import Thread

from scapy.all import IP, UDP, Raw, raw

from core.capture_engine import CaptureEngine

print("\n========== UDP CAPTURE TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create UDP packets
print("\n[TEST 1] Creating UDP packets...")

packet1 = (
    IP(src="192.0.2.10", dst="192.0.2.20")
    / UDP(sport=53000, dport=53)
    / Raw(load=b"NetSentry UDP test packet 1")
)

packet2 = (
    IP(src="192.0.2.20", dst="192.0.2.10")
    / UDP(sport=53, dport=53000)
    / Raw(load=b"NetSentry UDP test packet 2")
)

packets = [packet1, packet2]

for packet in packets:
    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] Both UDP packets submitted")

# TEST 2: Process packets
print("\n[TEST 2] Processing UDP packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 2

print("[PASS] Both UDP packets processed")

# TEST 3: Check packet integrity
print("\n[TEST 3] Checking UDP packet integrity...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]

    assert raw(preserved) == raw(original_packets[index])
    assert IP in preserved
    assert UDP in preserved

print("[PASS] Original UDP packet bytes preserved")

# TEST 4: Verify UDP fields

# TEST 4: Verify UDP fields
print("\n[TEST 4] Checking UDP fields...")

# Parse serialized packets to obtain calculated UDP lengths
first_packet = IP(raw(results[0]["_raw_packet"]))
second_packet = IP(raw(results[1]["_raw_packet"]))

first_udp = first_packet[UDP]
second_udp = second_packet[UDP]

assert first_udp.sport == 53000
assert first_udp.dport == 53

assert second_udp.sport == 53
assert second_udp.dport == 53000

assert first_udp.len == len(raw(first_udp))
assert second_udp.len == len(raw(second_udp))

print("[PASS] First UDP source and destination ports verified")
print("[PASS] Second UDP source and destination ports verified")
print("[PASS] UDP lengths verified")


# TEST 5: Verify payload
print("\n[TEST 5] Checking UDP payload...")

first_payload = bytes(first_udp.payload)
second_payload = bytes(second_udp.payload)

assert first_payload == b"NetSentry UDP test packet 1"
assert second_payload == b"NetSentry UDP test packet 2"

print("[PASS] First UDP payload verified")
print("[PASS] Second UDP payload verified")

# TEST 6: Verify analyzer output
print("\n[TEST 6] Checking analyzer output...")

for result in results:
    assert isinstance(result, dict)
    assert "_raw_packet" in result

print("[PASS] Analyzer returned valid dictionaries")

# Stop worker
print("\n[TEST 7] Stopping worker...")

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

print("\nUDP CAPTURE TEST PASSED")
