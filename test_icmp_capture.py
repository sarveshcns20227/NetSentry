
from threading import Thread

from scapy.all import IP, ICMP, Raw, raw

from core.capture_engine import CaptureEngine

print("\n========== ICMP CAPTURE TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create ICMP packets
print("\n[TEST 1] Creating ICMP Echo Request and Reply...")

request = (
    IP(src="192.0.2.10", dst="192.0.2.20")
    / ICMP(type=8, code=0, id=100, seq=1)
    / Raw(load=b"NetSentry ICMP request")
)

reply = (
    IP(src="192.0.2.20", dst="192.0.2.10")
    / ICMP(type=0, code=0, id=100, seq=1)
    / Raw(load=b"NetSentry ICMP reply")
)

packets = [request, reply]

for packet in packets:
    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] ICMP request and reply submitted")

# TEST 2: Process packets
print("\n[TEST 2] Processing ICMP packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 2

print("[PASS] Both ICMP packets processed")

# TEST 3: Check packet integrity
print("\n[TEST 3] Checking ICMP packet integrity...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]

    assert raw(preserved) == raw(original_packets[index])
    assert IP in preserved
    assert ICMP in preserved

print("[PASS] Original ICMP packet bytes preserved")

# TEST 4: Verify ICMP fields
print("\n[TEST 4] Checking ICMP fields...")

request_packet = results[0]["_raw_packet"]
reply_packet = results[1]["_raw_packet"]

request_icmp = request_packet[ICMP]
reply_icmp = reply_packet[ICMP]

assert request_icmp.type == 8
assert request_icmp.code == 0

assert reply_icmp.type == 0
assert reply_icmp.code == 0

assert request_icmp.id == 100
assert reply_icmp.id == 100

assert request_icmp.seq == 1
assert reply_icmp.seq == 1

assert request_packet[IP].src == "192.0.2.10"
assert reply_packet[IP].src == "192.0.2.20"

print("[PASS] ICMP Echo Request verified")
print("[PASS] ICMP Echo Reply verified")
print("[PASS] ICMP identifier verified")
print("[PASS] ICMP sequence number verified")
print("[PASS] Source IP addresses verified")

# TEST 5: Verify analyzer output
print("\n[TEST 5] Checking analyzer output...")

for result in results:
    assert isinstance(result, dict)
    assert "_raw_packet" in result

print("[PASS] Analyzer returned valid dictionaries")

# TEST 6: Stop worker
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

print("\nICMP CAPTURE TEST PASSED")
