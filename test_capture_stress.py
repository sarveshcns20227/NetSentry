
from queue import Full
from scapy.all import IP, TCP
from core.capture_engine import CaptureEngine

print("\n========== CAPTURE ENGINE STRESS TEST ==========")

engine = CaptureEngine(queue_limit=10)

# TEST 1: Raw queue capacity
for i in range(15):
    packet = (
        IP(src=f"192.0.2.{i + 1}", dst="198.51.100.10")
        / TCP(sport=10000 + i, dport=443)
    )
    engine._handle_packet(packet)

stats = engine.get_statistics()

assert stats["total_packets"] == 15
assert stats["raw_queued_packets"] == 10
assert stats["dropped_packets"] == 5

print("[PASS] Raw queue capacity")
print("[PASS] Raw queue overflow handling")

# TEST 2: Packet analyzer
for _ in range(10):
    packet = engine.raw_queue.get_nowait()

    try:
        data = engine.analyzer.analyze(packet)
        assert isinstance(data, dict)
    finally:
        engine.raw_queue.task_done()

print("[PASS] Packet analyzer processing")

# TEST 3: Processed queue capacity
accepted = 0
rejected = 0

for i in range(15):
    try:
        engine.packet_queue.put_nowait({
            "protocol": "TCP",
            "info": f"TEST_PACKET_{i}"
        })
        accepted += 1

    except Full:
        rejected += 1

assert accepted == 10
assert rejected == 5
assert engine.packet_queue.qsize() == 10

print("[PASS] Processed queue capacity")
print("[PASS] Processed queue overflow handling")

# TEST 4: Statistics
stats = engine.get_statistics()

assert stats["queued_packets"] == 10
assert stats["raw_queued_packets"] == 0

print("[PASS] Statistics accuracy")

print("\nCAPTURE ENGINE STRESS TEST PASSED")
