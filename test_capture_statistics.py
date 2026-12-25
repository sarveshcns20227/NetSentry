
from threading import Thread
from scapy.all import IP, TCP

from core.capture_engine import CaptureEngine

print("\n========== CAPTURE STATISTICS TEST ==========")

engine = CaptureEngine(queue_limit=10)


def stop_worker(worker):
    engine.raw_queue.put(engine.STOP_SIGNAL)
    engine.raw_queue.join()
    worker.join(timeout=5)

    assert not worker.is_alive()


# TEST 1: Process first 5 packets
print("\n[TEST 1] Processing 5 packets...")

for i in range(5):
    packet = (
        IP(src=f"192.0.2.{i + 1}", dst="198.51.100.10")
        / TCP(sport=10000 + i, dport=443)
    )

    engine._handle_packet(packet)

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

stats = engine.get_statistics()

assert stats["total_packets"] == 5
assert stats["processed_packets"] == 5
assert stats["dropped_packets"] == 0

print("[PASS] First 5 packets processed accurately")

# Stop first worker
stop_worker(worker)

# Simulate dashboard retrieving processed packets
retrieved = engine.get_packets(limit=100)

assert len(retrieved) == 5

print("[PASS] First 5 packets retrieved from dashboard queue")

# TEST 2: Fill raw queue and force overflow
print("\n[TEST 2] Testing raw queue overflow...")

for i in range(20):
    packet = (
        IP(src="192.0.2.100", dst="198.51.100.10")
        / TCP(sport=20000 + i, dport=443)
    )

    engine._handle_packet(packet)

stats = engine.get_statistics()

assert stats["total_packets"] == 25
assert stats["raw_queued_packets"] == 10
assert stats["dropped_packets"] == 10

print("[PASS] Raw queue reached capacity")
print("[PASS] Exactly 10 packets dropped")

# TEST 3: Process remaining 10 packets
print("\n[TEST 3] Processing remaining packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

stats = engine.get_statistics()

assert stats["processed_packets"] == 15
assert stats["dropped_packets"] == 10
assert stats["queued_packets"] == 10

print("[PASS] Remaining 10 packets processed")
print("[PASS] Processed count is accurate")
print("[PASS] Dropped count is accurate")

# TEST 4: Retrieve dashboard packets
print("\n[TEST 4] Retrieving processed packets...")

retrieved = engine.get_packets(limit=100)

assert len(retrieved) == 10

print("[PASS] All 10 processed packets retrieved")

# TEST 5: Stop worker
print("\n[TEST 5] Stopping worker...")

stop_worker(worker)

print("[PASS] Worker stopped cleanly")

# Final verification
stats = engine.get_statistics()

print("\nFinal statistics:")
print(stats)

assert stats["total_packets"] == 25
assert stats["processed_packets"] == 15
assert stats["dropped_packets"] == 10
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

assert stats["total_packets"] == (
    stats["processed_packets"] + stats["dropped_packets"]
)

print("\nCAPTURE STATISTICS TEST PASSED")
