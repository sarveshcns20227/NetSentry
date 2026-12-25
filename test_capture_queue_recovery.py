from threading import Thread
from scapy.all import IP, TCP

from core.capture_engine import CaptureEngine

print("\n========== CAPTURE QUEUE RECOVERY TEST ==========")

engine = CaptureEngine(queue_limit=5)

# TEST 1: Fill raw queue
print("\n[TEST 1] Filling raw queue...")

for i in range(5):
    packet = (
        IP(src=f"192.0.2.{i + 1}", dst="198.51.100.10")
        / TCP(sport=10000 + i, dport=443)
    )
    engine._handle_packet(packet)

assert engine.raw_queue.qsize() == 5

print("[PASS] Raw queue reached capacity")

# TEST 2: Test overflow
print("\n[TEST 2] Testing queue overflow...")

extra_packet = IP(src="192.0.2.100", dst="198.51.100.10") / TCP()

engine._handle_packet(extra_packet)

stats = engine.get_statistics()

assert stats["total_packets"] == 6
assert stats["dropped_packets"] == 1

print("[PASS] Overflow handled correctly")

# TEST 3: Start worker
print("\n[TEST 3] Processing queued packets...")

worker = Thread(target=engine._process_packets, daemon=True)
worker.start()

engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 5

print("[PASS] All 5 queued packets processed")

# TEST 4: Verify recovery
print("\n[TEST 4] Testing queue recovery...")

new_packet = (
    IP(src="192.0.2.200", dst="198.51.100.10")
    / TCP(sport=20000, dport=443)
)

engine._handle_packet(new_packet)

assert engine.raw_queue.qsize() == 1

engine.raw_queue.join()

new_results = engine.get_packets(limit=100)

assert len(new_results) == 1

print("[PASS] New packet accepted after recovery")
print("[PASS] New packet processed successfully")

# TEST 5: Stop worker
print("\n[TEST 5] Stopping worker...")

engine.raw_queue.put(engine.STOP_SIGNAL)
engine.raw_queue.join()
worker.join(timeout=5)

assert not worker.is_alive()

print("[PASS] Worker stopped cleanly")

# Final verification
stats = engine.get_statistics()

print("\nFinal statistics:")
print(stats)

assert stats["total_packets"] == 7
assert stats["processed_packets"] == 6
assert stats["dropped_packets"] == 1
assert stats["raw_queued_packets"] == 0

print("\nCAPTURE QUEUE RECOVERY TEST PASSED")
