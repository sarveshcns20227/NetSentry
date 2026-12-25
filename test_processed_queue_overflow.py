from threading import Thread
from scapy.all import IP, TCP

from core.capture_engine import CaptureEngine

print("\n========== PROCESSED QUEUE OVERFLOW TEST ==========")

engine = CaptureEngine(queue_limit=5)

# Fill the processed packet queue
print("\n[TEST 1] Filling processed queue...")

for i in range(5):
    engine.packet_queue.put_nowait({
        "test_packet": i
    })

assert engine.packet_queue.qsize() == 5

print("[PASS] Processed queue reached capacity")

# Add 3 packets to raw queue
print("\n[TEST 2] Adding packets to raw queue...")

for i in range(3):
    packet = (
        IP(src=f"192.0.2.{i + 1}", dst="198.51.100.10")
        / TCP(sport=10000 + i, dport=443)
    )
    engine.raw_queue.put_nowait(packet)

print("[PASS] Three packets added")

# Start actual worker
print("\n[TEST 3] Starting worker...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()

engine.raw_queue.join()

print("[PASS] Worker completed processing")

# Verify overflow handling
print("\n[TEST 4] Checking overflow statistics...")

stats = engine.get_statistics()

assert stats["processed_packets"] == 0
assert stats["dropped_packets"] == 3
assert stats["queued_packets"] == 5
assert stats["raw_queued_packets"] == 0

print("[PASS] All 3 analyzed packets rejected safely")
print("[PASS] Dropped packet count is correct")
print("[PASS] Existing processed packets preserved")

# Clear test queue
while not engine.packet_queue.empty():
    engine.packet_queue.get_nowait()

# Stop worker
print("\n[TEST 5] Stopping worker...")

engine.raw_queue.put(engine.STOP_SIGNAL)
engine.raw_queue.join()
worker.join(timeout=5)

assert not worker.is_alive()

print("[PASS] Worker stopped cleanly")

print("\nFinal statistics:")
print(engine.get_statistics())

print("\nPROCESSED QUEUE OVERFLOW TEST PASSED")