
from threading import Thread
from scapy.all import IP, TCP

from core.capture_engine import CaptureEngine

print("\n========== CONCURRENT CAPTURE TEST ==========")

THREAD_COUNT = 5
PACKETS_PER_THREAD = 100
TOTAL_EXPECTED = THREAD_COUNT * PACKETS_PER_THREAD

engine = CaptureEngine(queue_limit=1000)

# Each thread submits packets simultaneously
def submit_packets(thread_id):
    for i in range(PACKETS_PER_THREAD):
        packet = (
            IP(
                src=f"192.0.2.{thread_id + 1}",
                dst="198.51.100.10"
            )
            / TCP(
                sport=10000 + i,
                dport=443
            )
        )

        engine._handle_packet(packet)


# TEST 1: Start concurrent threads
print("\n[TEST 1] Starting 5 concurrent threads...")

threads = []

for thread_id in range(THREAD_COUNT):
    thread = Thread(
        target=submit_packets,
        args=(thread_id,)
    )
    threads.append(thread)
    thread.start()

for thread in threads:
    thread.join()

print("[PASS] All concurrent threads completed")

# TEST 2: Verify packet submission
print("\n[TEST 2] Checking submitted packets...")

stats = engine.get_statistics()

assert stats["total_packets"] == TOTAL_EXPECTED
assert stats["raw_queued_packets"] == TOTAL_EXPECTED
assert stats["dropped_packets"] == 0

print("[PASS] All 500 packets submitted")
print("[PASS] No raw queue drops")

# TEST 3: Start processing worker
print("\n[TEST 3] Processing concurrent packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()

engine.raw_queue.join()

stats = engine.get_statistics()

assert stats["processed_packets"] == TOTAL_EXPECTED
assert stats["dropped_packets"] == 0

print("[PASS] All 500 packets processed")

# TEST 4: Retrieve processed packets
print("\n[TEST 4] Verifying processed packets...")

results = engine.get_packets(limit=1000)

assert len(results) == TOTAL_EXPECTED
assert all("_raw_packet" in packet for packet in results)

print("[PASS] All 500 results retrieved")
print("[PASS] Original Scapy packets preserved")

# TEST 5: Stop worker
print("\n[TEST 5] Stopping worker...")

engine.raw_queue.put(engine.STOP_SIGNAL)
engine.raw_queue.join()

worker.join(timeout=5)

assert not worker.is_alive()

print("[PASS] Worker stopped cleanly")

# Final statistics
stats = engine.get_statistics()

print("\nFinal statistics:")
print(stats)

assert stats["total_packets"] == TOTAL_EXPECTED
assert stats["processed_packets"] == TOTAL_EXPECTED
assert stats["dropped_packets"] == 0
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

print("\nCONCURRENT CAPTURE TEST PASSED")
