
from scapy.all import IP, TCP
from threading import Thread
from core.capture_engine import CaptureEngine

print("\n========== CAPTURE WORKER TEST ==========")

engine = CaptureEngine(queue_limit=100)

# Insert 20 synthetic packets into raw queue
for i in range(20):
    packet = (
        IP(src=f"192.0.2.{i + 1}", dst="198.51.100.10")
        / TCP(sport=10000 + i, dport=443)
    )
    engine.raw_queue.put_nowait(packet)

print("[PASS] 20 packets added to raw queue")

# Start the actual packet-processing worker
worker = Thread(
    target=engine._process_packets,
    name="NetSentry-Test-Worker"
)

worker.start()

# Wait until all packets have been processed
engine.raw_queue.join()

# Stop the worker cleanly
engine.raw_queue.put(engine.STOP_SIGNAL)
engine.raw_queue.join()
worker.join(timeout=5)

assert not worker.is_alive()
print("[PASS] Worker thread stopped")

# Verify processed packets
results = engine.get_packets(limit=100)

print("Processed packets:", len(results))

assert len(results) == 20
assert all("_raw_packet" in p for p in results)

print("[PASS] All 20 packets analyzed")
print("[PASS] Original Scapy packets preserved")

stats = engine.get_statistics()

print("Processed count:", stats["processed_packets"])
print("Dropped count:", stats["dropped_packets"])

assert stats["processed_packets"] == 20
assert stats["dropped_packets"] == 0

print("\nCAPTURE WORKER TEST PASSED")
