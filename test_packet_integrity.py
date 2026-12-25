
from threading import Thread
from scapy.all import IP, TCP, raw

from core.capture_engine import CaptureEngine

print("\n========== PACKET DATA INTEGRITY TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create identifiable packets
print("\n[TEST 1] Creating 10 test packets...")

for i in range(10):
    packet = (
        IP(
            src=f"192.0.2.{i + 1}",
            dst="198.51.100.10"
        )
        / TCP(
            sport=10000 + i,
            dport=443,
            flags="S"
        )
    )

    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] 10 original packets created")

# TEST 2: Start worker
print("\n[TEST 2] Processing packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 10

print("[PASS] All 10 packets processed")

# TEST 3: Verify original packet bytes
print("\n[TEST 3] Checking packet byte integrity...")

for index, result in enumerate(results):
    original = original_packets[index]
    preserved = result["_raw_packet"]

    assert raw(original) == raw(preserved)

print("[PASS] All original packet bytes preserved")

# TEST 4: Verify IP and TCP fields
print("\n[TEST 4] Checking packet fields...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]

    assert IP in preserved
    assert TCP in preserved

    assert preserved[IP].src == original_packets[index][IP].src
    assert preserved[IP].dst == original_packets[index][IP].dst

    assert preserved[TCP].sport == 10000 + index
    assert preserved[TCP].dport == 443

    assert preserved[TCP].flags == "S"

print("[PASS] IP addresses preserved")
print("[PASS] TCP ports preserved")
print("[PASS] TCP flags preserved")

# TEST 5: Verify analyzed data
print("\n[TEST 5] Checking analyzer output...")

assert all(isinstance(result, dict) for result in results)

assert all(
    "_raw_packet" in result
    for result in results
)

print("[PASS] Analyzer returned valid packet dictionaries")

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

assert stats["total_packets"] == 10
assert stats["processed_packets"] == 10
assert stats["dropped_packets"] == 0
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

print("\nPACKET DATA INTEGRITY TEST PASSED")
