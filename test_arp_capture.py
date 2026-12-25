
from threading import Thread

from scapy.all import Ether, ARP, raw

from core.capture_engine import CaptureEngine

print("\n========== ARP CAPTURE TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create ARP request and reply
print("\n[TEST 1] Creating ARP packets...")

request = (
    Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
    / ARP(
        op=1,
        hwsrc="00:11:22:33:44:55",
        psrc="192.0.2.10",
        hwdst="00:00:00:00:00:00",
        pdst="192.0.2.1"
    )
)

reply = (
    Ether(src="00:aa:bb:cc:dd:ee", dst="00:11:22:33:44:55")
    / ARP(
        op=2,
        hwsrc="00:aa:bb:cc:dd:ee",
        psrc="192.0.2.1",
        hwdst="00:11:22:33:44:55",
        pdst="192.0.2.10"
    )
)

packets = [request, reply]

for packet in packets:
    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] ARP request and reply submitted")

# TEST 2: Process packets
print("\n[TEST 2] Processing ARP packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 2

print("[PASS] Both ARP packets processed")

# TEST 3: Verify ARP packet integrity
print("\n[TEST 3] Checking ARP integrity...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]
    original = original_packets[index]

    assert raw(preserved) == raw(original)
    assert ARP in preserved

print("[PASS] Original ARP packet bytes preserved")

# TEST 4: Verify ARP fields
print("\n[TEST 4] Checking ARP fields...")

assert results[0]["_raw_packet"][ARP].op == 1
assert results[1]["_raw_packet"][ARP].op == 2

assert results[0]["_raw_packet"][ARP].psrc == "192.0.2.10"
assert results[0]["_raw_packet"][ARP].pdst == "192.0.2.1"

assert results[1]["_raw_packet"][ARP].psrc == "192.0.2.1"
assert results[1]["_raw_packet"][ARP].pdst == "192.0.2.10"

print("[PASS] ARP request operation verified")
print("[PASS] ARP reply operation verified")
print("[PASS] Sender and target IPs verified")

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

# Final verification
stats = engine.get_statistics()

print("\nFinal statistics:")
print(stats)

assert stats["total_packets"] == 2
assert stats["processed_packets"] == 2
assert stats["dropped_packets"] == 0
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

print("\nARP CAPTURE TEST PASSED")
