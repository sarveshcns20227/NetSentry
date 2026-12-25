
from threading import Thread

from scapy.all import IP, TCP, Raw, raw

from core.capture_engine import CaptureEngine

print("\n========== TCP CAPTURE TEST ==========")

engine = CaptureEngine(queue_limit=100)

original_packets = []

# TEST 1: Create TCP packets
print("\n[TEST 1] Creating TCP handshake packets...")

syn = (
    IP(src="192.0.2.10", dst="192.0.2.20")
    / TCP(sport=50000, dport=443, flags="S", seq=1000)
)

syn_ack = (
    IP(src="192.0.2.20", dst="192.0.2.10")
    / TCP(sport=443, dport=50000, flags="SA",
          seq=2000, ack=1001)
)

ack = (
    IP(src="192.0.2.10", dst="192.0.2.20")
    / TCP(sport=50000, dport=443, flags="A",
          seq=1001, ack=2001)
)

packets = [syn, syn_ack, ack]

for packet in packets:
    original_packets.append(packet.copy())
    engine._handle_packet(packet)

print("[PASS] TCP handshake packets submitted")

# TEST 2: Process packets
print("\n[TEST 2] Processing TCP packets...")

worker = Thread(
    target=engine._process_packets,
    daemon=True
)

worker.start()
engine.raw_queue.join()

results = engine.get_packets(limit=100)

assert len(results) == 3

print("[PASS] All three TCP packets processed")

# TEST 3: Check packet integrity
print("\n[TEST 3] Checking TCP packet integrity...")

for index, result in enumerate(results):
    preserved = result["_raw_packet"]

    assert raw(preserved) == raw(original_packets[index])
    assert IP in preserved
    assert TCP in preserved

print("[PASS] Original TCP packet bytes preserved")

# TEST 4: Verify TCP fields
print("\n[TEST 4] Checking TCP fields...")

syn_packet = results[0]["_raw_packet"]
syn_ack_packet = results[1]["_raw_packet"]
ack_packet = results[2]["_raw_packet"]

syn_tcp = syn_packet[TCP]
syn_ack_tcp = syn_ack_packet[TCP]
ack_tcp = ack_packet[TCP]

assert syn_tcp.flags == 0x02
assert syn_ack_tcp.flags == 0x12
assert ack_tcp.flags == 0x10

assert syn_tcp.sport == 50000
assert syn_tcp.dport == 443

assert syn_ack_tcp.sport == 443
assert syn_ack_tcp.dport == 50000

assert ack_tcp.sport == 50000
assert ack_tcp.dport == 443

assert syn_tcp.seq == 1000
assert syn_ack_tcp.seq == 2000
assert syn_ack_tcp.ack == 1001
assert ack_tcp.seq == 1001
assert ack_tcp.ack == 2001

print("[PASS] TCP SYN verified")
print("[PASS] TCP SYN-ACK verified")
print("[PASS] TCP ACK verified")
print("[PASS] Source and destination ports verified")
print("[PASS] TCP sequence and acknowledgment numbers verified")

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

assert stats["total_packets"] == 3
assert stats["processed_packets"] == 3
assert stats["dropped_packets"] == 0
assert stats["queued_packets"] == 0
assert stats["raw_queued_packets"] == 0

print("\nTCP CAPTURE TEST PASSED")
