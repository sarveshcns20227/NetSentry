import time

from core.capture_engine import CaptureEngine

print("\n========== CAPTURE LIFECYCLE TEST ==========")

engine = CaptureEngine(
    interface_name="Wi-Fi",
    queue_limit=5000
)

# First capture cycle
print("\n[TEST 1] Starting capture...")

started = engine.start()

assert started is True
assert engine.get_statistics()["running"] is True

print("[PASS] Capture started successfully")

# Allow time for packets
print("Capturing for 5 seconds...")
time.sleep(5)

stats = engine.get_statistics()

print("Captured packets:", stats["total_packets"])
print("Processed packets:", stats["processed_packets"])
print("Dropped packets:", stats["dropped_packets"])

# Stop capture
print("\n[TEST 2] Stopping capture...")

stopped = engine.stop()

assert stopped is True
assert engine.get_statistics()["running"] is False

print("[PASS] Capture stopped successfully")

# Verify worker termination
worker = engine._worker_thread

assert worker is None or not worker.is_alive()

print("[PASS] Worker thread terminated")

# Second capture cycle
print("\n[TEST 3] Restarting capture...")

started_again = engine.start()

assert started_again is True

print("[PASS] Capture restarted successfully")

time.sleep(3)

stopped_again = engine.stop()

assert stopped_again is True

print("[PASS] Second capture stopped successfully")

# Final verification
final_stats = engine.get_statistics()

assert final_stats["running"] is False
assert engine._worker_thread is None

print("\nFinal statistics:", final_stats)

print("\nCAPTURE LIFECYCLE TEST PASSED")