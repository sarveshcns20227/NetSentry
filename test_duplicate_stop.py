from core.capture_engine import CaptureEngine

print("\n========== DUPLICATE STOP TEST ==========")

engine = CaptureEngine(
    interface_name="Wi-Fi",
    queue_limit=5000
)

# Start capture
print("\n[TEST 1] Starting capture...")

assert engine.start() is True

print("[PASS] Capture started")

# First stop
print("\n[TEST 2] First stop...")

assert engine.stop() is True

print("[PASS] First stop successful")

# Second stop
print("\n[TEST 3] Second stop...")

assert engine.stop() is False

print("[PASS] Second stop safely rejected")

# Verify final state
stats = engine.get_statistics()

assert stats["running"] is False
assert engine._worker_thread is None
assert engine._sniffer is None

print("[PASS] Capture state remains consistent")

print("\nDUPLICATE STOP TEST PASSED")