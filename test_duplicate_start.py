from core.capture_engine import CaptureEngine

print("\n========== DUPLICATE START TEST ==========")

engine = CaptureEngine(
    interface_name="Wi-Fi",
    queue_limit=5000
)

# First start
print("\n[TEST 1] Starting capture...")

first_start = engine.start()

assert first_start is True

first_worker = engine._worker_thread
first_sniffer = engine._sniffer

assert first_worker is not None
assert first_sniffer is not None

print("[PASS] First capture started")

# Second start while already running
print("\n[TEST 2] Attempting duplicate start...")

second_start = engine.start()

assert second_start is False

assert engine._worker_thread is first_worker
assert engine._sniffer is first_sniffer

print("[PASS] Duplicate start rejected")
print("[PASS] No additional worker thread created")
print("[PASS] Existing sniffer preserved")

# Stop capture
print("\n[TEST 3] Stopping capture...")

stopped = engine.stop()

assert stopped is True
assert engine._worker_thread is None
assert engine.get_statistics()["running"] is False

print("[PASS] Capture stopped cleanly")

print("\nDUPLICATE START TEST PASSED")