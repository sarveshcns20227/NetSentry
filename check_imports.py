modules = [
    "core.packet_analyzer",
    "core.packet_filter",
    "core.capture_engine",
    "core.database_manager",
    "core.export_manager",
    "core.statistics_manager",
    "core.pcap_manager",
    "security.threat_detector",
    "ui.packet_history",
    "main",
]

print("\n========== NETSENTRY IMPORT TEST ==========")

failed = []

for module in modules:
    try:
        __import__(module)
        print(f"[PASS] {module}")
    except Exception as error:
        failed.append((module, error))
        print(f"[FAIL] {module}: {error}")

print("\n========== SUMMARY ==========")
print("Modules tested:", len(modules))
print("Failed imports:", len(failed))

if failed:
    print("\nIMPORT TEST FAILED")
else:
    print("\nALL MODULE IMPORTS PASSED")