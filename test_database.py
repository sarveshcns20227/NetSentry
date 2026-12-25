from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_validation.db")

print("\n========== DATABASE VALIDATION ==========")

try:
    count = db.get_packet_count()
    print("[PASS] Database connection successful")
    print("Existing validation records:", count)

    packets = db.get_packets(5)
    print("[PASS] Packet retrieval successful")
    print("Records retrieved:", len(packets))

    print("\nDATABASE VALIDATION PASSED")

except Exception as error:
    print("\n[FAIL]", error)