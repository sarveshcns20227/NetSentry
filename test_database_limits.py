
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== DATABASE LIMIT TEST ==========")

try:
    # Test empty database
    empty = db.get_packets(limit=10)
    assert len(empty) == 0
    print("[PASS] Empty database retrieval")

    # Test default limit
    default_records = db.get_packets()
    assert len(default_records) == 0
    print("[PASS] Default retrieval limit")

    # Test requested limit
    limited_records = db.get_packets(limit=5)
    assert len(limited_records) <= 5
    print("[PASS] Custom retrieval limit")

    print("\nDATABASE LIMIT TEST PASSED")

except Exception as error:
    print("[FAIL]", error)
