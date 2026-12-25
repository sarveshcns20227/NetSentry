
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== SQL INJECTION TEST ==========")

malicious_inputs = [
    "' OR '1'='1",
    "'; DROP TABLE packets; --",
    "1 OR 1=1",
    "admin'--"
]

try:
    for value in malicious_inputs:
        db.get_filtered_packets(
            protocol="ALL",
            search_text=value,
            limit=10
        )

        print(f"[PASS] Input safely handled: {value}")

    # Verify the table still exists
    columns = db.get_database_columns()

    assert "id" in columns
    assert "protocol" in columns

    print("[PASS] Database table remains intact")
    print("\nSQL INJECTION TEST PASSED")

except Exception as error:
    print("[FAIL]", error)
