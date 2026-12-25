
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== DATABASE ROLLBACK TEST ==========")

initial_count = db.get_packet_count()

try:
    with db.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO packets (protocol, info)
            VALUES (?, ?)
            """,
            ("TEST", "ROLLBACK_TEST_RECORD")
        )

        raise RuntimeError("Simulated database failure")

except RuntimeError:
    print("[PASS] Simulated database failure caught")

final_count = db.get_packet_count()

if final_count == initial_count:
    print("[PASS] Transaction rollback successful")
else:
    print("[FAIL] Database record count changed")

print("Initial records:", initial_count)
print("Final records:", final_count)

if final_count == initial_count:
    print("\nDATABASE ROLLBACK TEST PASSED")
else:
    print("\nDATABASE ROLLBACK TEST FAILED")
