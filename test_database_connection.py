
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== CONNECTION CLEANUP TEST ==========")

# Test successful operation
with db.get_connection() as connection:
    connection.execute("SELECT 1").fetchone()

try:
    connection.execute("SELECT 1")
    raise AssertionError("Connection was not closed")

except Exception as error:
    if isinstance(error, AssertionError):
        raise
    print("[PASS] Connection closed after success")

# Test failed operation
try:
    with db.get_connection() as connection:
        connection.execute("SELECT 1")
        raise RuntimeError("Simulated failure")

except RuntimeError:
    print("[PASS] Exception handled")

try:
    connection.execute("SELECT 1")
    raise AssertionError("Connection was not closed")

except Exception as error:
    if isinstance(error, AssertionError):
        raise
    print("[PASS] Connection closed after failure")

print("\nCONNECTION CLEANUP TEST PASSED")
