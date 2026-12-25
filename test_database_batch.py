
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== DATABASE BATCH TEST ==========")

initial_count = db.get_packet_count()

packets = [
    {
        "protocol": "TCP" if i % 2 == 0 else "UDP",
        "source_ip": f"192.0.2.{i % 250 + 1}",
        "destination_ip": "198.51.100.10",
        "source_port": 10000 + i,
        "destination_port": 443,
        "packet_size": 64 + i,
        "info": f"BATCH_TEST_PACKET_{i}"
    }
    for i in range(100)
]

try:
    # Batch insertion
    inserted = db.save_packets(packets)

    assert inserted == 100
    print(f"[PASS] Batch insertion: {inserted} packets")

    # Verify count
    current_count = db.get_packet_count()
    assert current_count == initial_count + 100

    print("[PASS] Database record count verified")

    # Verify retrieval
    records = db.get_packets(limit=5000)

    batch_records = [
        p for p in records
        if p.get("info", "").startswith("BATCH_TEST_PACKET_")
    ]

    assert len(batch_records) == 100
    print("[PASS] All 100 packets retrieved")

    print("\nDATABASE BATCH TEST PASSED")

except Exception as error:
    print("[FAIL]", error)

finally:
    # Delete only records created by this test
    with db.get_connection() as connection:
        connection.execute(
            "DELETE FROM packets WHERE info LIKE ?",
            ("BATCH_TEST_PACKET_%",)
        )

    final_count = db.get_packet_count()

    print("Initial records:", initial_count)
    print("Final records:", final_count)

    assert final_count == initial_count
    print("[PASS] Temporary records cleaned up")
