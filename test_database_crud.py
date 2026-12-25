
from datetime import datetime
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

packet_id = None
initial_count = db.get_packet_count()

print("\n========== DATABASE CRUD TEST ==========")

try:
    # CREATE
    packet = {
        "timestamp": datetime.now().isoformat(),
        "protocol": "TCP",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 12345,
        "destination_port": 443,
        "packet_size": 64,
        "tcp_flags": "S",
        "info": "NETSENTRY_CRUD_TEST"
    }

    packet_id = db.save_packet(packet)
    print("[PASS] CREATE - Packet inserted")

    # READ
    records = db.get_packets(limit=100)
    record = next(
        (p for p in records if p["id"] == packet_id),
        None
    )

    assert record is not None
    assert record["info"] == "NETSENTRY_CRUD_TEST"
    print("[PASS] READ - Packet retrieved")

    # UPDATE
    with db.get_connection() as connection:
        connection.execute(
            "UPDATE packets SET info = ? WHERE id = ?",
            ("NETSENTRY_UPDATED_TEST", packet_id)
        )

    records = db.get_packets(limit=100)
    record = next(
        (p for p in records if p["id"] == packet_id),
        None
    )

    assert record is not None
    assert record["info"] == "NETSENTRY_UPDATED_TEST"
    print("[PASS] UPDATE - Packet modified")

    # DELETE - only our test record
    with db.get_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM packets WHERE id = ?",
            (packet_id,)
        )

    assert cursor.rowcount == 1
    packet_id = None

    assert db.get_packet_count() == initial_count
    print("[PASS] DELETE - Test packet removed")

    print("\nDATABASE CRUD TEST PASSED")

except Exception as error:
    print("\n[FAIL] DATABASE CRUD TEST:", error)

finally:
    # Safety cleanup: delete only this test record if it remains.
    if packet_id is not None:
        with db.get_connection() as connection:
            connection.execute(
                "DELETE FROM packets WHERE id = ?",
                (packet_id,)
            )

    print("Original test database record count:", initial_count)
    print("Final test database record count:", db.get_packet_count())
