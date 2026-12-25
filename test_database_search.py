
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== DATABASE SEARCH TEST ==========")

# Insert two temporary records
test_packets = [
    {
        "protocol": "TCP",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "info": "SEARCH_TEST_ALPHA"
    },
    {
        "protocol": "UDP",
        "source_ip": "192.0.2.30",
        "destination_ip": "192.0.2.40",
        "info": "SEARCH_TEST_BETA"
    }
]

packet_ids = []

try:
    for packet in test_packets:
        packet_ids.append(db.save_packet(packet))

    # Search by protocol
    tcp_results = db.get_filtered_packets(
        protocol="TCP",
        limit=100
    )

    assert any(p["id"] == packet_ids[0] for p in tcp_results)
    print("[PASS] TCP protocol filtering")

    # Search by IP address
    ip_results = db.get_filtered_packets(
        protocol="ALL",
        search_text="192.0.2.30",
        limit=100
    )

    assert any(p["id"] == packet_ids[1] for p in ip_results)
    print("[PASS] IP address search")

    # Search by packet information
    text_results = db.get_filtered_packets(
        protocol="ALL",
        search_text="SEARCH_TEST_ALPHA",
        limit=100
    )

    assert any(p["id"] == packet_ids[0] for p in text_results)
    print("[PASS] Packet information search")

    print("\nDATABASE SEARCH TEST PASSED")

except Exception as error:
    print("[FAIL]", error)

finally:
    # Remove only the temporary records created above
    if packet_ids:
        with db.get_connection() as connection:
            connection.executemany(
                "DELETE FROM packets WHERE id = ?",
                [(packet_id,) for packet_id in packet_ids]
            )

    print("Remaining test database records:", db.get_packet_count())
