
import time
from core.database_manager import DatabaseManager

db = DatabaseManager("data/netsentry_crud_test.db")

print("\n========== DATABASE PERFORMANCE TEST ==========")

packets = [
    {
        "timestamp": f"2026-12-24T22:{i // 60:02d}:{i % 60:02d}",
        "protocol": "TCP" if i % 2 == 0 else "UDP",
        "source_ip": f"192.0.2.{i % 250 + 1}",
        "destination_ip": "198.51.100.10",
        "source_port": 10000 + i,
        "destination_port": 443,
        "packet_size": 64 + i % 1400,
        "info": f"PERFORMANCE_TEST_{i}"
    }
    for i in range(1000)
]

start = time.perf_counter()

try:
    inserted = db.save_packets(packets)
    elapsed = time.perf_counter() - start

    assert inserted == 1000

    print("Packets inserted:", inserted)
    print(f"Time taken: {elapsed:.4f} seconds")
    print(f"Throughput: {inserted / elapsed:.2f} packets/second")

    print("\nDATABASE PERFORMANCE TEST PASSED")

finally:
    with db.get_connection() as connection:
        connection.execute(
            "DELETE FROM packets WHERE info LIKE ?",
            ("PERFORMANCE_TEST_%",)
        )

    print("Remaining records:", db.get_packet_count())
