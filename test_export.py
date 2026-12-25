from pathlib import Path
import csv

from core.export_manager import ExportManager

print("\n========== CSV EXPORT VALIDATION ==========")

test_packets = [
    {
        "timestamp": "2026-12-24T22:00:00",
        "protocol": "TCP",
        "src_ip": "192.168.0.10",
        "dst_ip": "192.168.0.20",
        "src_port": 12345,
        "dst_port": 443
    },
    {
        "timestamp": "2026-12-24T22:01:00",
        "protocol": "UDP",
        "src_ip": "192.168.0.20",
        "dst_ip": "192.168.0.10",
        "src_port": 53,
        "dst_port": 53000
    }
]

try:
    manager = ExportManager()

    result = manager.export_csv(
        test_packets,
       filename="validation_test_02.csv"
    )

    output_path = Path(result)

    print("[PASS] CSV export completed")
    print("File location:", output_path)

    if not output_path.exists():
        raise FileNotFoundError("Exported CSV file not found")

    with output_path.open(
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        rows = list(csv.DictReader(file))

    print("[PASS] CSV file opened successfully")
    print("Records exported:", len(rows))

    if len(rows) != 2:
        raise ValueError("Expected exactly 2 records")

    print("[PASS] Both test records verified")
    print("\nCSV EXPORT VALIDATION PASSED")

except Exception as error:
    print("\n[FAIL]", type(error).__name__, error)