import csv

from core.export_manager import ExportManager

print("\n========== CSV SECURITY TEST ==========")

manager = ExportManager()

test_values = [
    "=1+1",
    "+SUM(1,2)",
    "-1+2",
    "@SUM(A1:A2)"
]

try:
    for index, value in enumerate(test_values):

        result = manager.sanitize_csv_value(value)

        print(f"Input:  {value}")
        print(f"Output: {result}")

        if not result.startswith("'"):
            raise AssertionError(
                f"Formula protection failed: {value}"
            )

    print("\n[PASS] Formula injection protection")

    # Test invalid filenames
    invalid_names = [
        "../attack.csv",
        "folder/attack.csv",
        "bad|name.csv",
        "wrong.txt"
    ]

    for filename in invalid_names:
        try:
            manager.validate_filename(filename)
        except ValueError:
            continue
        else:
            raise AssertionError(
                f"Invalid filename accepted: {filename}"
            )

    print("[PASS] Invalid filename rejection")
    print("\nCSV SECURITY TEST PASSED")

except Exception as error:
    print("\n[FAIL]", type(error).__name__, error)