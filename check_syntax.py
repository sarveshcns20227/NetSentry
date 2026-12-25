from pathlib import Path

folders = ["core", "security", "ui"]

files = [Path("main.py")]

for folder in folders:
    files.extend(Path(folder).rglob("*.py"))

errors = []
checked = 0

for file in files:

    # Skip old backup files
    name = file.stem.lower()

    if (
        "backup" in name
        or "before_" in name
        or "_old" in name
    ):
        continue

    checked += 1

    try:
        source = file.read_text(encoding="utf-8-sig")
        compile(source, str(file), "exec")

    except Exception as error:
        errors.append((file, error))

print("\n========== NETSENTRY SYNTAX CHECK ==========")
print("Files checked:", checked)
print("Errors found:", len(errors))

for file, error in errors:
    print(f"\nERROR: {file}")
    print(error)

if errors:
    print("\nACTIVE FILE CHECK FAILED")
else:
    print("\nACTIVE FILE CHECK PASSED")