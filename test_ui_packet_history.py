
import os
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtWidgets import QApplication

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, raw

from core.packet_analyzer import PacketAnalyzer
from core.database_manager import DatabaseManager

import ui.packet_history as history_module

print("\n========== PACKET HISTORY UI TEST ==========")

TEST_DB = "data/netsentry_history_test.db"

Path(TEST_DB).unlink(missing_ok=True)

app = QApplication.instance() or QApplication([])

database = DatabaseManager(TEST_DB)
analyzer = PacketAnalyzer()

# Prepare isolated test records
packets = [
    Ether() / IP(src="192.0.2.10", dst="192.0.2.20") /
    TCP(sport=12001, dport=443, flags="S"),

    Ether() / IP(src="192.0.2.10", dst="192.0.2.30") /
    UDP(sport=12002, dport=5000),

    Ether() / IP(src="192.0.2.10", dst="8.8.8.8") /
    UDP(sport=12003, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
]

packets = [Ether(raw(packet)) for packet in packets]
results = [analyzer.analyze(packet) for packet in packets]

database.save_packets(results)

# Redirect the history window to the isolated test database.
history_module.DatabaseManager = lambda: database

print("\n[TEST 1] Opening packet history window...")

window = history_module.PacketHistoryWindow()

assert window.table.rowCount() == 3

print("[PASS] Window opened and loaded 3 records")


print("\n[TEST 2] Checking table structure...")

assert window.table.columnCount() == 9
assert len(window.columns) == 9

print("[PASS] All 9 table columns created")


print("\n[TEST 3] Testing TCP protocol filter...")

window.protocol_filter.setCurrentText("TCP")

assert window.table.rowCount() == 1
assert window.packets[0]["protocol"] == "TCP"

print("[PASS] TCP filter updates the table")


print("\n[TEST 4] Testing search functionality...")

window.protocol_filter.setCurrentText("ALL")
window.search_input.setText("192.0.2.10")
window.search_button.click()

assert window.table.rowCount() == 3

print("[PASS] Search results displayed correctly")


print("\n[TEST 5] Testing combined protocol and search filters...")

window.protocol_filter.setCurrentText("UDP")

assert window.table.rowCount() == 1
assert window.packets[0]["protocol"] == "UDP"

print("[PASS] Combined filters work correctly")


print("\n[TEST 6] Testing refresh and reset...")

window.refresh_button.click()

assert window.search_input.text() == ""
assert window.protocol_filter.currentText() == "ALL"
assert window.limit_filter.currentText() == "100"
assert window.table.rowCount() == 3

print("[PASS] Refresh resets filters and reloads records")


print("\n[TEST 7] Testing empty search results...")

window.search_input.setText("no-such-address")
window.search_button.click()

assert window.table.rowCount() == 0
assert "0" in window.count_label.text()

print("[PASS] Empty search results handled correctly")


print("\n[TEST 8] Testing safe display formatting...")

assert window.display(None) == "N/A"
assert window.display("") == "N/A"
assert "example" in window.display({"domain": "example.com"})

print("[PASS] Missing values and JSON formatting handled")


print("\n[TEST 9] Testing invalid packet row handling...")

window.show_packet_details(-1, 0)

print("[PASS] Invalid row handled without opening inspector")


window.close()

print("\n========== FINAL RESULTS ==========")
print("Window initialization: PASS")
print("Table structure: PASS")
print("Protocol filtering: PASS")
print("Search: PASS")
print("Combined filtering: PASS")
print("Refresh/reset: PASS")
print("Empty results: PASS")
print("Display formatting: PASS")
print("Invalid row handling: PASS")

print("\nPACKET HISTORY UI TEST PASSED")
