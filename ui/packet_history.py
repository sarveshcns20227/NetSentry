
import json

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QLineEdit,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QMessageBox,
    QDialog,
    QPlainTextEdit
)

from PySide6.QtCore import Qt

from core.database_manager import DatabaseManager


class PacketHistoryWindow(QWidget):

    def __init__(self):
        super().__init__()

        self.database = DatabaseManager()
        self.packets = []

        self.setWindowTitle("NetSentry - Packet History")
        self.resize(1250, 700)

        self.setStyleSheet("""
            QWidget {
                background-color: #0b1220;
                color: #e2e8f0;
                font-family: Segoe UI;
                font-size: 10pt;
            }

            QLineEdit, QComboBox {
                background-color: #172338;
                border: 1px solid #334155;
                padding: 9px;
                border-radius: 6px;
                color: white;
            }

            QPushButton {
                background-color: #2563eb;
                color: white;
                padding: 9px 16px;
                border: none;
                border-radius: 6px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #1d4ed8;
            }

            QTableWidget {
                background-color: #111c2e;
                alternate-background-color: #172338;
                gridline-color: #26364f;
                border: 1px solid #26364f;
                selection-background-color: #075985;
            }

            QHeaderView::section {
                background-color: #1e293b;
                color: #38bdf8;
                padding: 9px;
                border: none;
                font-weight: bold;
            }

            QPlainTextEdit {
                background-color: #111c2e;
                color: #e2e8f0;
                border: 1px solid #334155;
                padding: 12px;
                font-family: Consolas;
                font-size: 10pt;
            }
        """)

        self.build_ui()
        self.load_packets()

    # =====================================
    # BUILD USER INTERFACE
    # =====================================

    def build_ui(self):

        layout = QVBoxLayout(self)

        layout.setSpacing(12)
        layout.setContentsMargins(18, 18, 18, 18)

        title = QLabel("PACKET HISTORY")

        title.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
            color: #38bdf8;
        """)

        subtitle = QLabel(
            "Browse previously captured and saved network packets"
        )

        layout.addWidget(title)
        layout.addWidget(subtitle)

        # SEARCH AND FILTER CONTROLS

        controls = QHBoxLayout()

        self.search_input = QLineEdit()

        self.search_input.setPlaceholderText(
            "Search IP, port, MAC address or protocol..."
        )

        self.protocol_filter = QComboBox()

        self.protocol_filter.addItems([
            "ALL",
            "TCP",
            "UDP",
            "DNS",
            "ARP",
            "ICMP",
            "OTHER"
        ])

        self.limit_filter = QComboBox()

        self.limit_filter.addItems([
            "100",
            "500",
            "1000",
            "5000"
        ])

        self.search_button = QPushButton("Search")
        self.refresh_button = QPushButton("Refresh")

        self.search_button.clicked.connect(
            self.load_packets
        )

        self.refresh_button.clicked.connect(
            self.reset_filters
        )

        self.search_input.returnPressed.connect(
            self.load_packets
        )

        self.protocol_filter.currentTextChanged.connect(
            self.load_packets
        )

        self.limit_filter.currentTextChanged.connect(
            self.load_packets
        )

        controls.addWidget(self.search_input, 3)
        controls.addWidget(self.protocol_filter, 1)
        controls.addWidget(self.limit_filter, 1)
        controls.addWidget(self.search_button)
        controls.addWidget(self.refresh_button)

        layout.addLayout(controls)

        # RECORD COUNT

        self.count_label = QLabel("Records: 0")

        self.count_label.setStyleSheet(
            "color: #22c55e; font-weight: bold;"
        )

        layout.addWidget(self.count_label)

        # PACKET TABLE

        self.table = QTableWidget()

        self.columns = [
            "ID",
            "Timestamp",
            "Protocol",
            "Source IP",
            "Destination IP",
            "Source Port",
            "Destination Port",
            "Size",
            "Info"
        ]

        self.table.setColumnCount(len(self.columns))

        self.table.setHorizontalHeaderLabels(
            self.columns
        )

        self.table.setAlternatingRowColors(True)

        self.table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )

        self.table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        self.table.horizontalHeader().setStretchLastSection(
            True
        )

        self.table.verticalHeader().setDefaultSectionSize(28)

        self.table.cellDoubleClicked.connect(
            self.show_packet_details
        )

        layout.addWidget(self.table)

        footer = QLabel(
            "Double-click any packet to view its complete details."
        )

        footer.setStyleSheet("color: #94a3b8;")

        layout.addWidget(footer)

    # =====================================
    # SAFE VALUE FORMATTING
    # =====================================

    @staticmethod
    def display(value):

        if value is None or value == "":
            return "N/A"

        if isinstance(value, (dict, list)):
            return json.dumps(
                value,
                indent=4,
                ensure_ascii=False
            )

        return str(value)

    # =====================================
    # LOAD PACKET HISTORY
    # =====================================

    def load_packets(self):

        try:

            protocol = self.protocol_filter.currentText()
            search_text = self.search_input.text()
            limit = int(self.limit_filter.currentText())

            self.packets = self.database.get_filtered_packets(
                protocol=protocol,
                search_text=search_text,
                limit=limit
            )

            self.table.setRowCount(len(self.packets))

            for row, packet in enumerate(self.packets):

                values = [
                    packet.get("id", ""),
                    packet.get("timestamp", ""),
                    packet.get("protocol", ""),
                    packet.get("source_ip", ""),
                    packet.get("destination_ip", ""),
                    packet.get("source_port", ""),
                    packet.get("destination_port", ""),
                    packet.get("packet_size", ""),
                    packet.get("info", "")
                ]

                for column, value in enumerate(values):

                    item = QTableWidgetItem(
                        str(value) if value is not None else ""
                    )

                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                    )

                    self.table.setItem(
                        row,
                        column,
                        item
                    )

            self.count_label.setText(
                f"Records displayed: {len(self.packets)}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "History Error",
                f"Could not load packet history:\n\n{error}"
            )

    # =====================================
    # RESET FILTERS
    # =====================================

    def reset_filters(self):

        self.search_input.clear()
        self.protocol_filter.setCurrentText("ALL")
        self.limit_filter.setCurrentText("100")

        self.load_packets()

    # =====================================
    # PACKET DETAILS DIALOG
    # =====================================

    def show_packet_details(self, row, column):

        if row < 0 or row >= len(self.packets):
            return

        packet = self.packets[row]

        details = QDialog(self)

        details.setWindowTitle(
            f"NetSentry - Packet #{packet.get('id', 'N/A')}"
        )

        details.resize(750, 750)

        details.setStyleSheet("""
            QDialog {
                background-color: #0b1220;
            }

            QLabel {
                color: #38bdf8;
            }
        """)

        dialog_layout = QVBoxLayout(details)

        heading = QLabel("ADVANCED PACKET INSPECTOR")

        heading.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
            color: #38bdf8;
        """)

        dialog_layout.addWidget(heading)

        text_area = QPlainTextEdit()
        text_area.setReadOnly(True)

        # BUILD DETAILS

        sections = {

            "PACKET INFORMATION": [
                "id",
                "timestamp",
                "protocol",
                "packet_size",
                "info"
            ],

            "NETWORK INFORMATION": [
                "ip_version",
                "source_ip",
                "destination_ip",
                "source_mac",
                "destination_mac"
            ],

            "TRANSPORT INFORMATION": [
                "source_port",
                "destination_port"
            ],

            "TCP INFORMATION": [
                "tcp_flags",
                "tcp_flags_description",
                "tcp_sequence",
                "tcp_acknowledgement",
                "tcp_header_length",
                "tcp_window",
                "tcp_checksum",
                "tcp_connection_info"
            ],

            "UDP INFORMATION": [
                "udp_length",
                "udp_checksum"
            ],

            "DNS INFORMATION": [
                "dns_transaction_id",
                "dns_message_type",
                "dns_domain",
                "dns_query_type",
                "dns_response_code",
                "dns_answer_count"
            ],

            "DNS ANSWERS": [
                "dns_answers"
            ],

            "RESOLVED IP ADDRESSES": [
                "dns_resolved_ips"
            ],

            "ICMP INFORMATION": [
                "icmp_version",
                "icmp_type",
                "icmp_code",
                "icmp_type_description"
            ],

            "PAYLOAD PREVIEW": [
                "payload_hex",
                "payload_ascii"
            ]
        }

        formatted_details = []

        for section, fields in sections.items():

            formatted_details.append(
                "\n========== " + section + " =========="
            )

            for field in fields:

                value = packet.get(field)

                label = field.replace(
                    "_", " "
                ).title()

                if field in ("dns_answers", "dns_resolved_ips"):

                    if not value:
                        formatted_details.append(
                            f"{label}: No data available"
                        )

                    else:
                        formatted_details.append(
                            f"{label}:\n{self.display(value)}"
                        )

                else:

                    formatted_details.append(
                        f"{label}: {self.display(value)}"
                    )

        text_area.setPlainText(
            "\n".join(formatted_details)
        )

        dialog_layout.addWidget(text_area)

        close_button = QPushButton("Close")

        close_button.clicked.connect(
            details.accept
        )

        dialog_layout.addWidget(close_button)

        details.exec()
