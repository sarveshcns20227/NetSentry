
import sys
from datetime import datetime

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget,
    QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QComboBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame,
    QMessageBox, QLineEdit, QPlainTextEdit,
    QSizePolicy, QFileDialog
)

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPainter, QColor

from core.capture_engine import CaptureEngine
from core.packet_filter import PacketFilter
from core.export_manager import ExportManager
from core.statistics_manager import StatisticsManager
from core.database_manager import DatabaseManager
from core.pcap_manager import PcapManager
from core.packet_analyzer import PacketAnalyzer

from ui.packet_history import PacketHistoryWindow
from security.threat_detector import ThreatDetector


# =====================================
# PROTOCOL CHART
# =====================================

class ProtocolChart(QWidget):

    def __init__(self):
        super().__init__()

        self.counts = {
            "TCP": 0,
            "UDP": 0,
            "DNS": 0,
            "ARP": 0,
            "ICMP": 0,
            "OTHER": 0
        }

        self.setMinimumSize(280, 125)
        self.setMaximumHeight(145)

    def set_counts(self, counts):
        self.counts = dict(counts)
        self.update()

    def paintEvent(self, event):

        painter = QPainter(self)

        painter.setRenderHint(
            QPainter.RenderHint.Antialiasing
        )

        painter.fillRect(
            self.rect(),
            QColor("#111c2e")
        )

        painter.setPen(QColor("#26364f"))

        painter.drawRoundedRect(
            1, 1,
            self.width() - 2,
            self.height() - 2,
            8, 8
        )

        protocols = [
            "TCP", "UDP", "DNS",
            "ARP", "ICMP", "OTHER"
        ]

        max_count = max(
            self.counts.values(),
            default=0
        )

        if max_count == 0:
            max_count = 1

        label_width = 65
        count_width = 45
        bar_start = label_width + 10

        bar_width = max(
            30,
            self.width() - bar_start - count_width - 25
        )

        colors = {
            "TCP": "#38bdf8",
            "UDP": "#22c55e",
            "DNS": "#a78bfa",
            "ARP": "#f59e0b",
            "ICMP": "#f472b6",
            "OTHER": "#94a3b8"
        }

        row_height = 19
        start_y = 7

        for index, protocol in enumerate(protocols):

            y = start_y + index * row_height
            count = self.counts.get(protocol, 0)

            painter.setPen(QColor("#cbd5e1"))

            painter.drawText(
                12, y + 13,
                protocol
            )

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#26364f"))

            painter.drawRoundedRect(
                bar_start,
                y + 3,
                bar_width,
                10,
                5, 5
            )

            filled_width = int(
                (count / max_count) * bar_width
            )

            if filled_width > 0:

                painter.setBrush(
                    QColor(colors[protocol])
                )

                painter.drawRoundedRect(
                    bar_start,
                    y + 3,
                    filled_width,
                    10,
                    5, 5
                )

            painter.setPen(QColor("#e2e8f0"))

            painter.drawText(
                self.width() - count_width,
                y + 13,
                str(count)
            )

        painter.end()


# =====================================
# MAIN DASHBOARD
# =====================================

class NetSentryDashboard(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle(
            "NetSentry | Network Security Monitor"
        )

        self.resize(1450, 1050)
        self.setMinimumSize(1100, 760)

        self.engine = None
        self.history_window = None

        self.max_table_rows = 1000
        self.all_packets = []

        self.packet_filter = PacketFilter()
        self.export_manager = ExportManager()
        self.statistics_manager = StatisticsManager()
        self.database_manager = DatabaseManager()

        # PCAP export and import
        self.pcap_manager = PcapManager()
        self.pcap_analyzer = PacketAnalyzer(
            include_payload=False,
            payload_limit=32
        )

        # Security threat detection
        self.threat_detector = ThreatDetector()

        self.pending_db_packets = []
        self.db_flush_counter = 0
        self.database_error_shown = False

        self.timer = QTimer(self)
        self.timer.timeout.connect(
            self.update_dashboard
        )

        self.create_dashboard()
        self.apply_styles()
        self.update_statistics()

    # =====================================
    # STYLES
    # =====================================

    def apply_styles(self):

        self.setStyleSheet("""
            QMainWindow {
                background-color: #0b1120;
            }

            QWidget {
                color: #e2e8f0;
                font-family: Segoe UI;
                font-size: 9pt;
            }

            QLabel#title {
                color: #38bdf8;
                font-size: 22pt;
                font-weight: bold;
            }

            QLabel#subtitle {
                color: #94a3b8;
            }

            QFrame#statCard {
                background-color: #172235;
                border: 1px solid #26364f;
                border-radius: 9px;
            }

            QLabel#statValue {
                color: #38bdf8;
                font-size: 17pt;
                font-weight: bold;
            }

            QLabel#statLabel {
                color: #94a3b8;
                font-size: 8pt;
            }

            QPushButton {
                background-color: #0284c7;
                color: white;
                border: none;
                border-radius: 6px;
                padding: 8px 13px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #0369a1;
            }

            QPushButton:disabled {
                background-color: #334155;
                color: #94a3b8;
            }

            QComboBox, QLineEdit {
                background-color: #172235;
                border: 1px solid #334155;
                border-radius: 5px;
                padding: 7px;
                min-width: 100px;
            }

            QTableWidget {
                background-color: #111c2e;
                alternate-background-color: #172235;
                gridline-color: #26364f;
                border: 1px solid #26364f;
                border-radius: 8px;
                selection-background-color: #075985;
            }

            QHeaderView::section {
                background-color: #1e293b;
                color: #38bdf8;
                padding: 8px;
                border: none;
                font-weight: bold;
            }

            QPlainTextEdit {
                background-color: #111c2e;
                color: #cbd5e1;
                border: 1px solid #26364f;
                border-radius: 8px;
                padding: 8px;
                font-family: Consolas;
                font-size: 9pt;
            }
        """)

    # =====================================
    # STATISTICS CARD
    # =====================================

    def create_stat_card(self, label, value):

        card = QFrame()
        card.setObjectName("statCard")
        card.setMaximumHeight(78)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 7, 12, 7)
        layout.setSpacing(2)

        value_label = QLabel(value)
        value_label.setObjectName("statValue")

        text_label = QLabel(label)
        text_label.setObjectName("statLabel")

        layout.addWidget(value_label)
        layout.addWidget(text_label)

        return card, value_label

    # =====================================
    # CREATE DASHBOARD
    # =====================================

    def create_dashboard(self):

        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QVBoxLayout(central)

        main_layout.setContentsMargins(15, 10, 15, 10)
        main_layout.setSpacing(7)

        # HEADER

        header = QHBoxLayout()
        title_layout = QVBoxLayout()

        title = QLabel("NETSENTRY")
        title.setObjectName("title")

        subtitle = QLabel(
            "NETWORK SECURITY & PACKET ANALYSIS"
        )

        subtitle.setObjectName("subtitle")

        title_layout.addWidget(title)
        title_layout.addWidget(subtitle)

        header.addLayout(title_layout)
        header.addStretch()

        self.status_label = QLabel("● READY")

        self.status_label.setStyleSheet(
            "color: #22c55e; font-weight: bold;"
        )

        header.addWidget(self.status_label)

        main_layout.addLayout(header)

        # CAPTURE STATISTICS

        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(10)

        self.total_card, self.total_value = (
            self.create_stat_card("TOTAL PACKETS", "0")
        )

        self.dropped_card, self.dropped_value = (
            self.create_stat_card("DROPPED PACKETS", "0")
        )

        self.queue_card, self.queue_value = (
            self.create_stat_card("QUEUED PACKETS", "0")
        )

        stats_layout.addWidget(self.total_card)
        stats_layout.addWidget(self.dropped_card)
        stats_layout.addWidget(self.queue_card)

        main_layout.addLayout(stats_layout)

        # TRAFFIC ANALYTICS

        analytics_heading = QLabel("TRAFFIC ANALYTICS")

        analytics_heading.setStyleSheet(
            "color: #38bdf8; font-size: 11pt; font-weight: bold;"
        )

        main_layout.addWidget(analytics_heading)

        analytics_layout = QHBoxLayout()
        analytics_layout.setSpacing(10)

        self.data_card, self.data_value = (
            self.create_stat_card("TOTAL DATA", "0 KB")
        )

        self.average_card, self.average_value = (
            self.create_stat_card("AVERAGE PACKET SIZE", "0 B")
        )

        self.largest_card, self.largest_value = (
            self.create_stat_card("LARGEST PACKET", "0 B")
        )

        analytics_layout.addWidget(self.data_card)
        analytics_layout.addWidget(self.average_card)
        analytics_layout.addWidget(self.largest_card)

        self.protocol_chart = ProtocolChart()

        chart_frame = QFrame()
        chart_frame.setObjectName("statCard")
        chart_frame.setMaximumHeight(145)

        chart_layout = QVBoxLayout(chart_frame)
        chart_layout.setContentsMargins(5, 5, 5, 5)
        chart_layout.addWidget(self.protocol_chart)

        analytics_layout.addWidget(chart_frame, 2)

        main_layout.addLayout(analytics_layout)

        # CAPTURE CONTROLS

        controls = QHBoxLayout()

        controls.addWidget(QLabel("Network Interface:"))

        self.interface_combo = QComboBox()
        self.interface_combo.addItem("Wi-Fi")

        self.start_button = QPushButton("START CAPTURE")
        self.stop_button = QPushButton("STOP CAPTURE")

        self.stop_button.setEnabled(False)

        self.start_button.clicked.connect(
            self.start_capture
        )

        self.stop_button.clicked.connect(
            self.stop_capture
        )

        controls.addWidget(self.interface_combo)
        controls.addStretch()
        controls.addWidget(self.start_button)
        controls.addWidget(self.stop_button)

        main_layout.addLayout(controls)

        # FILTER CONTROLS

        filter_layout = QHBoxLayout()

        filter_layout.addWidget(QLabel("Protocol:"))

        self.protocol_combo = QComboBox()

        self.protocol_combo.addItems([
            "ALL", "TCP", "UDP",
            "DNS", "ARP", "ICMP", "OTHER"
        ])

        self.protocol_combo.currentTextChanged.connect(
            self.apply_filters
        )

        self.search_input = QLineEdit()

        self.search_input.setPlaceholderText(
            "Search IP address, port or protocol..."
        )

        self.search_input.textChanged.connect(
            self.apply_filters
        )

        self.clear_button = QPushButton("CLEAR TABLE")
        self.clear_button.clicked.connect(
            self.clear_table
        )

        self.export_button = QPushButton("EXPORT CSV")
        self.export_button.clicked.connect(
            self.export_packets
        )

        self.history_button = QPushButton("PACKET HISTORY")
        self.history_button.clicked.connect(
            self.open_packet_history
        )

        self.export_pcap_button = QPushButton("EXPORT PCAP")
        self.export_pcap_button.clicked.connect(
            self.export_pcap_packets
        )

        self.import_pcap_button = QPushButton("IMPORT PCAP")
        self.import_pcap_button.clicked.connect(
            self.import_pcap_file
        )

        filter_layout.addWidget(self.protocol_combo)
        filter_layout.addWidget(self.search_input, 1)
        filter_layout.addWidget(self.clear_button)
        filter_layout.addWidget(self.export_button)
        filter_layout.addWidget(self.export_pcap_button)
        filter_layout.addWidget(self.import_pcap_button)
        filter_layout.addWidget(self.history_button)

        main_layout.addLayout(filter_layout)

        # LIVE PACKET MONITOR

        table_heading = QLabel("LIVE PACKET MONITOR")

        table_heading.setStyleSheet(
            "color: #38bdf8; font-size: 12pt; font-weight: bold;"
        )

        main_layout.addWidget(table_heading)

        self.packet_table = QTableWidget()

        self.packet_table.setMinimumHeight(150)
        self.packet_table.setAlternatingRowColors(True)
        self.packet_table.setWordWrap(False)

        self.packet_table.verticalHeader().setDefaultSectionSize(28)

        self.packet_table.setColumnCount(7)

        self.packet_table.setHorizontalHeaderLabels([
            "TIME", "PROTOCOL", "SOURCE IP",
            "DESTINATION IP", "SOURCE PORT",
            "DESTINATION PORT", "SIZE"
        ])

        self.packet_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        self.packet_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.packet_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.packet_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )

        self.packet_table.itemSelectionChanged.connect(
            self.show_packet_details
        )

        main_layout.addWidget(self.packet_table, 5)

        # SECURITY ALERTS

        alerts_header = QHBoxLayout()

        alerts_heading = QLabel("SECURITY ALERTS")

        alerts_heading.setStyleSheet(
            "color: #f59e0b; font-size: 12pt; font-weight: bold;"
        )

        self.alert_count_label = QLabel("0 ALERTS")

        self.alert_count_label.setStyleSheet(
            "color: #94a3b8; font-weight: bold;"
        )

        self.clear_alerts_button = QPushButton("CLEAR ALERTS")

        self.clear_alerts_button.clicked.connect(
            self.clear_security_alerts
        )

        alerts_header.addWidget(alerts_heading)
        alerts_header.addStretch()
        alerts_header.addWidget(self.alert_count_label)
        alerts_header.addWidget(self.clear_alerts_button)

        main_layout.addLayout(alerts_header)

        self.alert_table = QTableWidget()

        self.alert_table.setColumnCount(5)

        self.alert_table.setHorizontalHeaderLabels([
            "TIME",
            "SEVERITY",
            "ALERT TYPE",
            "SOURCE IP",
            "DESCRIPTION"
        ])

        self.alert_table.setMaximumHeight(145)
        self.alert_table.setMinimumHeight(90)
        self.alert_table.setAlternatingRowColors(True)

        self.alert_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.alert_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.alert_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        main_layout.addWidget(self.alert_table)

        # PACKET DETAILS INSPECTOR

        details_heading = QLabel("PACKET DETAILS INSPECTOR")

        details_heading.setStyleSheet(
            "color: #38bdf8; font-size: 11pt; font-weight: bold;"
        )

        main_layout.addWidget(details_heading)

        self.details_text = QPlainTextEdit()
        self.details_text.setReadOnly(True)

        self.details_text.setPlaceholderText(
            "Select a packet from the table to inspect its details."
        )

        self.details_text.setMinimumHeight(100)

        self.details_text.setMaximumHeight(180)

        self.details_text.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding
        )

        main_layout.addWidget(self.details_text, 2)

        # FOOTER

        footer = QLabel(
            "NetSentry | Authorized Network Monitoring Only"
        )

        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)

        footer.setStyleSheet(
            "color: #64748b; padding: 3px;"
        )

        main_layout.addWidget(footer)

    # =====================================
    # SECURITY ALERT MANAGEMENT
    # =====================================

    def add_security_alert(self, alert):

        row = self.alert_table.rowCount()

        # Keep the visible alert table bounded.
        if row >= 200:
            self.alert_table.removeRow(0)
            row -= 1

        self.alert_table.insertRow(row)

        timestamp = alert.get("timestamp", 0)

        try:
            display_time = datetime.fromtimestamp(
                timestamp
            ).strftime("%H:%M:%S")
        except (TypeError, ValueError, OSError):
            display_time = "Unknown"

        values = [
            display_time,
            alert.get("severity", "LOW"),
            alert.get("alert_type", "UNKNOWN"),
            alert.get("source_ip", "Unknown"),
            alert.get("description", "")
        ]

        severity_colors = {
            "HIGH": "#ef4444",
            "MEDIUM": "#f59e0b",
            "LOW": "#38bdf8"
        }

        for column, value in enumerate(values):

            item = QTableWidgetItem(str(value))

            item.setTextAlignment(
                Qt.AlignmentFlag.AlignCenter
            )

            if column == 1:
                item.setForeground(
                    QColor(
                        severity_colors.get(
                            alert.get("severity", "LOW"),
                            "#e2e8f0"
                        )
                    )
                )

            self.alert_table.setItem(
                row,
                column,
                item
            )

        self.alert_table.scrollToBottom()

        alert_count = len(
            self.threat_detector.get_alerts(limit=500)
        )

        self.alert_count_label.setText(
            f"{alert_count} ALERTS"
        )

    def clear_security_alerts(self):

        self.threat_detector.clear_alerts()
        self.alert_table.setRowCount(0)

        self.alert_count_label.setText("0 ALERTS")

    # =====================================
    # DATABASE SAVING
    # =====================================

    def flush_pending_packets(self):

        if not self.pending_db_packets:
            return True

        try:

            self.database_manager.save_packets(
                self.pending_db_packets
            )

            self.pending_db_packets.clear()
            self.database_error_shown = False

            return True

        except Exception as error:

            self.status_label.setText("● DATABASE ERROR")

            self.status_label.setStyleSheet(
                "color: #ef4444; font-weight: bold;"
            )

            if not self.database_error_shown:

                QMessageBox.warning(
                    self,
                    "Database Error",
                    f"Could not save captured packets:\n\n{error}"
                )

                self.database_error_shown = True

            return False

    # =====================================
    # STATISTICS
    # =====================================

    def update_statistics(self):

        stats = self.statistics_manager.calculate(
            self.all_packets
        )

        if stats["total_bytes"] >= 1024 * 1024:
            data_text = f"{stats['total_mb']:.2f} MB"
        else:
            data_text = f"{stats['total_kb']:.2f} KB"

        self.data_value.setText(data_text)

        self.average_value.setText(
            f"{stats['average_packet_size']:.2f} B"
        )

        self.largest_value.setText(
            f"{stats['largest_packet']} B"
        )

        self.protocol_chart.set_counts(
            stats["protocol_counts"]
        )

    # =====================================
    # START CAPTURE
    # =====================================

    def start_capture(self):

        interface_name = self.interface_combo.currentText()

        try:

            self.engine = CaptureEngine(
                interface_name=interface_name,
                queue_limit=5000,
                include_payload=False
            )

            self.engine.start()

            self.timer.start(200)

            self.start_button.setEnabled(False)
            self.stop_button.setEnabled(True)
            self.interface_combo.setEnabled(False)

            self.status_label.setText("● CAPTURING")

            self.status_label.setStyleSheet(
                "color: #22c55e; font-weight: bold;"
            )

        except Exception as error:

            self.engine = None

            QMessageBox.critical(
                self,
                "Capture Error",
                f"Could not start packet capture:\n\n{error}"
            )

    # =====================================
    # LIVE DASHBOARD UPDATE
    # =====================================

    def update_dashboard(self):

        if self.engine is None:
            return

        packets = self.engine.get_packets(limit=100)

        if packets:
            self.pending_db_packets.extend(packets)

        displayed_packets = False

        self.packet_table.setUpdatesEnabled(False)

        try:

            for packet in packets:

                # Analyze packet for suspicious activity.
                detected_alerts = (
                    self.threat_detector.analyze_packet(packet)
                )

                for alert in detected_alerts:
                    self.add_security_alert(alert)

                self.all_packets.append(packet)

                if len(self.all_packets) > 5000:
                    self.all_packets.pop(0)

                if self.packet_filter.matches(packet):
                    self.add_packet_row(packet)
                    displayed_packets = True

        finally:
            self.packet_table.setUpdatesEnabled(True)

        if displayed_packets:
            self.packet_table.scrollToBottom()

        stats = self.engine.get_statistics()

        self.total_value.setText(
            str(stats["total_packets"])
        )

        self.dropped_value.setText(
            str(stats["dropped_packets"])
        )

        self.queue_value.setText(
            str(stats["queued_packets"])
        )

        self.update_statistics()

        self.db_flush_counter += 1

        if self.db_flush_counter >= 5:
            self.flush_pending_packets()
            self.db_flush_counter = 0

    # =====================================
    # ADD PACKET TO TABLE
    # =====================================

    def add_packet_row(self, packet):

        row = self.packet_table.rowCount()

        if row >= self.max_table_rows:

            self.packet_table.removeRow(0)
            row = self.packet_table.rowCount()

        self.packet_table.insertRow(row)

        timestamp = packet.get("timestamp", "")
        display_time = str(timestamp).split("T")[-1]

        values = [
            display_time,
            packet.get("protocol", "OTHER"),
            packet.get("source_ip", "Unknown"),
            packet.get("destination_ip", "Unknown"),
            str(packet.get("source_port") or "-"),
            str(packet.get("destination_port") or "-"),
            f"{packet.get('packet_size', 0)} B"
        ]

        for column, value in enumerate(values):

            item = QTableWidgetItem(str(value))

            item.setTextAlignment(
                Qt.AlignmentFlag.AlignCenter
            )

            if column == 0:
                item.setData(
                    Qt.ItemDataRole.UserRole,
                    packet
                )

            self.packet_table.setItem(
                row,
                column,
                item
            )

    # =====================================
    # ADVANCED PACKET DETAILS INSPECTOR
    # =====================================

    def show_packet_details(self):

        selected_items = self.packet_table.selectedItems()

        if not selected_items:
            return

        row = selected_items[0].row()

        first_item = self.packet_table.item(row, 0)

        if first_item is None:
            return

        packet = first_item.data(
            Qt.ItemDataRole.UserRole
        )

        if not isinstance(packet, dict):
            return

        def display(value):

            if value is None or value == "":
                return "N/A"

            return str(value)

        details = [
            "========== PACKET INFORMATION ==========",
            f"Timestamp          : {display(packet.get('timestamp'))}",
            f"Protocol           : {display(packet.get('protocol'))}",
            f"Packet Size        : {display(packet.get('packet_size'))} bytes",
            f"Information        : {display(packet.get('info'))}",

            "",
            "========== NETWORK INFORMATION ==========",
            f"IP Version         : {display(packet.get('ip_version'))}",
            f"Source IP          : {display(packet.get('source_ip'))}",
            f"Destination IP     : {display(packet.get('destination_ip'))}",
            f"Source MAC         : {display(packet.get('source_mac'))}",
            f"Destination MAC    : {display(packet.get('destination_mac'))}",

            "",
            "========== TRANSPORT INFORMATION ==========",
            f"Source Port        : {display(packet.get('source_port'))}",
            f"Destination Port   : {display(packet.get('destination_port'))}",

            "",
            "========== TCP INFORMATION ==========",
            f"TCP Flags          : {display(packet.get('tcp_flags'))}",
            f"Flags Description  : {display(packet.get('tcp_flags_description'))}",
            f"Sequence Number    : {display(packet.get('tcp_sequence'))}",
            f"Acknowledgement    : {display(packet.get('tcp_acknowledgement'))}",
            f"Header Length      : {display(packet.get('tcp_header_length'))} bytes",
            f"Window Size        : {display(packet.get('tcp_window'))}",
            f"Checksum           : {display(packet.get('tcp_checksum'))}",
            f"Connection Info    : {display(packet.get('tcp_connection_info'))}",

            "",
            "========== UDP INFORMATION ==========",
            f"UDP Length         : {display(packet.get('udp_length'))}",
            f"UDP Checksum       : {display(packet.get('udp_checksum'))}",

            "",
            "========== ICMP INFORMATION ==========",
            f"ICMP Version       : {display(packet.get('icmp_version'))}",
            f"ICMP Type          : {display(packet.get('icmp_type'))}",
            f"ICMP Code          : {display(packet.get('icmp_code'))}",
            f"ICMP Description   : {display(packet.get('icmp_type_description'))}",

            "",
            "========== DNS INFORMATION ==========",
            f"Transaction ID     : {display(packet.get('dns_transaction_id'))}",
            f"Message Type       : {display(packet.get('dns_message_type'))}",
            f"Domain             : {display(packet.get('dns_domain'))}",
            f"Query Type         : {display(packet.get('dns_query_type'))}",
            f"Response Code      : {display(packet.get('dns_response_code'))}",
            f"Answer Count       : {display(packet.get('dns_answer_count'))}",

            "",
            "========== DNS ANSWERS =========="
        ]

        dns_answers = packet.get("dns_answers", [])

        if isinstance(dns_answers, list) and dns_answers:

            for index, answer in enumerate(
                dns_answers,
                start=1
            ):

                if not isinstance(answer, dict):
                    continue

                details.extend([
                    f"Answer {index}:",
                    f"  Name             : {display(answer.get('name'))}",
                    f"  Type             : {display(answer.get('type'))}",
                    f"  Value            : {display(answer.get('value'))}",
                    f"  TTL              : {display(answer.get('ttl'))}"
                ])

        else:
            details.append("No DNS answers available.")

        resolved_ips = packet.get("dns_resolved_ips", [])

        details.extend([
            "",
            "========== RESOLVED IP ADDRESSES =========="
        ])

        if isinstance(resolved_ips, list) and resolved_ips:

            for address in resolved_ips:
                details.append(
                    f"Resolved IP        : {address}"
                )

        else:
            details.append(
                "No resolved IP addresses available."
            )

        if packet.get("payload_hex"):

            details.extend([
                "",
                "========== PAYLOAD PREVIEW ==========",
                f"HEX                : {packet.get('payload_hex')}",
                f"ASCII              : {packet.get('payload_ascii', '')}"
            ])

        self.details_text.setPlainText(
            "\n".join(details)
        )

    # =====================================
    # FILTERING
    # =====================================

    def apply_filters(self):

        self.packet_filter.set_protocol(
            self.protocol_combo.currentText()
        )

        self.packet_filter.set_search(
            self.search_input.text()
        )

        self.refresh_table()

    def refresh_table(self):

        self.packet_table.setRowCount(0)
        self.details_text.clear()

        for packet in self.all_packets[-self.max_table_rows:]:

            if self.packet_filter.matches(packet):
                self.add_packet_row(packet)

    # =====================================
    # CLEAR TABLE
    # =====================================

    def clear_table(self):

        self.packet_table.setRowCount(0)
        self.all_packets.clear()
        self.details_text.clear()

        self.update_statistics()

    # =====================================
    # CSV EXPORT
    # =====================================

    def export_packets(self):

        if not self.all_packets:

            QMessageBox.warning(
                self,
                "No Packets",
                "There are no packets available to export."
            )

            return

        try:

            output_path = self.export_manager.export_csv(
                self.all_packets
            )

            QMessageBox.information(
                self,
                "Export Successful",
                f"Packets exported successfully!\n\n"
                f"Saved location:\n{output_path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Export Error",
                f"Could not export packets:\n\n{error}"
            )

    # =====================================
    # PCAP EXPORT
    # =====================================

    def export_pcap_packets(self):

        if not self.all_packets:

            QMessageBox.warning(
                self,
                "No Packets",
                "There are no packets available to export."
            )

            return

        try:

            raw_packets = [
                packet.get("_raw_packet")
                for packet in self.all_packets
                if packet.get("_raw_packet") is not None
            ]

            if not raw_packets:

                QMessageBox.warning(
                    self,
                    "No Raw Packets",
                    "Original packet data is unavailable. "
                    "Start a new capture or import a PCAP file first."
                )

                return

            output_path = self.pcap_manager.export_packets(
                raw_packets
            )

            QMessageBox.information(
                self,
                "PCAP Export Successful",
                f"PCAP file exported successfully!\n\n"
                f"Packets: {len(raw_packets)}\n\n"
                f"Saved location:\n{output_path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "PCAP Export Error",
                f"Could not export PCAP file:\n\n{error}"
            )

    # =====================================
    # PCAP IMPORT
    # =====================================

    def import_pcap_file(self):

        if self.engine is not None:

            QMessageBox.warning(
                self,
                "Capture Running",
                "Please stop live capture before importing a PCAP file."
            )

            return

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Import PCAP File",
            "",
            "PCAP Files (*.pcap *.cap);;All Files (*)"
        )

        if not file_path:
            return

        try:

            raw_packets = self.pcap_manager.import_packets(
                file_path,
                max_packets=5000
            )

            if not raw_packets:

                QMessageBox.information(
                    self,
                    "Empty PCAP",
                    "The selected PCAP file contains no packets."
                )

                return

            imported_packets = []

            for raw_packet in raw_packets:

                packet_data = self.pcap_analyzer.analyze(
                    raw_packet
                )

                packet_data["_raw_packet"] = raw_packet.copy()
                imported_packets.append(packet_data)

            self.all_packets.extend(imported_packets)

            if len(self.all_packets) > 5000:
                self.all_packets = self.all_packets[-5000:]

            self.refresh_table()
            self.update_statistics()

            QMessageBox.information(
                self,
                "PCAP Import Successful",
                f"PCAP file imported successfully!\n\n"
                f"Packets imported: {len(imported_packets)}\n\n"
                f"File:\n{file_path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "PCAP Import Error",
                f"Could not import PCAP file:\n\n{error}"
            )

    # =====================================
    # PROCESS REMAINING PACKETS
    # =====================================

    def process_remaining_packets(self, packets):

        if not packets:
            return

        self.pending_db_packets.extend(packets)

        self.packet_table.setUpdatesEnabled(False)

        try:

            for packet in packets:

                detected_alerts = (
                    self.threat_detector.analyze_packet(packet)
                )

                for alert in detected_alerts:
                    self.add_security_alert(alert)

                self.all_packets.append(packet)

                if len(self.all_packets) > 5000:
                    self.all_packets.pop(0)

                if self.packet_filter.matches(packet):
                    self.add_packet_row(packet)

        finally:
            self.packet_table.setUpdatesEnabled(True)

        if self.packet_table.rowCount() > 0:
            self.packet_table.scrollToBottom()

    # =====================================
    # STOP CAPTURE
    # =====================================

    def stop_capture(self):

        self.timer.stop()

        if self.engine is not None:

            engine = self.engine

            try:

                engine.stop()

                while True:

                    remaining_packets = engine.get_packets(
                        limit=1000
                    )

                    if not remaining_packets:
                        break

                    self.process_remaining_packets(
                        remaining_packets
                    )

                self.flush_pending_packets()
                self.update_statistics()

                stats = engine.get_statistics()

                self.total_value.setText(
                    str(stats["total_packets"])
                )

                self.dropped_value.setText(
                    str(stats["dropped_packets"])
                )

                self.queue_value.setText(
                    str(stats["queued_packets"])
                )

            except Exception as error:

                QMessageBox.warning(
                    self,
                    "Capture Stop Warning",
                    f"An error occurred while stopping capture:\n\n{error}"
                )

            finally:
                self.engine = None

        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.interface_combo.setEnabled(True)

        self.status_label.setText("● STOPPED")

        self.status_label.setStyleSheet(
            "color: #f59e0b; font-weight: bold;"
        )

    # =====================================
    # PACKET HISTORY
    # =====================================

    def open_packet_history(self):

        try:

            if self.history_window is None:
                self.history_window = PacketHistoryWindow()

            self.history_window.load_packets()

            self.history_window.show()
            self.history_window.raise_()
            self.history_window.activateWindow()

        except Exception as error:

            QMessageBox.critical(
                self,
                "Packet History Error",
                f"Could not open packet history:\n\n{error}"
            )

    # =====================================
    # CLOSE APPLICATION
    # =====================================

    def closeEvent(self, event):

        self.stop_capture()
        event.accept()


# =====================================
# APPLICATION ENTRY POINT
# =====================================

if __name__ == "__main__":

    app = QApplication(sys.argv)

    window = NetSentryDashboard()

    window.show()

    sys.exit(app.exec())
