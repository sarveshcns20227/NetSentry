
import csv
import json
import os
import re
from pathlib import Path
from datetime import datetime


class ExportManager:

    def __init__(self, export_directory="exports"):

        self.export_directory = Path(export_directory).resolve()

        self.export_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.fields = [
            "id",
            "timestamp",
            "protocol",
            "source_ip",
            "destination_ip",
            "source_mac",
            "destination_mac",
            "ip_version",
            "source_port",
            "destination_port",
            "packet_size",
            "info",
            "tcp_flags",
            "tcp_flags_description",
            "tcp_sequence",
            "tcp_acknowledgement",
            "tcp_header_length",
            "tcp_window",
            "tcp_checksum",
            "tcp_connection_info",
            "udp_length",
            "udp_checksum",
            "dns_transaction_id",
            "dns_message_type",
            "dns_domain",
            "dns_query_type",
            "dns_response_code",
            "dns_answer_count",
            "dns_answers",
            "dns_resolved_ips",
            "icmp_version",
            "icmp_type",
            "icmp_code",
            "icmp_type_description",
            "payload_hex",
            "payload_ascii"
        ]

    # =====================================
    # FILENAME VALIDATION
    # =====================================

    @staticmethod
    def validate_filename(filename):

        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("Invalid export filename.")

        if Path(filename).name != filename:
            raise ValueError("Directory paths are not allowed.")

        if not filename.lower().endswith(".csv"):
            raise ValueError("Only CSV files are supported.")

        if filename in (".", ".."):
            raise ValueError("Invalid export filename.")

        if re.search(r'[<>:"/\\|?*\x00-\x1f]', filename):
            raise ValueError("Filename contains invalid characters.")

        if filename.endswith((" ", ".")):
            raise ValueError("Invalid filename ending.")

        if filename.split(".")[0].upper() in {
            "CON", "PRN", "AUX", "NUL",
            *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10))
        }:
            raise ValueError("Reserved Windows filename.")

        return filename

    # =====================================
    # CSV FORMULA PROTECTION
    # =====================================

    @staticmethod
    def sanitize_csv_value(value):

        if isinstance(value, (dict, list)):
            value = json.dumps(
                value,
                ensure_ascii=False
            )

        if value is None:
            return ""

        if isinstance(value, str):
            # Prevent spreadsheet formula injection.
            if value.lstrip().startswith(("=", "+", "-", "@")):
                value = "'" + value

        return value

    # =====================================
    # CSV EXPORT
    # =====================================

    def export_csv(self, packets, filename=None):

        if not isinstance(packets, (list, tuple)):
            raise TypeError("Packets must be a list or tuple.")

        if not packets:
            raise ValueError("No packets available to export.")

        for packet in packets:
            if not isinstance(packet, dict):
                raise TypeError("Each packet must be a dictionary.")

        if filename is None:

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            filename = f"netsentry_capture_{timestamp}.csv"

        filename = self.validate_filename(filename)

        output_path = self.export_directory / filename

        # Exclusive creation prevents accidental overwrites.
        try:
            with output_path.open(
                "x",
                newline="",
                encoding="utf-8-sig"
            ) as csv_file:

                if os.name == "nt":
                    try:
                        os.chmod(output_path, 0o600)
                    except OSError:
                        pass

                writer = csv.DictWriter(
                    csv_file,
                    fieldnames=self.fields,
                    extrasaction="ignore"
                )

                writer.writeheader()

                for packet in packets:

                    row = {}

                    for field in self.fields:

                        value = packet.get(field, "")

                        row[field] = self.sanitize_csv_value(value)

                    writer.writerow(row)

        except FileExistsError:
            raise FileExistsError(
                f"Export already exists: {filename}. "
                "Choose another filename."
            )

        except OSError as error:
            raise RuntimeError(
                f"Could not export CSV file: {error}"
            ) from error

        return output_path
