import sqlite3
import json

from pathlib import Path
from contextlib import contextmanager


class DatabaseManager:

    # =====================================
    # DATABASE CONFIGURATION
    # =====================================

    def __init__(self, database_path="data/netsentry.db"):

        self.database_path = Path(database_path)

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.create_table()

    # =====================================
    # DATABASE CONNECTION
    # =====================================

    @contextmanager
    def get_connection(self):

        connection = sqlite3.connect(
            self.database_path,
            timeout=10
        )

        connection.row_factory = sqlite3.Row

        try:

            yield connection

            connection.commit()

        except Exception:

            connection.rollback()

            raise

        finally:

            connection.close()

    # =====================================
    # ADVANCED COLUMN DEFINITIONS
    # =====================================

    def get_advanced_columns(self):

        return {
            "tcp_flags_description": "TEXT",
            "tcp_sequence": "INTEGER",
            "tcp_acknowledgement": "INTEGER",
            "tcp_header_length": "INTEGER",
            "tcp_window": "INTEGER",
            "tcp_checksum": "INTEGER",
            "tcp_connection_info": "TEXT",

            "udp_length": "INTEGER",
            "udp_checksum": "INTEGER",

            "dns_transaction_id": "INTEGER",
            "dns_message_type": "TEXT",
            "dns_domain": "TEXT",
            "dns_query_type": "TEXT",
            "dns_response_code": "TEXT",
            "dns_answer_count": "INTEGER",
            "dns_answers": "TEXT",
            "dns_resolved_ips": "TEXT",

            "icmp_version": "TEXT",
            "icmp_type_description": "TEXT",

            "payload_hex": "TEXT",
            "payload_ascii": "TEXT"
        }

    # =====================================
    # DATABASE TABLE CREATION
    # =====================================

    def create_table(self):

        query = """
        CREATE TABLE IF NOT EXISTS packets (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT,
            protocol TEXT,

            source_ip TEXT,
            destination_ip TEXT,

            source_mac TEXT,
            destination_mac TEXT,

            ip_version TEXT,

            source_port INTEGER,
            destination_port INTEGER,

            tcp_flags TEXT,

            icmp_type INTEGER,
            icmp_code INTEGER,

            packet_size INTEGER,

            info TEXT
        )
        """

        with self.get_connection() as connection:

            connection.execute(query)

            self.migrate_database(connection)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_protocol
                ON packets(protocol)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_timestamp
                ON packets(timestamp)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_source_ip
                ON packets(source_ip)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_destination_ip
                ON packets(destination_ip)
            """)

    # =====================================
    # NON-DESTRUCTIVE DATABASE MIGRATION
    # =====================================

    def migrate_database(self, connection):

        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(packets)"
            ).fetchall()
        }

        advanced_columns = self.get_advanced_columns()

        added_columns = []

        for column_name, column_type in advanced_columns.items():

            if column_name not in existing_columns:

                query = (
                    f"ALTER TABLE packets "
                    f"ADD COLUMN {column_name} {column_type}"
                )

                connection.execute(query)

                added_columns.append(column_name)

        if added_columns:

            print(
                "NetSentry database migration successful."
            )

            print(
                "Added columns:",
                ", ".join(added_columns)
            )

        else:

            print(
                "NetSentry database is already up to date."
            )

    # =====================================
    # SERIALIZE ADVANCED DATA
    # =====================================

    def prepare_packet_value(self, column, value):

        json_columns = {
            "dns_answers",
            "dns_resolved_ips"
        }

        if column in json_columns:

            if value is None:
                return None

            try:

                return json.dumps(value)

            except (TypeError, ValueError):

                return json.dumps([])

        return value

    # =====================================
    # RESTORE ADVANCED DATA
    # =====================================

    def decode_packet(self, row):

        packet = dict(row)

        json_columns = {
            "dns_answers",
            "dns_resolved_ips"
        }

        for column in json_columns:

            value = packet.get(column)

            if value:

                try:

                    packet[column] = json.loads(value)

                except (TypeError, ValueError):

                    packet[column] = []

            else:

                packet[column] = []

        return packet

    # =====================================
    # PACKET DATABASE COLUMNS
    # =====================================

    def get_packet_columns(self):

        return [
            "timestamp",
            "protocol",
            "source_ip",
            "destination_ip",
            "source_mac",
            "destination_mac",
            "ip_version",
            "source_port",
            "destination_port",
            "tcp_flags",
            "icmp_type",
            "icmp_code",
            "packet_size",
            "info",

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
            "icmp_type_description",

            "payload_hex",
            "payload_ascii"
        ]

    # =====================================
    # PREPARE PACKET VALUES
    # =====================================

    def prepare_packet(self, packet):

        columns = self.get_packet_columns()

        values = []

        for column in columns:

            value = packet.get(column)

            value = self.prepare_packet_value(
                column,
                value
            )

            values.append(value)

        return tuple(values)

    # =====================================
    # SAVE SINGLE PACKET
    # =====================================

    def save_packet(self, packet):

        columns = self.get_packet_columns()

        placeholders = ", ".join(
            ["?"] * len(columns)
        )

        column_names = ", ".join(columns)

        query = (
            f"INSERT INTO packets ({column_names}) "
            f"VALUES ({placeholders})"
        )

        values = self.prepare_packet(packet)

        with self.get_connection() as connection:

            cursor = connection.execute(
                query,
                values
            )

            return cursor.lastrowid

    # =====================================
    # SAVE MULTIPLE PACKETS
    # =====================================

    def save_packets(self, packets):

        if not packets:
            return 0

        columns = self.get_packet_columns()

        placeholders = ", ".join(
            ["?"] * len(columns)
        )

        column_names = ", ".join(columns)

        query = (
            f"INSERT INTO packets ({column_names}) "
            f"VALUES ({placeholders})"
        )

        values = [
            self.prepare_packet(packet)
            for packet in packets
        ]

        with self.get_connection() as connection:

            connection.executemany(
                query,
                values
            )

        return len(values)

    # =====================================
    # GET PACKETS
    # =====================================

    def get_packets(self, limit=100):

        limit = max(
            1,
            min(int(limit), 5000)
        )

        query = """
        SELECT *
        FROM packets
        ORDER BY id DESC
        LIMIT ?
        """

        with self.get_connection() as connection:

            rows = connection.execute(
                query,
                (limit,)
            ).fetchall()

            return [
                self.decode_packet(row)
                for row in rows
            ]

    # =====================================
    # GET FILTERED PACKETS
    # =====================================

    def get_filtered_packets(
        self,
        protocol="ALL",
        search_text="",
        limit=100
    ):

        limit = max(
            1,
            min(int(limit), 5000)
        )

        query = """
        SELECT *
        FROM packets
        WHERE 1=1
        """

        values = []

        if protocol and protocol.upper() != "ALL":

            query += " AND protocol = ?"

            values.append(protocol.upper())

        if search_text:

            search_pattern = (
                f"%{search_text.strip()}%"
            )

            query += """
            AND (
                source_ip LIKE ?
                OR destination_ip LIKE ?
                OR source_mac LIKE ?
                OR destination_mac LIKE ?
                OR protocol LIKE ?
                OR info LIKE ?
                OR CAST(source_port AS TEXT) LIKE ?
                OR CAST(destination_port AS TEXT) LIKE ?
                OR dns_domain LIKE ?
                OR tcp_connection_info LIKE ?
            )
            """

            values.extend(
                [search_pattern] * 10
            )

        query += """
        ORDER BY id DESC
        LIMIT ?
        """

        values.append(limit)

        with self.get_connection() as connection:

            rows = connection.execute(
                query,
                values
            ).fetchall()

            return [
                self.decode_packet(row)
                for row in rows
            ]

    # =====================================
    # TOTAL PACKET COUNT
    # =====================================

    def get_packet_count(self):

        with self.get_connection() as connection:

            result = connection.execute(
                "SELECT COUNT(*) FROM packets"
            ).fetchone()

            return result[0]

    # =====================================
    # DATABASE INFORMATION
    # =====================================

    def get_database_columns(self):

        with self.get_connection() as connection:

            rows = connection.execute(
                "PRAGMA table_info(packets)"
            ).fetchall()

            return [
                row["name"]
                for row in rows
            ]

    # =====================================
    # CLEAR DATABASE
    # =====================================

    def clear_database(self):

        with self.get_connection() as connection:

            connection.execute(
                "DELETE FROM packets"
            )