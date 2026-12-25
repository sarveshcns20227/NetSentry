
from pathlib import Path

from scapy.all import Packet, PcapReader, wrpcap


class PcapManager:

    def __init__(
        self,
        export_directory="exports",
        max_import_size=100 * 1024 * 1024,
        max_import_packets=100000
    ):

        self.export_directory = Path(export_directory).resolve()

        self.export_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.max_import_size = int(max_import_size)
        self.max_import_packets = int(max_import_packets)

        if self.max_import_size <= 0:
            raise ValueError("Maximum import size must be positive.")

        if self.max_import_packets <= 0:
            raise ValueError("Maximum packet count must be positive.")

    # =====================================
    # FILENAME VALIDATION
    # =====================================

    @staticmethod
    def _validate_filename(filename, allowed_extensions):

        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("Invalid filename.")

        path = Path(filename)

        if path.name != filename or filename in (".", ".."):
            raise ValueError("Only a filename is allowed.")

        if path.suffix.lower() not in allowed_extensions:
            raise ValueError("Unsupported file extension.")

        if any(char in filename for char in '<>:"/\\|?*'):
            raise ValueError("Filename contains invalid characters.")

        return filename

    # =====================================
    # EXPORT PCAP
    # =====================================

    def export_packets(self, packets, filename=None):

        if not isinstance(packets, (list, tuple)):
            raise TypeError("Packets must be supplied as a list or tuple.")

        if not packets:
            raise ValueError("No packets available for PCAP export.")

        for packet in packets:
            if not isinstance(packet, Packet):
                raise TypeError(
                    "PCAP export requires original Scapy packet objects."
                )

        if filename is None:
            filename = "netsentry_capture.pcap"

        filename = self._validate_filename(
            filename,
            {".pcap"}
        )

        output_path = self.export_directory / filename

        try:
            wrpcap(str(output_path), packets)

        except Exception as error:
            raise RuntimeError(
                f"Could not export PCAP file: {error}"
            ) from error

        return str(output_path)

    # =====================================
    # IMPORT PCAP
    # =====================================

    def import_packets(self, file_path, max_packets=None):

        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError("Selected PCAP file does not exist.")

        if not path.is_file():
            raise ValueError("Selected path is not a file.")

        if path.is_symlink():
            raise ValueError("Symbolic links are not accepted.")

        if path.suffix.lower() not in {".pcap", ".cap"}:
            raise ValueError("Only .pcap and .cap files are supported.")

        try:
            file_size = path.stat().st_size
        except OSError as error:
            raise RuntimeError("Could not inspect PCAP file.") from error

        if file_size > self.max_import_size:
            raise ValueError("PCAP file exceeds the maximum allowed size.")

        if file_size == 0:
            raise ValueError("PCAP file is empty.")

        if max_packets is None:
            max_packets = self.max_import_packets

        try:
            max_packets = int(max_packets)
        except (TypeError, ValueError):
            raise ValueError("Maximum packet count must be an integer.")

        if max_packets < 1:
            raise ValueError("Maximum packet count must be positive.")

        max_packets = min(max_packets, self.max_import_packets)

        imported_packets = []

        try:
            with PcapReader(str(path)) as reader:

                for packet in reader:

                    imported_packets.append(packet)

                    if len(imported_packets) >= max_packets:
                        break

        except Exception as error:
            raise RuntimeError(
                f"Could not read PCAP file: {error}"
            ) from error

        return imported_packets

    # =====================================
    # FILE INFORMATION
    # =====================================

    def get_file_info(self, file_path):

        path = Path(file_path)

        if not path.exists() or not path.is_file():
            raise FileNotFoundError("PCAP file not found.")

        if path.is_symlink():
            raise ValueError("Symbolic links are not accepted.")

        if path.suffix.lower() not in {".pcap", ".cap"}:
            raise ValueError("Unsupported PCAP file extension.")

        file_size = path.stat().st_size

        return {
            "filename": path.name,
            "size_bytes": file_size,
            "extension": path.suffix.lower()
        }
