from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP

from core.pcap_manager import PcapManager

print("\n========== PCAP VALIDATION ==========")

try:
    manager = PcapManager()

    test_packets = [
        Ether() / IP(
            src="192.168.10.1",
            dst="192.168.10.2"
        ) / TCP(
            sport=12345,
            dport=443,
            flags="S"
        ),

        Ether() / IP(
            src="192.168.10.2",
            dst="192.168.10.1"
        ) / UDP(
            sport=53,
            dport=53000
        )
    ]

    # Export synthetic packets
    result = manager.export_packets(
        test_packets,
        filename="validation_test.pcap"
    )

    print("[PASS] PCAP export completed")
    print("File location:", result)

    # Verify file exists
    if not Path(result).exists():
        raise FileNotFoundError("PCAP file not created")

    print("[PASS] PCAP file exists")

    # Import exported packets
    imported_packets = manager.import_packets(result)

    print("[PASS] PCAP import completed")
    print("Imported packets:", len(imported_packets))

    if len(imported_packets) != 2:
        raise ValueError("Expected exactly 2 packets")

    # Verify packet protocols
    if not imported_packets[0].haslayer(TCP):
        raise ValueError("First packet is not TCP")

    if not imported_packets[1].haslayer(UDP):
        raise ValueError("Second packet is not UDP")

    print("[PASS] TCP packet verified")
    print("[PASS] UDP packet verified")

    # Inspect PCAP metadata
    info = manager.get_file_info(result)

    print("[PASS] PCAP metadata retrieved")
    print("File information:", info)

    print("\nPCAP VALIDATION PASSED")

except Exception as error:
    print("\n[FAIL]", type(error).__name__, error)