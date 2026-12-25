
from scapy.all import (
    Ether, IP, IPv6, TCP, UDP, DNS,
    DNSQR, DNSRR, ARP, ICMP, Raw, raw
)

from core.packet_analyzer import PacketAnalyzer

print("\n========== ADVANCED PROTOCOL CLASSIFICATION TEST ==========")

analyzer = PacketAnalyzer()

# Ethernet addresses
MAC1 = "00:11:22:33:44:55"
MAC2 = "aa:bb:cc:dd:ee:ff"


def serialize_packet(packet):
    """Build and reparse packet like a real captured packet."""
    return Ether(raw(packet))


# TEST 1: Create serialized packets
print("\n[TEST 1] Creating serialized protocol packets...")

packets = {
    "TCP": serialize_packet(
        Ether(src=MAC1, dst=MAC2) /
        IP(src="192.0.2.1", dst="192.0.2.2") /
        TCP(sport=12345, dport=443, flags="S", seq=1000)
    ),

    "UDP": serialize_packet(
        Ether(src=MAC1, dst=MAC2) /
        IP(src="192.0.2.1", dst="192.0.2.2") /
        UDP(sport=53000, dport=5000) /
        Raw(load=b"NetSentry UDP test")
    ),

    "DNS": serialize_packet(
        Ether(src=MAC1, dst=MAC2) /
        IP(src="192.0.2.1", dst="8.8.8.8") /
        UDP(sport=53000, dport=53) /
        DNS(
            id=0x1234,
            qr=1,
            aa=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(
                rrname="example.com",
                type="A",
                ttl=300,
                rdata="93.184.216.34"
            )
        )
    ),

    "ICMP": serialize_packet(
        Ether(src=MAC1, dst=MAC2) /
        IP(src="192.0.2.1", dst="192.0.2.2") /
        ICMP(type=8, code=0)
    ),

    "ARP": serialize_packet(
        Ether(src=MAC1, dst=MAC2) /
        ARP(
            op=1,
            hwsrc=MAC1,
            psrc="192.0.2.1",
            hwdst=MAC2,
            pdst="192.0.2.2"
        )
    ),

    "IPv6": serialize_packet(
        Ether(src=MAC1, dst=MAC2) /
        IPv6(
            src="2001:db8::1",
            dst="2001:db8::2"
        ) /
        TCP(sport=12345, dport=443, flags="S", seq=2000)
    )
}

print("[PASS] Six serialized packets created")


# TEST 2: Analyze all packets
print("\n[TEST 2] Running PacketAnalyzer...")

results = {}

for name, packet in packets.items():
    result = analyzer.analyze(packet)

    assert isinstance(result, dict)
    results[name] = result

    print(f"[PASS] {name} analyzed")


# TEST 3: Protocol classification
print("\n[TEST 3] Verifying protocol classification...")

expected_protocols = {
    "TCP": "TCP",
    "UDP": "UDP",
    "DNS": "DNS",
    "ICMP": "ICMP",
    "ARP": "ARP",
    "IPv6": "TCP"
}

for name, expected in expected_protocols.items():
    actual = results[name]["protocol"]

    assert actual == expected, (
        f"{name}: Expected {expected}, got {actual}"
    )

    print(f"[PASS] {name} classified as {actual}")


# TEST 4: IP version
print("\n[TEST 4] Checking IP versions...")

assert results["TCP"]["ip_version"] == "IPv4"
assert results["UDP"]["ip_version"] == "IPv4"
assert results["DNS"]["ip_version"] == "IPv4"
assert results["ICMP"]["ip_version"] == "IPv4"
assert results["ARP"]["ip_version"] == "Unknown"
assert results["IPv6"]["ip_version"] == "IPv6"

print("[PASS] IPv4 classifications verified")
print("[PASS] IPv6 classification verified")
print("[PASS] ARP IP version verified")


# TEST 5: TCP metadata
print("\n[TEST 5] Checking TCP metadata...")

tcp = results["TCP"]

assert tcp["source_port"] == 12345
assert tcp["destination_port"] == 443
assert tcp["tcp_flags"] == "S"
assert tcp["tcp_sequence"] == 1000
assert tcp["tcp_header_length"] == 20
assert tcp["tcp_checksum"] is not None

print("[PASS] TCP ports verified")
print("[PASS] TCP flags verified")
print("[PASS] TCP sequence verified")
print("[PASS] TCP header length verified")
print("[PASS] TCP checksum verified")


# TEST 6: UDP metadata
print("\n[TEST 6] Checking UDP metadata...")

udp = results["UDP"]

assert udp["source_port"] == 53000
assert udp["destination_port"] == 5000
assert udp["udp_length"] == len(raw(packets["UDP"][UDP]))
assert udp["udp_checksum"] is not None

print("[PASS] UDP ports verified")
print("[PASS] UDP length verified")
print("[PASS] UDP checksum verified")


# TEST 7: DNS metadata
print("\n[TEST 7] Checking DNS metadata...")

dns = results["DNS"]

assert dns["protocol"] == "DNS"
assert dns["dns_transaction_id"] == 0x1234
assert dns["dns_message_type"] == "Response"
assert dns["dns_domain"] == "example.com"
assert dns["dns_query_type"] == "A"
assert dns["dns_answer_count"] == 1

assert "93.184.216.34" in dns["dns_resolved_ips"]

print("[PASS] DNS transaction ID verified")
print("[PASS] DNS message type verified")
print("[PASS] DNS domain verified")
print("[PASS] DNS query type verified")
print("[PASS] DNS answer count verified")
print("[PASS] DNS resolved IP verified")


# TEST 8: ICMP metadata
print("\n[TEST 8] Checking ICMP metadata...")

icmp = results["ICMP"]

assert icmp["icmp_version"] == 4
assert icmp["icmp_type"] == 8
assert icmp["icmp_code"] == 0
assert icmp["icmp_type_description"] == "Echo Request"

print("[PASS] ICMP version verified")
print("[PASS] ICMP type and code verified")
print("[PASS] ICMP description verified")


# TEST 9: ARP and Ethernet metadata
print("\n[TEST 9] Checking ARP and MAC addresses...")

arp = results["ARP"]

assert arp["source_ip"] == "192.0.2.1"
assert arp["destination_ip"] == "192.0.2.2"
assert arp["source_mac"].lower() == MAC1
assert arp["destination_mac"].lower() == MAC2
assert arp["protocol"] == "ARP"

print("[PASS] ARP source and destination IP verified")
print("[PASS] Ethernet source MAC verified")
print("[PASS] Ethernet destination MAC verified")


# TEST 10: IPv6 metadata
print("\n[TEST 10] Checking IPv6 metadata...")

ipv6 = results["IPv6"]

assert ipv6["ip_version"] == "IPv6"
assert ipv6["source_ip"] == "2001:db8::1"
assert ipv6["destination_ip"] == "2001:db8::2"
assert ipv6["protocol"] == "TCP"

print("[PASS] IPv6 source address verified")
print("[PASS] IPv6 destination address verified")
print("[PASS] IPv6 TCP classification verified")


# TEST 11: Ethernet metadata
print("\n[TEST 11] Checking Ethernet addresses...")

for name, result in results.items():
    assert result["source_mac"].lower() == MAC1
    assert result["destination_mac"].lower() == MAC2

print("[PASS] Ethernet MAC addresses verified for all packets")


# TEST 12: Final output validation
print("\n[TEST 12] Checking analyzer output...")

for name, result in results.items():
    assert isinstance(result["packet_size"], int)
    assert result["packet_size"] > 0
    assert isinstance(result["info"], str)

print("[PASS] Packet sizes verified")
print("[PASS] Information fields verified")

print("\n========== FINAL RESULTS ==========")

for name, result in results.items():
    print(
        f"{name}: Protocol={result['protocol']}, "
        f"IP Version={result['ip_version']}, "
        f"Size={result['packet_size']}"
    )

print("\nADVANCED PROTOCOL CLASSIFICATION TEST PASSED")
