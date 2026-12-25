from datetime import datetime, timezone

from scapy.all import (
    Ether, IP, IPv6, TCP, UDP, ICMP,
    ARP, DNS, DNSQR, Raw
)

from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    ICMPv6EchoReply,
    ICMPv6DestUnreach,
    ICMPv6PacketTooBig,
    ICMPv6TimeExceeded,
    ICMPv6ParamProblem
)


class PacketAnalyzer:

    def __init__(self, include_payload=False, payload_limit=32):
        self.include_payload = include_payload
        self.payload_limit = max(0, min(int(payload_limit), 128))

    @staticmethod
    def _decode_text(value):
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace").rstrip(".")
        return str(value).rstrip(".")

    @staticmethod
    def _icmpv6_description(packet):
        descriptions = {
            1: "Destination Unreachable",
            2: "Packet Too Big",
            3: "Time Exceeded",
            4: "Parameter Problem",
            128: "Echo Request",
            129: "Echo Reply",
            133: "Router Solicitation",
            134: "Router Advertisement",
            135: "Neighbor Solicitation",
            136: "Neighbor Advertisement",
            137: "Redirect Message"
        }

        layer_types = (
            ICMPv6EchoRequest,
            ICMPv6EchoReply,
            ICMPv6DestUnreach,
            ICMPv6PacketTooBig,
            ICMPv6TimeExceeded,
            ICMPv6ParamProblem
        )

        for layer_type in layer_types:
            if layer_type in packet:
                layer = packet[layer_type]
                icmp_type = getattr(layer, "type", None)
                icmp_code = getattr(layer, "code", None)

                description = descriptions.get(
                    icmp_type,
                    f"Unknown ICMPv6 message (type {icmp_type})"
                )

                return icmp_type, icmp_code, description

        return None, None, "Other ICMPv6 message"

    def analyze(self, packet):

        # Capture timestamp
        try:
            capture_time = datetime.fromtimestamp(
                float(packet.time),
                tz=timezone.utc
            ).astimezone().isoformat(timespec="milliseconds")

        except (AttributeError, TypeError, ValueError, OSError):
            capture_time = datetime.now().astimezone().isoformat(
                timespec="milliseconds"
            )

        # Packet information structure
        result = {
            "timestamp": capture_time,

            "source_ip": "Unknown",
            "destination_ip": "Unknown",

            "source_mac": "Unknown",
            "destination_mac": "Unknown",

            "ip_version": "Unknown",
            "protocol": "OTHER",

            "source_port": None,
            "destination_port": None,

            # TCP fields
            "tcp_flags": "",
            "tcp_flags_description": "",
            "tcp_sequence": None,
            "tcp_acknowledgement": None,
            "tcp_header_length": None,
            "tcp_window": None,
            "tcp_checksum": None,
            "tcp_connection_info": "",

            # UDP fields
            "udp_length": None,
            "udp_checksum": None,

            # DNS fields
            "dns_transaction_id": None,
            "dns_query_type": "",
            "dns_message_type": "",
            "dns_response_code": "",
            "dns_answer_count": 0,
            "dns_domain": "",
            "dns_answers": [],
            "dns_resolved_ips": [],

            # ICMP fields
            "icmp_type": None,
            "icmp_code": None,
            "icmp_type_description": "",
            "icmp_version": None,

            "packet_size": len(packet),
            "info": "",

            # Optional payload preview
            "payload_hex": "",
            "payload_ascii": ""
        }

        try:

            # =====================================
            # ETHERNET ANALYSIS
            # =====================================

            if Ether in packet:
                result["source_mac"] = packet[Ether].src
                result["destination_mac"] = packet[Ether].dst

            # =====================================
            # IP ANALYSIS
            # =====================================

            if IP in packet:
                result["source_ip"] = packet[IP].src
                result["destination_ip"] = packet[IP].dst
                result["ip_version"] = "IPv4"

            elif IPv6 in packet:
                result["source_ip"] = packet[IPv6].src
                result["destination_ip"] = packet[IPv6].dst
                result["ip_version"] = "IPv6"

            # =====================================
            # ARP ANALYSIS
            # =====================================

            if ARP in packet:

                result["protocol"] = "ARP"

                result["source_ip"] = packet[ARP].psrc
                result["destination_ip"] = packet[ARP].pdst

                result["info"] = "ARP request/reply"

            # =====================================
            # TCP ANALYSIS
            # =====================================

            elif TCP in packet:

                tcp = packet[TCP]

                result["protocol"] = "TCP"

                result["source_port"] = tcp.sport
                result["destination_port"] = tcp.dport

                result["tcp_flags"] = str(tcp.flags)

                result["tcp_sequence"] = tcp.seq
                result["tcp_acknowledgement"] = tcp.ack

                result["tcp_header_length"] = (
                    tcp.dataofs * 4
                    if tcp.dataofs is not None else None
                )

                result["tcp_window"] = tcp.window
                result["tcp_checksum"] = tcp.chksum

                flag_descriptions = {
                    "F": "FIN - Connection termination",
                    "S": "SYN - Connection initiation",
                    "R": "RST - Connection reset",
                    "P": "PSH - Push data",
                    "A": "ACK - Acknowledgement",
                    "U": "URG - Urgent data",
                    "E": "ECE - ECN echo",
                    "C": "CWR - Congestion window reduced"
                }

                active_flags = [
                    flag_descriptions[flag]
                    for flag in str(tcp.flags)
                    if flag in flag_descriptions
                ]

                result["tcp_flags_description"] = (
                    ", ".join(active_flags)
                    if active_flags else "No TCP flags"
                )

                if "S" in str(tcp.flags) and "A" in str(tcp.flags):
                    connection_info = "SYN-ACK response"

                elif "S" in str(tcp.flags):
                    connection_info = "Connection initiation (SYN)"

                elif "F" in str(tcp.flags):
                    connection_info = "Connection termination (FIN)"

                elif "R" in str(tcp.flags):
                    connection_info = "Connection reset (RST)"

                elif "A" in str(tcp.flags):
                    connection_info = "Acknowledgement (ACK)"

                else:
                    connection_info = "TCP data transfer"

                result["tcp_connection_info"] = connection_info

                result["info"] = (
                    f"{tcp.sport} -> {tcp.dport} | "
                    f"Flags: {tcp.flags} | {connection_info}"
                )

            # =====================================
            # UDP ANALYSIS
            # =====================================

            elif UDP in packet:

                udp = packet[UDP]

                result["protocol"] = "UDP"

                result["source_port"] = udp.sport
                result["destination_port"] = udp.dport

                result["udp_length"] = udp.len
                result["udp_checksum"] = udp.chksum

                result["info"] = (
                    f"UDP communication: "
                    f"{udp.sport} -> {udp.dport}"
                )

            # =====================================
            # ICMPv6 ANALYSIS
            # =====================================

            elif IPv6 in packet and any(
                layer in packet
                for layer in (
                    ICMPv6EchoRequest,
                    ICMPv6EchoReply,
                    ICMPv6DestUnreach,
                    ICMPv6PacketTooBig,
                    ICMPv6TimeExceeded,
                    ICMPv6ParamProblem
                )
            ):

                icmp_type, icmp_code, description = (
                    self._icmpv6_description(packet)
                )

                result["protocol"] = "ICMP"
                result["icmp_version"] = 6
                result["icmp_type"] = icmp_type
                result["icmp_code"] = icmp_code
                result["icmp_type_description"] = description

                result["info"] = (
                    f"ICMPv6 {description} | "
                    f"Type: {icmp_type} | Code: {icmp_code}"
                )

            # =====================================
            # IPv4 ICMP ANALYSIS
            # =====================================

            elif ICMP in packet:

                icmp = packet[ICMP]

                result["protocol"] = "ICMP"
                result["icmp_version"] = 4

                result["icmp_type"] = icmp.type
                result["icmp_code"] = icmp.code

                icmp_descriptions = {
                    0: "Echo Reply",
                    3: "Destination Unreachable",
                    4: "Source Quench",
                    5: "Redirect",
                    8: "Echo Request",
                    9: "Router Advertisement",
                    10: "Router Solicitation",
                    11: "Time Exceeded",
                    12: "Parameter Problem"
                }

                description = icmp_descriptions.get(
                    icmp.type,
                    "Other ICMP message"
                )

                result["icmp_type_description"] = description

                result["info"] = (
                    f"ICMPv4 {description} | "
                    f"Type: {icmp.type} | Code: {icmp.code}"
                )

            # =====================================
            # DNS ANALYSIS
            # =====================================

            if DNS in packet:

                dns = packet[DNS]

                result["protocol"] = "DNS"

                result["dns_transaction_id"] = dns.id

                result["dns_message_type"] = (
                    "Response" if dns.qr else "Query"
                )

                result["dns_answer_count"] = int(dns.ancount or 0)

                dns_codes = {
                    0: "NOERROR",
                    1: "FORMERR",
                    2: "SERVFAIL",
                    3: "NXDOMAIN",
                    4: "NOTIMP",
                    5: "REFUSED"
                }

                result["dns_response_code"] = dns_codes.get(
                    dns.rcode,
                    f"UNKNOWN ({dns.rcode})"
                )

                answer_types = {
                    1: "A",
                    2: "NS",
                    5: "CNAME",
                    6: "SOA",
                    12: "PTR",
                    15: "MX",
                    16: "TXT",
                    28: "AAAA",
                    33: "SRV"
                }

                answer_records = dns.an

                if answer_records is None:
                    answer_records = []

                elif not isinstance(answer_records, (list, tuple)):
                    answer_records = [answer_records]

                for answer in answer_records[:20]:

                    if not all(
                        hasattr(answer, field)
                        for field in ("type", "rrname", "rdata", "ttl")
                    ):
                        continue

                    record_type = answer_types.get(
                        answer.type,
                        f"TYPE{answer.type}"
                    )

                    record_name = self._decode_text(answer.rrname)

                    record_value = answer.rdata

                    if isinstance(record_value, bytes):
                        record_value = record_value.decode(
                            "utf-8",
                            errors="replace"
                        )
                    else:
                        record_value = str(record_value)

                    result["dns_answers"].append({
                        "name": record_name,
                        "type": record_type,
                        "value": record_value,
                        "ttl": answer.ttl
                    })

                    if record_type in ("A", "AAAA"):
                        result["dns_resolved_ips"].append(record_value)

                if DNSQR in packet:

                    query = packet[DNSQR]

                    domain = self._decode_text(query.qname)

                    query_types = {
                        1: "A",
                        2: "NS",
                        5: "CNAME",
                        6: "SOA",
                        12: "PTR",
                        15: "MX",
                        16: "TXT",
                        28: "AAAA",
                        33: "SRV",
                        255: "ANY"
                    }

                    query_type = query_types.get(
                        query.qtype,
                        f"TYPE{query.qtype}"
                    )

                    result["dns_domain"] = domain
                    result["dns_query_type"] = query_type

                    result["info"] = (
                        f"{domain} | {query_type} | "
                        f"{result['dns_message_type']}"
                    )

                else:

                    result["info"] = (
                        f"DNS {result['dns_message_type']} | "
                        f"Response code: {result['dns_response_code']}"
                    )

                if result["dns_resolved_ips"]:

                    result["info"] += (
                        " | Resolved: "
                        + ", ".join(result["dns_resolved_ips"])
                    )

            # =====================================
            # OPTIONAL PAYLOAD PREVIEW
            # =====================================

            if self.include_payload and Raw in packet:

                raw_data = bytes(packet[Raw].load)

                preview = raw_data[:self.payload_limit]

                result["payload_hex"] = preview.hex(" ")

                result["payload_ascii"] = "".join(
                    chr(byte) if 32 <= byte <= 126 else "."
                    for byte in preview
                )

        except Exception as error:

            result["info"] = (
                f"Analysis error: {type(error).__name__}: {error}"
            )

        return result