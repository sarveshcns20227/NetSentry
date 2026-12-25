
class StatisticsManager:

    def __init__(self):

        self.supported_protocols = [
            "TCP", "UDP", "DNS", "ARP", "ICMP", "OTHER"
        ]

    def calculate(self, packets):

        protocol_counts = {
            protocol: 0
            for protocol in self.supported_protocols
        }

        total_bytes = 0
        largest_packet = 0

        for packet in packets:

            protocol = packet.get("protocol", "OTHER").upper()

            if protocol not in protocol_counts:
                protocol = "OTHER"

            protocol_counts[protocol] += 1

            packet_size = packet.get("packet_size", 0)

            try:
                packet_size = max(0, int(packet_size))
            except (TypeError, ValueError):
                packet_size = 0

            total_bytes += packet_size

            largest_packet = max(
                largest_packet,
                packet_size
            )

        total_packets = len(packets)

        average_size = (
            total_bytes / total_packets
            if total_packets else 0
        )

        return {
            "total_packets": total_packets,
            "protocol_counts": protocol_counts,
            "total_bytes": total_bytes,
            "total_kb": total_bytes / 1024,
            "total_mb": total_bytes / (1024 * 1024),
            "average_packet_size": average_size,
            "largest_packet": largest_packet
        }
