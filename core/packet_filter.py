
class PacketFilter:

    def __init__(self):
        self.protocol = "ALL"
        self.search_text = ""

    def set_protocol(self, protocol):
        self.protocol = protocol.upper()

    def set_search(self, search_text):
        self.search_text = search_text.strip().lower()

    def matches(self, packet):

        # Protocol filtering
        if self.protocol != "ALL":
            if packet.get("protocol", "").upper() != self.protocol:
                return False

        # Search filtering
        if self.search_text:
            searchable_fields = [
                str(packet.get("source_ip", "")),
                str(packet.get("destination_ip", "")),
                str(packet.get("source_port", "")),
                str(packet.get("destination_port", "")),
                str(packet.get("protocol", ""))
            ]

            searchable_text = " ".join(
                searchable_fields
            ).lower()

            if self.search_text not in searchable_text:
                return False

        return True
