
from collections import defaultdict, deque
from threading import Lock
from time import time


class ThreatDetector:

    def __init__(
        self,
        port_scan_threshold=15,
        syn_threshold=20,
        icmp_threshold=30,
        traffic_threshold=200,
        detection_window=10
    ):
        self.port_scan_threshold = max(1, port_scan_threshold)
        self.syn_threshold = max(1, syn_threshold)
        self.icmp_threshold = max(1, icmp_threshold)
        self.traffic_threshold = max(1, traffic_threshold)
        self.detection_window = max(1, detection_window)

        self.source_ports = defaultdict(deque)
        self.syn_packets = defaultdict(deque)
        self.icmp_packets = defaultdict(deque)
        self.source_traffic = defaultdict(deque)

        self.alert_history = []
        self.max_alerts = 500

        self.lock = Lock()

    def _cleanup(self, packet_queue, current_time):
        cutoff = current_time - self.detection_window

        while packet_queue:
            entry = packet_queue[0]

            # Port scan entries contain (timestamp, port).
            # Other entries contain timestamps only.
            entry_time = (
                entry[0] if isinstance(entry, tuple) else entry
            )

            if entry_time >= cutoff:
                break

            packet_queue.popleft()

    def _create_alert(
        self,
        alert_type,
        severity,
        source_ip,
        description
    ):
        alert = {
            "timestamp": time(),
            "alert_type": alert_type,
            "severity": severity,
            "source_ip": source_ip,
            "description": description
        }

        self.alert_history.append(alert)

        if len(self.alert_history) > self.max_alerts:
            self.alert_history.pop(0)

        return alert

    def _already_alerted(self, alert_type, source_ip, current_time):
        for alert in reversed(self.alert_history):
            if current_time - alert["timestamp"] >= self.detection_window:
                break

            if (
                alert["alert_type"] == alert_type
                and alert["source_ip"] == source_ip
            ):
                return True

        return False

    def analyze_packet(self, packet):

        if not isinstance(packet, dict):
            return []

        source_ip = packet.get("source_ip")

        if not source_ip:
            return []

        source_ip = str(source_ip)
        protocol = str(packet.get("protocol", "")).upper()

        current_time = time()
        alerts = []

        with self.lock:

            # 1. High traffic volume detection
            traffic_queue = self.source_traffic[source_ip]
            traffic_queue.append(current_time)

            while (
                traffic_queue
                and traffic_queue[0] < current_time - 1
            ):
                traffic_queue.popleft()

            if len(traffic_queue) >= self.traffic_threshold:
                if not self._already_alerted(
                    "TRAFFIC SPIKE",
                    source_ip,
                    current_time
                ):
                    alerts.append(
                        self._create_alert(
                            "TRAFFIC SPIKE",
                            "MEDIUM",
                            source_ip,
                            (
                                "High packet volume detected from "
                                "this source within one second."
                            )
                        )
                    )

            # 2. TCP port scan indicator
            if protocol == "TCP":

                destination_port = packet.get("destination_port")

                if destination_port is not None:

                    try:
                        destination_port = int(destination_port)
                    except (TypeError, ValueError):
                        destination_port = None

                    if destination_port is not None and 0 <= destination_port <= 65535:

                        port_queue = self.source_ports[source_ip]

                        port_queue.append(
                            (current_time, destination_port)
                        )

                        self._cleanup(port_queue, current_time)

                        unique_ports = {
                            entry[1] for entry in port_queue
                        }

                        if len(unique_ports) >= self.port_scan_threshold:

                            if not self._already_alerted(
                                "PORT SCAN INDICATOR",
                                source_ip,
                                current_time
                            ):
                                alerts.append(
                                    self._create_alert(
                                        "PORT SCAN INDICATOR",
                                        "HIGH",
                                        source_ip,
                                        (
                                            f"Contacted {len(unique_ports)} "
                                            "different destination ports "
                                            "within the detection window."
                                        )
                                    )
                                )

                # 3. Repeated TCP SYN activity
                tcp_flags = str(
                    packet.get("tcp_flags", "")
                ).upper()

                if "S" in tcp_flags and "A" not in tcp_flags:

                    syn_queue = self.syn_packets[source_ip]
                    syn_queue.append(current_time)

                    self._cleanup(syn_queue, current_time)

                    if len(syn_queue) >= self.syn_threshold:

                        if not self._already_alerted(
                            "REPEATED SYN ACTIVITY",
                            source_ip,
                            current_time
                        ):
                            alerts.append(
                                self._create_alert(
                                    "REPEATED SYN ACTIVITY",
                                    "MEDIUM",
                                    source_ip,
                                    (
                                        f"Detected {len(syn_queue)} "
                                        "TCP SYN packets within "
                                        "the detection window."
                                    )
                                )
                            )

            # 4. High ICMP activity
            if protocol == "ICMP":

                icmp_queue = self.icmp_packets[source_ip]
                icmp_queue.append(current_time)

                self._cleanup(icmp_queue, current_time)

                if len(icmp_queue) >= self.icmp_threshold:

                    if not self._already_alerted(
                        "HIGH ICMP ACTIVITY",
                        source_ip,
                        current_time
                    ):
                        alerts.append(
                            self._create_alert(
                                "HIGH ICMP ACTIVITY",
                                "MEDIUM",
                                source_ip,
                                (
                                    f"Detected {len(icmp_queue)} "
                                    "ICMP packets within "
                                    "the detection window."
                                )
                            )
                        )

            # 5. Suspiciously long DNS domain
            if protocol == "DNS":

                domain = str(
                    packet.get("dns_domain", "")
                ).strip().lower().rstrip(".")

                if domain:

                    labels = domain.split(".")

                    suspicious = (
                        len(domain) > 100
                        or any(len(label) > 50 for label in labels)
                    )

                    if suspicious:

                        alerts.append(
                            self._create_alert(
                                "SUSPICIOUS DNS DOMAIN",
                                "LOW",
                                source_ip,
                                (
                                    "Unusually long DNS domain observed: "
                                    f"{domain[:120]}"
                                )
                            )
                        )

        return alerts

    def get_alerts(self, limit=100):

        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 100

        limit = max(1, min(limit, self.max_alerts))

        with self.lock:
            return list(
                reversed(self.alert_history[-limit:])
            )

    def clear_alerts(self):

        with self.lock:
            self.alert_history.clear()
