
from queue import Queue, Full, Empty
from threading import Lock, Thread

from scapy.all import AsyncSniffer, conf

from core.packet_analyzer import PacketAnalyzer


class CaptureEngine:

    STOP_SIGNAL = object()

    def __init__(
        self,
        interface_name="Wi-Fi",
        queue_limit=5000,
        include_payload=False,
        packet_filter=None
    ):

        self.interface_name = interface_name
        self.packet_filter = packet_filter

        self.analyzer = PacketAnalyzer(
            include_payload=include_payload,
            payload_limit=32
        )

        queue_limit = max(1, int(queue_limit))

        # Original packets waiting for analysis
        self.raw_queue = Queue(maxsize=queue_limit)

        # Analysed packet dictionaries waiting for dashboard
        self.packet_queue = Queue(maxsize=queue_limit)

        self._lock = Lock()
        self._sniffer = None
        self._worker_thread = None

        self.running = False

        self.total_packets = 0
        self.processed_packets = 0
        self.dropped_packets = 0

    # =====================================
    # NETWORK INTERFACE
    # =====================================

    def _get_interface(self):

        interface = conf.ifaces.dev_from_name(
            self.interface_name
        )

        if interface is None:
            raise ValueError(
                f"Interface not found: {self.interface_name}"
            )

        if not interface.ip:
            raise ValueError(
                f"No IPv4 address on: {self.interface_name}"
            )

        return interface

    # =====================================
    # PACKET CAPTURE CALLBACK
    # =====================================

    def _handle_packet(self, packet):

        with self._lock:
            self.total_packets += 1

        try:
            self.raw_queue.put_nowait(packet)

        except Full:
            with self._lock:
                self.dropped_packets += 1

    # =====================================
    # PACKET PROCESSING WORKER
    # =====================================

    def _process_packets(self):

        while True:

            try:
                packet = self.raw_queue.get(timeout=0.2)

            except Empty:
                continue

            if packet is self.STOP_SIGNAL:
                self.raw_queue.task_done()
                break

            try:

                packet_data = self.analyzer.analyze(packet)

                # Keep original Scapy packet for PCAP export.
                # This field is internal and is not displayed.
                packet_data["_raw_packet"] = packet.copy()

                try:

                    self.packet_queue.put_nowait(packet_data)

                    with self._lock:
                        self.processed_packets += 1

                except Full:

                    with self._lock:
                        self.dropped_packets += 1

            except Exception:

                with self._lock:
                    self.dropped_packets += 1

            finally:
                self.raw_queue.task_done()

    # =====================================
    # START CAPTURE
    # =====================================

    def start(self):

        with self._lock:

            if self.running:
                return False

            if (
                self._worker_thread is not None
                and self._worker_thread.is_alive()
            ):
                raise RuntimeError(
                    "Previous packet worker is still running."
                )

        if not self.raw_queue.empty():
            raise RuntimeError(
                "Raw queue is not empty. Restart the application."
            )

        interface = self._get_interface()

        worker = Thread(
            target=self._process_packets,
            name="NetSentry-Packet-Worker",
            daemon=True
        )

        worker.start()

        sniffer = AsyncSniffer(
            iface=interface,
            prn=self._handle_packet,
            store=False,
            filter=self.packet_filter,
            promisc=False
        )

        try:

            sniffer.start()

        except Exception:

            self.raw_queue.put(self.STOP_SIGNAL)
            worker.join()

            raise

        with self._lock:

            self._worker_thread = worker
            self._sniffer = sniffer
            self.running = True

        return True

    # =====================================
    # GET ANALYSED PACKETS
    # =====================================

    def get_packets(self, limit=100):

        packets = []

        limit = max(0, min(int(limit), 1000))

        for _ in range(limit):

            try:

                packets.append(
                    self.packet_queue.get_nowait()
                )

            except Empty:
                break

        return packets

    # =====================================
    # STOP CAPTURE
    # =====================================

    def stop(self):

        with self._lock:

            sniffer = self._sniffer
            worker = self._worker_thread

        if sniffer is None:
            return False

        try:

            if sniffer.running:
                sniffer.stop()

        finally:

            with self._lock:

                self.running = False
                self._sniffer = None

            # Process queued packets before stopping worker.
            if worker is not None and worker.is_alive():

                self.raw_queue.put(self.STOP_SIGNAL)
                worker.join()

            with self._lock:
                self._worker_thread = None

        return True

    # =====================================
    # STATISTICS
    # =====================================

    def get_statistics(self):

        with self._lock:

            return {
                "running": self.running,
                "total_packets": self.total_packets,
                "processed_packets": self.processed_packets,
                "dropped_packets": self.dropped_packets,
                "queued_packets": self.packet_queue.qsize(),
                "raw_queued_packets": self.raw_queue.qsize()
            }
