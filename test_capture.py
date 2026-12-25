

import time

from core.capture_engine import CaptureEngine


def main():

    engine = CaptureEngine(
        interface_name="Wi-Fi",
        queue_limit=5000,
        include_payload=False
    )

    print("\n" + "=" * 75)
    print("                         NETSENTRY")
    print("                    LIVE PACKET CAPTURE")
    print("=" * 75)

    try:
        print("\nStarting capture on Wi-Fi...")

        engine.start()

        print("Capture started successfully!")
        print("Generating normal network activity...")
        print("Capturing for 30 seconds. Press Ctrl+C to stop.\n")

        start_time = time.time()

        while time.time() - start_time < 30:

            packets = engine.get_packets(limit=50)

            for packet in packets:
                print(
                    f"[{packet['timestamp']}] "
                    f"{packet['protocol']:<7} "
                    f"{packet['source_ip']:<20} -> "
                    f"{packet['destination_ip']:<20} "
                    f"Size: {packet['packet_size']} bytes"
                )

            time.sleep(0.2)

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    except Exception as error:
        print(f"\nCapture error: {error}")

    finally:
        engine.stop()

        stats = engine.get_statistics()

        print("\n" + "=" * 75)
        print("                    CAPTURE STATISTICS")
        print("=" * 75)

        print(f"Total packets captured : {stats['total_packets']}")
        print(f"Dropped packets        : {stats['dropped_packets']}")
        print(f"Packets still queued   : {stats['queued_packets']}")

        print("=" * 75)
        print("NetSentry capture stopped.")


if __name__ == "__main__":
    main()
