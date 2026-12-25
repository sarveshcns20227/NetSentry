
from scapy.all import conf


def list_network_interfaces():
    print("\n" + "=" * 75)
    print("                         NETSENTRY")
    print("                    NETWORK INTERFACE SCANNER")
    print("=" * 75)

    interfaces = list(conf.ifaces.values())

    for index, interface in enumerate(interfaces, start=1):
        print(f"\n[{index}] {interface.description}")
        print(f"    Name       : {interface.name}")
        print(f"    IP Address : {interface.ip}")
        print(f"    MAC Address: {interface.mac}")
        print(f"    GUID       : {getattr(interface, 'guid', 'N/A')}")

    print("\n" + "=" * 75)
    print(f"Total interfaces detected: {len(interfaces)}")
    print("=" * 75)


if __name__ == "__main__":
    list_network_interfaces()
