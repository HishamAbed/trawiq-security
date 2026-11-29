
"""TRAWIQ Security - Live Network Packet Capture."""

from scapy.all import conf, sniff


class LiveCapture:
    """Discover, select, and capture packets from network interfaces."""

    def __init__(self):
        self.interfaces = list(conf.ifaces.values())
        self.packet_count = 0

    @staticmethod
    def _interface_category(name, description):
        """Classify an adapter for a human-friendly dashboard selector."""
        text = f"{name} {description}".lower()
        if any(token in text for token in ("loopback", "npcap loopback")):
            return "loopback"
        if any(token in text for token in ("wi-fi", "wifi", "wireless", "802.11", "wlan")):
            return "wifi"
        if any(token in text for token in ("ethernet", "gigabit", "802.3", "lan", "eth")):
            return "ethernet"
        if any(token in text for token in ("vpn", "wireguard", "tap-", "tun-", "zerotier", "tailscale")):
            return "vpn"
        if "bluetooth" in text:
            return "bluetooth"
        return "other"

    def refresh_interfaces(self):
        """Refresh Scapy's adapter snapshot to include added or removed adapters."""
        self.interfaces = list(conf.ifaces.values())
        return self.interfaces

    def get_interfaces(self):
        """Return all currently discovered interfaces and safe-selection metadata."""
        self.refresh_interfaces()
        default_name = None
        try:
            default_interface, source_ip, _gateway = conf.route.route("0.0.0.0")
            if default_interface is not None and source_ip not in {
                None, "", "0.0.0.0", "127.0.0.1"
            }:
                default_name = getattr(default_interface, "name", None)
        except Exception:
            pass

        results = []
        for index, interface in enumerate(self.interfaces, start=1):
            name = str(getattr(interface, "name", "") or "")
            description = str(getattr(interface, "description", "") or "")
            category = self._interface_category(name, description)
            can_capture = bool(name) and category != "loopback" and "pseudo-interface" not in (
                name + " " + description
            ).lower()
            results.append({
                "number": index,
                "name": name,
                "description": description,
                "ip": getattr(interface, "ip", None),
                "mac": getattr(interface, "mac", None),
                "category": category,
                "default_route": name == default_name,
                "can_capture": can_capture,
            })

        return results

    def get_default_interface(self):
        """Return the active default-route adapter without a hard-coded name."""
        self.refresh_interfaces()
        try:
            route_interface, source_ip, _gateway = conf.route.route("0.0.0.0")
            if route_interface is not None and source_ip not in {
                None, "", "0.0.0.0", "127.0.0.1"
            }:
                route_name = getattr(route_interface, "name", None)
                for interface in self.interfaces:
                    if (
                        route_name and interface.name == route_name
                    ) or interface is route_interface:
                        return interface
        except Exception:
            # Fall back to the best active-looking non-loopback adapter.
            pass

        candidates = []
        for interface in self.interfaces:
            name = str(getattr(interface, "name", "")).lower()
            description = str(getattr(interface, "description", "")).lower()
            ip_address = str(getattr(interface, "ip", "") or "")
            if not ip_address or ip_address.startswith("127."):
                continue
            if any(token in name or token in description for token in (
                "loopback", "npcap loopback", "pseudo-interface"
            )):
                continue
            candidates.append(interface)

        if not candidates:
            raise RuntimeError(
                "No usable network interface was detected. Check that the "
                "network adapter is enabled and Npcap is installed."
            )
        return candidates[0]

    def display_interfaces(self):
        interfaces = self.get_interfaces()

        print("=" * 75)
        print("TRAWIQ SECURITY - NETWORK INTERFACES")
        print("=" * 75)

        for item in interfaces:
            default_tag = " · DEFAULT ROUTE" if item.get("default_route") else ""
            capture_tag = "" if item.get("can_capture") else " · NOT CAPTURE-SELECTABLE"
            print(f"\n[{item['number']}] {item['name']} ({item.get('category', 'other').upper()}){default_tag}{capture_tag}")
            print(f"    Description: {item['description']}")
            print(f"    IPv4: {item['ip'] or 'Not available'}")
            print(f"    MAC: {item['mac'] or 'Not available'}")

        print("\n" + "=" * 75)

    def select_interface(self, number):
        interfaces = self.get_interfaces()

        if not isinstance(number, int):
            raise TypeError("Interface number must be an integer.")

        if number < 1 or number > len(interfaces):
            raise ValueError("Invalid interface number.")

        selected = interfaces[number - 1]

        for interface in self.interfaces:
            if interface.name == selected["name"]:
                return interface

        raise RuntimeError("Selected interface is no longer available.")

    def process_packet(self, packet):
        """Display each captured packet."""

        self.packet_count += 1

        print(
            f"[PACKET {self.packet_count}] "
            f"{packet.summary()}"
        )

    def start_capture(self, interface_number):
        """Start continuous live packet capture."""

        selected = self.select_interface(interface_number)

        self.packet_count = 0

        print("\n" + "=" * 75)
        print("TRAWIQ SECURITY - LIVE PACKET CAPTURE")
        print("=" * 75)
        print("Selected interface:", selected.name)
        print("Description:", selected.description)
        print("Capture status: RUNNING")
        print("Press CTRL+C to stop capture.")
        print("-" * 75)

        try:
            sniff(
                iface=selected,
                prn=self.process_packet,
                store=False,
            )

        except KeyboardInterrupt:
            print("\n\nCapture stopped by user.")

        finally:
            print("Total captured packets:", self.packet_count)
            print("Capture finished.")


def main():
    capture = LiveCapture()

    capture.display_interfaces()

    try:
        choice = int(input("\nSelect interface number: "))
        capture.start_capture(choice)

    except ValueError as error:
        print("Invalid selection:", error)

    except Exception as error:
        print("\nCapture error:", error)
        print(
            "If this is a permission error, "
            "try running PowerShell as Administrator."
        )


if __name__ == "__main__":
    main()
