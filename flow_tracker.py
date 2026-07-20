import time

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6


class FlowTracker:

    def __init__(self):
        self.flows = {}

    def update_flow(self, packet):

        # =====================================================
        # Detect IPv4 or IPv6
        # =====================================================

        if packet.haslayer(IP):

            ip = packet[IP]

            src = ip.src
            dst = ip.dst
            proto = ip.proto
            ip_version = "IPv4"

        elif packet.haslayer(IPv6):

            ip = packet[IPv6]

            src = ip.src
            dst = ip.dst
            proto = ip.nh          # Next Header field
            ip_version = "IPv6"

        else:

            return None

        # =====================================================
        # TCP / UDP Ports
        # =====================================================

        sport = 0
        dport = 0

        if packet.haslayer(TCP):

            sport = packet[TCP].sport
            dport = packet[TCP].dport

        elif packet.haslayer(UDP):

            sport = packet[UDP].sport
            dport = packet[UDP].dport

        now = time.time()

        # =====================================================
        # Flow Keys
        # =====================================================

        flow_key = (
            src,
            dst,
            sport,
            dport,
            proto
        )

        reverse_key = (
            dst,
            src,
            dport,
            sport,
            proto
        )

        packet_size = len(packet)

        # =====================================================
        # Existing Forward Flow
        # =====================================================

        if flow_key in self.flows:

            flow = self.flows[flow_key]

            flow["last_seen"] = now
            flow["fwd_packets"] += 1
            flow["bytes"] += packet_size

            return flow

        # =====================================================
        # Existing Reverse Flow
        # =====================================================

        elif reverse_key in self.flows:

            flow = self.flows[reverse_key]

            flow["last_seen"] = now
            flow["bwd_packets"] += 1
            flow["bytes"] += packet_size

            return flow

        # =====================================================
        # New Flow
        # =====================================================

        else:

            flow = {

                "ip_version": ip_version,

                "src": src,
                "dst": dst,

                "sport": sport,
                "dport": dport,

                "protocol": proto,

                "start_time": now,
                "last_seen": now,

                "fwd_packets": 1,
                "bwd_packets": 0,

                "bytes": packet_size

            }

            self.flows[flow_key] = flow

            return flow

    # =========================================================

    def get_all_flows(self):

        return self.flows

    # =========================================================

    def clear_finished_flows(self, timeout=60):

        now = time.time()

        remove = []

        for key, flow in self.flows.items():

            if now - flow["last_seen"] > timeout:

                remove.append(key)

        for key in remove:

            del self.flows[key]