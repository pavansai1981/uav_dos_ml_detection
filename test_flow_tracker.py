from scapy.all import sniff
from flow_tracker import FlowTracker

tracker = FlowTracker()


def callback(packet):

    flow = tracker.update_flow(packet)

    if flow:

        print("--------------------------------")

        print("Source:", flow["src"])
        print("Destination:", flow["dst"])

        print("Forward Packets:", flow["fwd_packets"])
        print("Backward Packets:", flow["bwd_packets"])

        print("Bytes:", flow["bytes"])


print("Capturing 20 packets...\n")

sniff(
    prn=callback,
    count=20,
    store=False
)