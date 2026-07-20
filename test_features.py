from scapy.all import sniff

from flow_tracker import FlowTracker
from feature_extractor import FeatureExtractor

tracker = FlowTracker()


def callback(packet):

    flow = tracker.update_flow(packet)

    if flow:

        features = FeatureExtractor.extract(flow)

        print("\n==============================")
        print("Flow Features")
        print("==============================")

        for key, value in features.items():

            print(f"{key:25} : {value}")


print("Capturing 20 packets...\n")

sniff(
    prn=callback,
    count=20,
    store=False
)