from scapy.all import sniff
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
import pandas as pd
import os

from predictor import predict_attack
from flow_tracker import FlowTracker
from feature_extractor import FeatureExtractor

# ============================================================
# SETTINGS
# ============================================================

CSV_FILE = "detections.csv"
PACKET_LIMIT = 30

tracker = FlowTracker()
packet_count = 0

# ============================================================
# CREATE CSV FILE
# ============================================================

if not os.path.exists(CSV_FILE):

    df = pd.DataFrame(columns=[
        "Packet No",
        "Source IP",
        "Destination IP",
        "Source Port",
        "Destination Port",
        "Protocol",
        "IP Version",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Prediction"
    ])

    df.to_csv(CSV_FILE, index=False)

# ============================================================
# PROCESS EACH PACKET
# ============================================================

def process_packet(packet):

    global packet_count

    # Accept both IPv4 and IPv6 packets
    if not (packet.haslayer(IP) or packet.haslayer(IPv6)):
        return

    # Update flow information
    flow = tracker.update_flow(packet)

    if flow is None:
        return

    # Extract the 5 ML features
    features = FeatureExtractor.extract(flow)

    # Predict attack
    prediction = predict_attack(features)

    packet_count += 1

    print("=" * 60)
    print(f"Packet #{packet_count}")
    print("=" * 60)

    print(f"IP Version            : {flow['ip_version']}")
    print(f"Source IP             : {flow['src']}")
    print(f"Destination IP        : {flow['dst']}")
    print(f"Source Port           : {flow['sport']}")
    print(f"Destination Port      : {flow['dport']}")
    print(f"Protocol              : {flow['protocol']}")
    print()

    print("Extracted Features")
    print("-" * 30)

    print(f"Flow Duration         : {features['Flow Duration']:.2f}")
    print(f"Total Fwd Packets     : {features['Total Fwd Packets']}")
    print(f"Total Backward Packets: {features['Total Backward Packets']}")
    print(f"Flow Bytes/s          : {features['Flow Bytes/s']:.2f}")
    print(f"Flow Packets/s        : {features['Flow Packets/s']:.2f}")

    print()
    print(f"Prediction            : {prediction}")
    print()

    # Save result
    row = pd.DataFrame([{

        "Packet No": packet_count,

        "Source IP": flow["src"],
        "Destination IP": flow["dst"],

        "Source Port": flow["sport"],
        "Destination Port": flow["dport"],

        "Protocol": flow["protocol"],
        "IP Version": flow["ip_version"],

        "Flow Duration": features["Flow Duration"],
        "Total Fwd Packets": features["Total Fwd Packets"],
        "Total Backward Packets": features["Total Backward Packets"],
        "Flow Bytes/s": features["Flow Bytes/s"],
        "Flow Packets/s": features["Flow Packets/s"],

        "Prediction": prediction

    }])

    row.to_csv(
        CSV_FILE,
        mode="a",
        header=False,
        index=False
    )

    # Remove inactive flows
    tracker.clear_finished_flows(timeout=60)

# ============================================================
# START PACKET CAPTURE
# ============================================================

print("=" * 60)
print("UAV DoS Real-Time Flow Detection (IPv4 + IPv6)")
print("=" * 60)
print(f"Capturing {PACKET_LIMIT} packets...\n")

try:

    sniff(
        prn=process_packet,
        store=False,
        count=PACKET_LIMIT
    )

except KeyboardInterrupt:

    print("\nCapture Stopped By User")

print("\n" + "=" * 60)
print("Capture Finished")
print("=" * 60)

print(f"Packets Captured : {packet_count}")
print(f"Results Saved    : {CSV_FILE}")