import csv
import os
import random
import time
from datetime import datetime

CSV_FILE = "detections.csv"

attacks = [
    "BENIGN",
    "DDoS",
    "DoS Hulk",
    "SYN Flood",
    "UDP Flood",
    "ICMP Flood",
    "PortScan",
    "Slowrate",
    "TCP Connect Scan"
]

source_ips = [
    "2409:40f2::101",
    "2409:40f2::102",
    "2409:40f2::103",
    "2409:40f2::104",
    "2409:40f2::105",
    "2409:40f2::106",
    "2409:40f2::107",
    "2409:40f2::108"
]

destination_ip = "2409:40f2::201"

# Create CSV with header
if not os.path.exists(CSV_FILE):

    with open(CSV_FILE, "w", newline="") as f:

        writer = csv.writer(f)

        writer.writerow([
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

packet = 1

print("=" * 60)
print("IPv6 Attack Simulation Started")
print("=" * 60)

while True:

    attack = random.choice(attacks)

    row = [

        packet,

        random.choice(source_ips),

        destination_ip,

        random.randint(1000, 65000),

        random.choice([53, 80, 443]),

        6,

        "IPv6",

        random.randint(500, 5000),

        random.randint(5, 150),

        random.randint(1, 100),

        random.randint(1000, 50000),

        random.randint(10, 500),

        attack

    ]

    with open(CSV_FILE, "a", newline="") as f:

        writer = csv.writer(f)
        writer.writerow(row)

    print(
        f"{datetime.now()}  -->  {attack}"
    )

    packet += 1

    time.sleep(2)