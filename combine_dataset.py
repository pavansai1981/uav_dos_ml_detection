import pandas as pd
import os

dataset_path = "dataset"

files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
]

dataframes = []

for file in files:
    path = os.path.join(dataset_path, file)
    print(f"Loading: {file}")

    df = pd.read_csv(path)
    df.columns = df.columns.str.strip()  # Remove extra spaces
    dataframes.append(df)

print("\nCombining datasets...")

combined_df = pd.concat(dataframes, ignore_index=True)

print("Combined Shape:", combined_df.shape)

combined_df.to_csv(
    os.path.join(dataset_path, "Combined.csv"),
    index=False
)

print("\nCombined.csv created successfully!")