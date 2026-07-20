import pandas as pd

file = "dataset/Combined.csv"

df = pd.read_csv(file)

# FIX COLUMN SPACES
df.columns = df.columns.str.strip()


print("="*60)
print("DATASET CHECK")
print("="*60)

print("\nDataset Shape:")
print(df.shape)

print("\nChecking Required 5 Features:\n")

features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s"
]

for f in features:
    if f in df.columns:
        print("FOUND:", f)
    else:
        print("MISSING:", f)


print("\nAttack Labels:")
print(df["Label"].value_counts())