import os
import warnings
import joblib
import numpy as np
import pandas as pd

from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split

from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.naive_bayes import GaussianNB
from sklearn.svm import LinearSVC

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)

warnings.filterwarnings("ignore")

print("=" * 70)
print("UAV DoS Attack Detection - Training")
print("=" * 70)

# --------------------------------------------------
# Load Dataset
# --------------------------------------------------

df = pd.read_csv("dataset/Combined.csv")
df.columns = df.columns.str.strip()

print("\nDataset Shape:", df.shape)

# --------------------------------------------------
# Selected Features
# --------------------------------------------------

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]

TARGET = "Label"

X = df[FEATURES].copy()
y = df[TARGET].copy()

# --------------------------------------------------
# Clean Data
# --------------------------------------------------

print("\nCleaning data...")

X.replace([np.inf, -np.inf], np.nan, inplace=True)
X.fillna(0, inplace=True)

# --------------------------------------------------
# Remove very rare classes
# --------------------------------------------------

counts = y.value_counts()

print("\nOriginal Classes")
print(counts)

MIN_SAMPLES = 10

valid_classes = counts[counts >= MIN_SAMPLES].index

mask = y.isin(valid_classes)

X = X.loc[mask]
y = y.loc[mask]

print("\nRemaining Classes")
print(y.value_counts())

# --------------------------------------------------
# Encode Labels
# --------------------------------------------------

encoder = LabelEncoder()

y_encoded = encoder.fit_transform(y)

# --------------------------------------------------
# Train/Test Split
# --------------------------------------------------

print("\nCreating Train/Test Split...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y_encoded,
    test_size=0.20,
    random_state=42,
    stratify=y_encoded,
)

print("Train:", len(X_train))
print("Test :", len(X_test))

# --------------------------------------------------
# Sample ONLY Training Set
# --------------------------------------------------

MAX_TRAIN = 200000

if len(X_train) > MAX_TRAIN:

    print("\nSampling Training Set...")

    X_train, _, y_train, _ = train_test_split(
        X_train,
        y_train,
        train_size=MAX_TRAIN,
        random_state=42,
        stratify=y_train,
    )

print("Training Samples:", len(X_train))

# --------------------------------------------------
# Scaling
# --------------------------------------------------

scaler = StandardScaler()

X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# --------------------------------------------------
# Save preprocessing
# --------------------------------------------------

os.makedirs("models", exist_ok=True)

joblib.dump(scaler, "models/scaler.pkl")
joblib.dump(encoder, "models/label_encoder.pkl")
joblib.dump(FEATURES, "models/selected_features.pkl")

# --------------------------------------------------
# Models
# --------------------------------------------------

models = {
    "Weighted Decision Tree": DecisionTreeClassifier(
        class_weight="balanced",
        random_state=42,
    ),

    "Random Forest": RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1,
    ),

    "KNN": KNeighborsClassifier(n_neighbors=5),

    "Gaussian NB": GaussianNB(),

    "Linear SVM": LinearSVC(random_state=42),
}

results = []

print("\nTraining Models...\n")

for name, model in models.items():

    print(f"Training {name}...")

    if name in ["KNN", "Linear SVM"]:

        model.fit(X_train_scaled, y_train)

        pred = model.predict(X_test_scaled)

    else:

        model.fit(X_train, y_train)

        pred = model.predict(X_test)

    acc = accuracy_score(y_test, pred)

    pre = precision_score(
        y_test,
        pred,
        average="weighted",
        zero_division=0,
    )

    rec = recall_score(
        y_test,
        pred,
        average="weighted",
        zero_division=0,
    )

    f1 = f1_score(
        y_test,
        pred,
        average="weighted",
        zero_division=0,
    )

    print(f"Accuracy : {acc:.4f}")

    results.append([name, acc, pre, rec, f1])

    filename = (
        name.lower()
        .replace(" ", "_")
        .replace("-", "_")
        + ".pkl"
    )

    joblib.dump(
        model,
        os.path.join("models", filename),
    )

# --------------------------------------------------
# Results
# --------------------------------------------------

results = pd.DataFrame(
    results,
    columns=[
        "Model",
        "Accuracy",
        "Precision",
        "Recall",
        "F1 Score",
    ],
)

results = results.sort_values(
    by="Accuracy",
    ascending=False,
)

print("\n")
print("=" * 70)
print(results)
print("=" * 70)

results.to_csv(
    "models/model_results.csv",
    index=False,
)

print("\nTraining Finished Successfully!")

print("\nSaved Files:")

for file in os.listdir("models"):
    print(file)