import joblib
import pandas as pd

# ============================================================
# Load Trained Files
# ============================================================

MODEL_PATH = "models/random_forest.pkl"
SCALER_PATH = "models/scaler.pkl"
LABEL_ENCODER_PATH = "models/label_encoder.pkl"
FEATURES_PATH = "models/selected_features.pkl"

model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)
label_encoder = joblib.load(LABEL_ENCODER_PATH)
selected_features = joblib.load(FEATURES_PATH)

print("Random Forest model loaded successfully.")


# ============================================================
# Prediction Function
# ============================================================

def predict_attack(features):
    """
    Predict attack from extracted flow features.

    Parameters
    ----------
    features : dict

    Example:

    {
        "Flow Duration": 1200,
        "Total Fwd Packets": 15,
        "Total Backward Packets": 4,
        "Flow Bytes/s": 8500,
        "Flow Packets/s": 25
    }

    Returns
    -------
    str
        Predicted attack label
    """

    # Create DataFrame
    X = pd.DataFrame([features])

    # Ensure correct feature order
    X = X[selected_features]

    # Scale features
    X_scaled = scaler.transform(X)

    # Convert back to DataFrame to preserve feature names
    X_scaled = pd.DataFrame(
        X_scaled,
        columns=selected_features
    )

    # Predict
    prediction = model.predict(X_scaled)[0]

    # Convert numeric label back to class name
    attack = label_encoder.inverse_transform([prediction])[0]

    return attack


# ============================================================
# Test Prediction
# ============================================================

if __name__ == "__main__":

    sample = {
        "Flow Duration": 1000,
        "Total Fwd Packets": 10,
        "Total Backward Packets": 5,
        "Flow Bytes/s": 5000,
        "Flow Packets/s": 15
    }

    result = predict_attack(sample)

    print("\nPrediction:", result)