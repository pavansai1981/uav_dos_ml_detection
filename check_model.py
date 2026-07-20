import joblib

model = joblib.load("models/random_forest.pkl")
scaler = joblib.load("models/scaler.pkl")
selected_features = joblib.load("models/selected_features.pkl")

print("Selected Features:")
print(selected_features)

print("\nModel Feature Names:")
print(model.feature_names_in_)

print("\nScaler Feature Names:")
try:
    print(scaler.feature_names_in_)
except AttributeError:
    print("Scaler has no feature_names_in_ attribute")