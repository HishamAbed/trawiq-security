from pathlib import Path
import pandas as pd
import joblib

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "data" / "processed" / "shuffled" / "train_shuffled.csv"
SCALER_FILE = BASE_DIR / "ml_models" / "saved" / "scaler_baseline.pkl"

df = pd.read_csv(DATA_FILE, nrows=5)
scaler = joblib.load(SCALER_FILE)

features = df.drop(columns=["Label", "Fwd Header Length.1"])

print("Dataset features:", len(features.columns))
print("Scaler features:", scaler.n_features_in_)

if hasattr(scaler, "feature_names_in_"):
    print("Scaler feature names match:",
          list(scaler.feature_names_in_) == list(features.columns))
else:
    print("Scaler has no saved feature names.")

if scaler.n_features_in_ == len(features.columns):
    print("Feature count matches.")
else:
    print("ERROR: Feature count mismatch!")