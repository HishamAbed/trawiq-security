"""Check that the saved TRAWIQ ML V2 model bundle is complete and consistent."""
from pathlib import Path
import json, joblib
ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "ml_models/saved/v2"
FILES = ["sgd_model_v2.pkl", "scaler_v2.pkl", "classes_v2.json", "training_report.json"]

def main():
    missing = [name for name in FILES if not (ART/name).exists()]
    if missing: raise FileNotFoundError("Missing ML V2 artifacts: " + ", ".join(missing))
    model = joblib.load(ART/"sgd_model_v2.pkl")
    scaler = joblib.load(ART/"scaler_v2.pkl")
    classes = json.loads((ART/"classes_v2.json").read_text(encoding="utf-8"))
    report = json.loads((ART/"training_report.json").read_text(encoding="utf-8"))
    if model.n_features_in_ != scaler.n_features_in_:
        raise ValueError(f"Feature mismatch: model={model.n_features_in_}, scaler={scaler.n_features_in_}")
    if len(classes) != len(model.classes_):
        raise ValueError(f"Class mismatch: classes file={len(classes)}, model={len(model.classes_)}")
    schema = getattr(scaler, "feature_names_in_", None)
    if schema is not None and len(schema) != model.n_features_in_:
        raise ValueError("Scaler feature schema length mismatch")
    print("TRAWIQ ML V2 artifact check: PASSED")
    print(f"Model: {type(model).__name__} | Features: {model.n_features_in_} | Classes: {len(classes)}")
    print(f"Training rows in report: {report.get('training_rows', 'unknown')}")
    print("This validates saved artifacts, not real-world detection quality.")

if __name__ == "__main__": main()
