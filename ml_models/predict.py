"""TRAWIQ Security - ML V2 chunked predictor."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_DIR = ROOT / "ml_models" / "saved" / "v2"
DEFAULT_SCHEMA = ARTIFACT_DIR / "feature_schema_v2.json"
DEFAULT_MODEL = ARTIFACT_DIR / "sgd_model_v2.pkl"
DEFAULT_SCALER = ARTIFACT_DIR / "scaler_v2.pkl"
DEFAULT_CLASSES = ARTIFACT_DIR / "classes_v2.json"


def load_feature_names(scaler, schema_path: Path):
    """Prefer scaler's saved feature order; fall back to schema JSON."""
    names = getattr(scaler, "feature_names_in_", None)
    if names is not None:
        return list(names)
    with schema_path.open("r", encoding="utf-8") as f:
        schema = json.load(f)
    if isinstance(schema, list):
        return schema
    for key in ("features", "feature_names", "columns", "schema"):
        value = schema.get(key) if isinstance(schema, dict) else None
        if isinstance(value, list):
            return value
        if isinstance(value, dict) and isinstance(value.get("features"), list):
            return value["features"]
    raise ValueError(f"Could not determine feature names from {schema_path}")


def prepare_features(frame: pd.DataFrame, feature_names):
    missing = [col for col in feature_names if col not in frame.columns]
    if missing:
        raise ValueError("Missing required model features: " + ", ".join(missing[:15]))
    features = frame.loc[:, feature_names].copy()
    for col in features.columns:
        features[col] = pd.to_numeric(features[col], errors="coerce")
    features = features.replace([np.inf, -np.inf], np.nan).fillna(0)
    return features


def calculate_scores(model, scaled_features):
    """Return top score and margin robustly for binary and multiclass models."""
    decision = getattr(model, "decision_function", None)
    if not callable(decision):
        return np.full(len(scaled_features), np.nan), np.full(len(scaled_features), np.nan)
    scores = np.asarray(decision(scaled_features))
    if scores.ndim == 1:  # Binary classifier: signed distance from decision boundary
        top = np.abs(scores)
        margin = np.abs(scores)
        return top, margin
    if scores.ndim == 2:
        if scores.shape[1] == 1:
            top = np.abs(scores[:, 0])
            return top, top
        sorted_scores = np.sort(scores, axis=1)
        top = sorted_scores[:, -1]
        margin = sorted_scores[:, -1] - sorted_scores[:, -2]
        return top, margin
    raise ValueError(f"Unexpected decision_function shape: {scores.shape}")


def predict_chunk(frame, model, scaler, classes, feature_names):
    x = prepare_features(frame, feature_names)
    x_scaled = scaler.transform(x)
    labels = model.predict(x_scaled)
    top_scores, margins = calculate_scores(model, x_scaled)
    output = frame.copy()
    output["predicted_label"] = labels
    output["top_decision_score"] = top_scores
    output["decision_margin"] = margins
    return output


def run_prediction(input_path: Path, output_path: Path, chunk_size: int = 50000):
    for path in (DEFAULT_MODEL, DEFAULT_SCALER, DEFAULT_CLASSES):
        if not path.exists():
            raise FileNotFoundError(f"Required V2 artifact not found: {path}")
    model = joblib.load(DEFAULT_MODEL)
    scaler = joblib.load(DEFAULT_SCALER)
    with DEFAULT_CLASSES.open("r", encoding="utf-8") as f:
        classes = json.load(f)
    features = load_feature_names(scaler, DEFAULT_SCHEMA)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    first_chunk = True
    rows = 0
    for frame in pd.read_csv(input_path, chunksize=chunk_size):
        predictions = predict_chunk(frame, model, scaler, classes, features)
        predictions.to_csv(output_path, index=False, mode="w" if first_chunk else "a", header=first_chunk)
        first_chunk = False
        rows += len(predictions)
        print(f"Processed {rows:,} rows...")
    if first_chunk:
        # Empty input still produces a header-only output file.
        pd.read_csv(input_path, nrows=0).to_csv(output_path, index=False)
    print(f"Prediction complete. Rows: {rows:,}\nOutput: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="TRAWIQ Security ML V2 predictor")
    parser.add_argument("--input", required=True, help="Input CSV file")
    parser.add_argument("--output", default="data/processed/ml_predictions_v2.csv", help="Output CSV")
    parser.add_argument("--chunk-size", type=int, default=50000)
    args = parser.parse_args()
    if args.chunk_size <= 0:
        parser.error("--chunk-size must be greater than zero")
    run_prediction(Path(args.input), Path(args.output), args.chunk_size)


if __name__ == "__main__":
    main()
