
"""TRAWIQ Security - V4 Machine Learning Predictor."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_DIR = ROOT / "ml_models" / "saved" / "v4"

MODEL_PATH = ARTIFACT_DIR / "sgd_model_v4.pkl"
SCALER_PATH = ARTIFACT_DIR / "scaler_v4.pkl"
CLASSES_PATH = ARTIFACT_DIR / "classes_v4.json"

SCHEMA_PATH = ROOT / "ml_models" / "feature_schema_v2.json"


class TrawiqV4Predictor:
    """Load V4 artifacts once and predict individual network flows."""

    def __init__(self):
        for path in (
            MODEL_PATH,
            SCALER_PATH,
            CLASSES_PATH,
            SCHEMA_PATH,
        ):
            if not path.is_file():
                raise FileNotFoundError(
                    f"Required V4 file not found: {path}"
                )

        self.model = joblib.load(MODEL_PATH)
        self.scaler = joblib.load(SCALER_PATH)

        with CLASSES_PATH.open("r", encoding="utf-8") as file:
            self.classes = json.load(file)

        with SCHEMA_PATH.open("r", encoding="utf-8") as file:
            schema = json.load(file)

        self.feature_names = schema["features"]

        if len(self.feature_names) != 69:
            raise ValueError(
                f"Expected 69 features, got {len(self.feature_names)}"
            )

        if getattr(self.scaler, "n_features_in_", None) != 69:
            raise ValueError("V4 scaler does not expect 69 features")

        scaler_names = getattr(
            self.scaler, "feature_names_in_", None
        )

        if scaler_names is not None:
            if list(scaler_names) != self.feature_names:
                raise ValueError(
                    "Feature order does not match V4 scaler"
                )

        model_classes = list(self.model.classes_)

        if model_classes != self.classes:
            raise ValueError(
                "Model classes do not match classes_v4.json"
            )

    def prepare_features(self, flow: dict) -> pd.DataFrame:
        """Validate and order one flow's 69 model features."""

        missing = [
            name
            for name in self.feature_names
            if name not in flow
        ]

        if missing:
            raise ValueError(
                "Missing required features: "
                + ", ".join(missing)
            )

        values = {}

        for name in self.feature_names:
            value = flow[name]

            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ValueError(
                    f"Feature '{name}' must be numeric"
                )

            if not np.isfinite(value):
                raise ValueError(
                    f"Feature '{name}' is not finite"
                )

            values[name] = value

        return pd.DataFrame(
            [[values[name] for name in self.feature_names]],
            columns=self.feature_names,
        )

    def predict(self, flow: dict) -> dict:
        """Predict the class of one network flow."""

        features = self.prepare_features(flow)
        scaled = self.scaler.transform(features)

        predicted = self.model.predict(scaled)[0]

        result = {
            "predicted_label": str(predicted),
            "model_version": "V4",
        }

        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(scaled)[0]

            result["probabilities"] = {
                str(label): float(probability)
                for label, probability in zip(
                    self.model.classes_,
                    probabilities,
                )
            }

            result["confidence"] = float(np.max(probabilities))

        if hasattr(self.model, "decision_function"):
            scores = np.asarray(
                self.model.decision_function(scaled)
            )

            if scores.ndim == 2:
                ordered = np.sort(scores[0])
                result["top_decision_score"] = float(ordered[-1])
                result["decision_margin"] = float(
                    ordered[-1] - ordered[-2]
                )

        return result


def main():
    print("=" * 65)
    print("TRAWIQ SECURITY - V4 PREDICTOR CHECK")
    print("=" * 65)

    predictor = TrawiqV4Predictor()

    print("Model loaded successfully.")
    print("Model version: V4")
    print("Features:", len(predictor.feature_names))
    print("Classes:", len(predictor.classes))

    print("\nAvailable classes:")
    for label in predictor.classes:
        print("-", label)

    print("\nV4 Predictor is ready.")


if __name__ == "__main__":
    main()
