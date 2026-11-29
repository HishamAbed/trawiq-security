"""
TRAWIQ Security - V3 final test evaluation.
Uses the existing untouched test split. Does not train or modify V3 artifacts.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    f1_score, precision_score, recall_score
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEST = ROOT / "data" / "processed" / "splits" / "test.csv"
DEFAULT_MODEL_DIR = ROOT / "ml_models" / "saved" / "v3"
DEFAULT_OUTPUT = ROOT / "data" / "processed" / "ml_evaluation_v3"


def load_feature_names(scaler, model_dir: Path):
    names = getattr(scaler, "feature_names_in_", None)
    if names is not None:
        return [str(x) for x in names]

    schema_path = model_dir.parent / "v2" / "feature_schema_v2.json"
    if schema_path.exists():
        data = json.loads(schema_path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(x) for x in data]
        for key in ("features", "feature_names", "columns"):
            value = data.get(key) if isinstance(data, dict) else None
            if isinstance(value, list):
                if value and isinstance(value[0], dict):
                    return [str(x.get("name")) for x in value]
                return [str(x) for x in value]
    raise RuntimeError(
        "Could not determine the 69 feature names from scaler_v3.pkl "
        "or feature_schema_v2.json."
    )


def main():
    parser = argparse.ArgumentParser(description="Evaluate TRAWIQ V3 on the untouched test split.")
    parser.add_argument("--test", type=Path, default=DEFAULT_TEST)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--chunksize", type=int, default=50000)
    args = parser.parse_args()

    model_path = args.model_dir / "sgd_model_v3.pkl"
    scaler_path = args.model_dir / "scaler_v3.pkl"
    classes_path = args.model_dir / "classes_v3.json"

    for path in (args.test, model_path, scaler_path, classes_path):
        if not path.exists():
            raise FileNotFoundError(f"Required file not found: {path}")

    print("=" * 68)
    print("TRAWIQ SECURITY - V3 FINAL TEST EVALUATION")
    print("=" * 68)
    print("Loading V3 model and scaler...")
    model = joblib.load(model_path)
    scaler = joblib.load(scaler_path)
    feature_names = load_feature_names(scaler, args.model_dir)
    if len(feature_names) != 69:
        raise RuntimeError(f"Expected 69 features, found {len(feature_names)}.")

    classes_data = json.loads(classes_path.read_text(encoding="utf-8"))
    if isinstance(classes_data, dict):
        class_names = classes_data.get("classes") or classes_data.get("class_names")
        if class_names is None:
            # Common mapping format: {"0": "BENIGN", ...}
            try:
                class_names = [classes_data[k] for k in sorted(classes_data, key=lambda x: int(x))]
            except Exception:
                class_names = list(classes_data.values())
    else:
        class_names = classes_data

    y_true_parts, y_pred_parts = [], []
    total = 0
    args.output_dir.mkdir(parents=True, exist_ok=True)
    prediction_path = args.output_dir / "v3_test_predictions.csv"

    print(f"Test CSV: {args.test}")
    print(f"Features: {len(feature_names)}")
    print(f"Output: {args.output_dir}")

    first_write = True
    for chunk_no, chunk in enumerate(pd.read_csv(args.test, chunksize=args.chunksize), start=1):
        if "Label" not in chunk.columns:
            raise RuntimeError("Test CSV must contain a 'Label' column.")
        missing = [c for c in feature_names if c not in chunk.columns]
        if missing:
            raise RuntimeError(
                f"Test CSV is missing {len(missing)} required features. "
                f"First missing columns: {missing[:10]}"
            )

        X = chunk[feature_names].apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
        X_scaled = scaler.transform(X)
        predictions = model.predict(X_scaled)
        actual = chunk["Label"].astype(str).to_numpy()
        predicted = np.asarray(predictions).astype(str)

        y_true_parts.append(actual)
        y_pred_parts.append(predicted)

        out = pd.DataFrame({"actual_label": actual, "predicted_label": predicted})
        out.to_csv(prediction_path, mode="w" if first_write else "a",
                   header=first_write, index=False)
        first_write = False

        total += len(chunk)
        print(f"Processed {total:,} test rows...")

    y_true = np.concatenate(y_true_parts)
    y_pred = np.concatenate(y_pred_parts)
    labels = list(dict.fromkeys(list(class_names or []) + sorted(set(y_true) | set(y_pred))))
    # Remove accidental null-like class entries and retain only observed/model labels.
    labels = [str(x) for x in labels if x is not None and str(x) != "None"]

    report = classification_report(
        y_true, y_pred, labels=labels, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred, labels=labels)

    summary = {
        "model": "TRAWIQ Security V3",
        "evaluation_split": str(args.test),
        "rows_evaluated": int(len(y_true)),
        "features": int(len(feature_names)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "macro_recall": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
        "macro_precision": float(precision_score(y_true, y_pred, average="macro", zero_division=0)),
        "classification_report": report,
        "labels": labels,
        "notes": [
            "Evaluation only: no model training or artifact modification was performed.",
            "Do not use this test split for further model selection or tuning."
        ]
    }

    (args.output_dir / "evaluation_summary_v3.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    pd.DataFrame(report).T.to_csv(args.output_dir / "classification_report_v3.csv", encoding="utf-8-sig")
    pd.DataFrame(cm, index=labels, columns=labels).to_csv(
        args.output_dir / "confusion_matrix_v3.csv", encoding="utf-8-sig"
    )

    print("\n" + "=" * 68)
    print("V3 TEST EVALUATION COMPLETE")
    print("=" * 68)
    print(f"Rows          : {len(y_true):,}")
    print(f"Accuracy      : {summary['accuracy']:.4%}")
    print(f"Macro F1      : {summary['macro_f1']:.4%}")
    print(f"Weighted F1   : {summary['weighted_f1']:.4%}")
    print(f"Macro Recall  : {summary['macro_recall']:.4%}")
    print(f"Predictions   : {prediction_path}")
    print(f"Reports       : {args.output_dir}")


if __name__ == "__main__":
    main()
