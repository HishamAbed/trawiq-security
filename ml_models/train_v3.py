"""Train and select a V3 SGD model using a validation split from training data.

The existing V2 model and final test set are never modified or used for tuning.
"""
from __future__ import annotations

import json
import gc
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "data" / "processed" / "shuffled" / "train_shuffled.csv"
SCALER_FILE = BASE_DIR / "ml_models" / "saved" / "scaler_baseline.pkl"
OUTPUT_DIR = BASE_DIR / "ml_models" / "saved" / "v3"
CHUNK_SIZE = 50_000
VALIDATION_SIZE = 0.15
RANDOM_STATE = 42
EPOCHS = 3
LABEL_COLUMN = "Label"
DUPLICATE_COLUMN = "Fwd Header Length.1"

# Compare the V2 weighting strategy against a stronger capped inverse-frequency
# strategy. Selection is performed on validation data only.
CANDIDATES = [
    {"name": "sqrt_cap10", "weight_mode": "sqrt", "weight_cap": 10.0, "alpha": 0.0001},
    {"name": "balanced_cap25", "weight_mode": "balanced", "weight_cap": 25.0, "alpha": 0.0001},
]


def make_weights(counts: dict[str, int], mode: str, cap: float) -> dict[str, float]:
    total = sum(counts.values())
    n_classes = len(counts)
    weights = {}
    for label, count in counts.items():
        base = total / (n_classes * count)
        weights[label] = float(min(np.sqrt(base) if mode == "sqrt" else base, cap))
    return weights


def ordered_features(frame: pd.DataFrame, feature_names: list[str]) -> pd.DataFrame:
    missing = [name for name in feature_names if name not in frame.columns]
    if missing:
        raise ValueError(f"Missing model features ({len(missing)}): {missing[:10]}")
    return frame.loc[:, feature_names]


def main() -> None:
    print("=" * 68)
    print("TRAWIQ SECURITY - ML V3 TRAINING / VALIDATION")
    print("=" * 68)
    if not DATA_FILE.exists():
        raise FileNotFoundError(f"Training file not found: {DATA_FILE}")
    if not SCALER_FILE.exists():
        raise FileNotFoundError(f"Baseline scaler not found: {SCALER_FILE}")
    if OUTPUT_DIR.exists():
        raise FileExistsError(f"Refusing to overwrite existing V3 output: {OUTPUT_DIR}")

    scaler = joblib.load(SCALER_FILE)
    feature_names = list(getattr(scaler, "feature_names_in_", []))
    if not feature_names:
        raise RuntimeError("Scaler has no feature_names_in_; cannot guarantee feature order.")
    if len(feature_names) != int(scaler.n_features_in_):
        raise RuntimeError("Scaler feature schema is inconsistent.")
    print(f"Features: {len(feature_names)} | Scaler: {SCALER_FILE.name}")

    print("\nStep 1/5: Reading labels and creating a stratified validation split...")
    labels = pd.read_csv(DATA_FILE, usecols=[LABEL_COLUMN])[LABEL_COLUMN].astype(str).str.strip()
    if labels.isna().any():
        raise ValueError("Training labels contain missing values.")
    classes = np.array(sorted(labels.unique()))
    if len(classes) < 2:
        raise ValueError("At least two classes are required.")
    counts_series = labels.value_counts()
    too_small = counts_series[counts_series < 2]
    if not too_small.empty:
        raise ValueError(f"Classes need at least 2 rows for stratification: {too_small.to_dict()}")

    all_indices = np.arange(len(labels), dtype=np.int64)
    train_indices, val_indices = train_test_split(
        all_indices,
        test_size=VALIDATION_SIZE,
        random_state=RANDOM_STATE,
        stratify=labels.to_numpy(),
    )
    train_mask = np.zeros(len(labels), dtype=bool)
    val_mask = np.zeros(len(labels), dtype=bool)
    train_mask[train_indices] = True
    val_mask[val_indices] = True
    del all_indices, train_indices, val_indices

    train_counts: dict[str, int] = {}
    for label, count in labels.iloc[np.flatnonzero(train_mask)].value_counts().items():
        train_counts[str(label)] = int(count)
    print(f"Rows: {len(labels):,} | Train: {int(train_mask.sum()):,} | Validation: {int(val_mask.sum()):,}")
    print(f"Classes: {len(classes)}")

    print("\nStep 2/5: Loading validation features in chunks...")
    val_x_parts, val_y_parts = [], []
    position = 0
    for chunk in pd.read_csv(DATA_FILE, chunksize=CHUNK_SIZE, low_memory=False):
        end = position + len(chunk)
        local_mask = val_mask[position:end]
        if local_mask.any():
            part = chunk.loc[local_mask]
            X = ordered_features(part.drop(columns=[LABEL_COLUMN, DUPLICATE_COLUMN], errors="ignore"), feature_names)
            val_x_parts.append(scaler.transform(X))
            val_y_parts.append(part[LABEL_COLUMN].astype(str).str.strip().to_numpy())
        position = end
        del chunk
    if position != len(labels):
        raise RuntimeError("CSV row count changed while preparing validation data.")
    X_val = np.concatenate(val_x_parts, axis=0)
    y_val = np.concatenate(val_y_parts, axis=0)
    del val_x_parts, val_y_parts
    gc.collect()
    print(f"Validation matrix: {X_val.shape}")

    print("\nStep 3/5: Training candidate models...")
    results = []
    best_model = None
    best_candidate = None
    best_macro_f1 = -1.0
    for candidate in CANDIDATES:
        name = candidate["name"]
        weights = make_weights(train_counts, candidate["weight_mode"], candidate["weight_cap"])
        print(f"\n--- Candidate: {name} | cap={candidate['weight_cap']} | alpha={candidate['alpha']} ---")
        model = SGDClassifier(
            loss="log_loss", penalty="l2", alpha=candidate["alpha"],
            max_iter=1, learning_rate="optimal", random_state=RANDOM_STATE,
            class_weight=weights, tol=None,
        )
        for epoch in range(EPOCHS):
            position = 0
            batches = 0
            for chunk in pd.read_csv(DATA_FILE, chunksize=CHUNK_SIZE, low_memory=False):
                end = position + len(chunk)
                local_mask = train_mask[position:end]
                if local_mask.any():
                    part = chunk.loc[local_mask]
                    X = ordered_features(part.drop(columns=[LABEL_COLUMN, DUPLICATE_COLUMN], errors="ignore"), feature_names)
                    y = part[LABEL_COLUMN].astype(str).str.strip().to_numpy()
                    X_scaled = scaler.transform(X)
                    if epoch == 0 and batches == 0:
                        model.partial_fit(X_scaled, y, classes=classes)
                    else:
                        model.partial_fit(X_scaled, y)
                    batches += 1
                    del part, X, y, X_scaled
                position = end
                del chunk
            if position != len(labels):
                raise RuntimeError("CSV row count changed during training.")
            print(f"Epoch {epoch + 1}/{EPOCHS} completed | batches={batches}")

        pred = model.predict(X_val)
        macro = float(f1_score(y_val, pred, labels=classes, average="macro", zero_division=0))
        weighted = float(f1_score(y_val, pred, average="weighted", zero_division=0))
        accuracy = float(accuracy_score(y_val, pred))
        attack_classes = [c for c in classes if c != "BENIGN"]
        attack_recall = float(recall_score(y_val, pred, labels=attack_classes, average="macro", zero_division=0))
        benign_mask = y_val == "BENIGN"
        benign_false_positive_rate = float(np.mean(pred[benign_mask] != "BENIGN")) if benign_mask.any() else 0.0
        metrics = {
            "candidate": name,
            "accuracy": accuracy,
            "macro_f1": macro,
            "weighted_f1": weighted,
            "macro_attack_recall": attack_recall,
            "benign_false_positive_rate": benign_false_positive_rate,
            "validation_rows": int(len(y_val)),
            "classification_report": classification_report(
                y_val, pred, labels=classes, output_dict=True, zero_division=0
            ),
        }
        results.append(metrics)
        print(f"Accuracy={accuracy:.4%} | Macro F1={macro:.4%} | Weighted F1={weighted:.4%} | Attack macro recall={attack_recall:.4%} | BENIGN FPR={benign_false_positive_rate:.4%}")
        if macro > best_macro_f1:
            best_macro_f1 = macro
            best_model = model
            best_candidate = candidate
        del pred, model
        gc.collect()

    print("\nStep 4/5: Saving the best validation candidate to a NEW V3 folder...")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=False)
    joblib.dump(best_model, OUTPUT_DIR / "sgd_model_v3.pkl")
    joblib.dump(scaler, OUTPUT_DIR / "scaler_v3.pkl")
    with open(OUTPUT_DIR / "classes_v3.json", "w", encoding="utf-8") as f:
        json.dump(classes.tolist(), f, ensure_ascii=False, indent=2)
    with open(OUTPUT_DIR / "validation_report_v3.json", "w", encoding="utf-8") as f:
        json.dump({
            "model": "TRAWIQ Security V3",
            "selection_metric": "validation_macro_f1",
            "selected_candidate": best_candidate,
            "selected_validation_macro_f1": best_macro_f1,
            "candidate_results": results,
            "training_rows_total": int(train_mask.sum()),
            "validation_rows": int(val_mask.sum()),
            "classes": classes.tolist(),
            "feature_count": len(feature_names),
            "test_set_used_for_training_or_selection": False,
            "note": "Validation results are not final test results. Evaluate the selected V3 model on the untouched test split only after selection.",
        }, f, ensure_ascii=False, indent=2)
    pd.DataFrame(confusion_matrix(y_val, best_model.predict(X_val), labels=classes), index=classes, columns=classes).to_csv(OUTPUT_DIR / "validation_confusion_matrix_v3.csv")

    print("\nStep 5/5: Completed.")
    print(f"Selected candidate: {best_candidate['name']}")
    print(f"Validation Macro F1: {best_macro_f1:.4%}")
    print(f"Saved: {OUTPUT_DIR}")
    print("V2 artifacts and the final test split were not modified.")

if __name__ == "__main__":
    main()
