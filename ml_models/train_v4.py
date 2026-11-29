"""TRAWIQ Security V4 training with shuffled incremental SGD and validation-only selection.

Safety:
- Reads only the training CSV and baseline scaler.
- Makes a stratified train/validation split from the training CSV.
- Never reads the final test split.
- Refuses to overwrite existing V2, V3, or V4 artifacts.
- Saves V4 into a new directory only.
"""
from __future__ import annotations

import gc
import json
import random
import shutil
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    f1_score, recall_score
)
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "data" / "processed" / "shuffled" / "train_shuffled.csv"
BASELINE_SCALER = BASE_DIR / "ml_models" / "saved" / "scaler_baseline.pkl"
OUTPUT_DIR = BASE_DIR / "ml_models" / "saved" / "v4"
TEMP_DIR = BASE_DIR / "ml_models" / "saved" / "v4_temp_chunks"

CHUNK_SIZE = 50_000
VALIDATION_SIZE = 0.15
EPOCHS = 3
RANDOM_STATE = 42
LABEL_COLUMN = "Label"
DUPLICATE_COLUMN = "Fwd Header Length.1"

# Conservative candidates: avoid the very large inverse-frequency weights
# that made several common attack classes collapse in V3.
CANDIDATES = [
    {"name": "sqrt_cap5", "weight_mode": "sqrt", "weight_cap": 5.0, "alpha": 0.0001},
    {"name": "sqrt_cap10", "weight_mode": "sqrt", "weight_cap": 10.0, "alpha": 0.0001},
    {"name": "balanced_cap10", "weight_mode": "balanced", "weight_cap": 10.0, "alpha": 0.0001},
]


def ordered_features(frame: pd.DataFrame, feature_names: list[str]) -> pd.DataFrame:
    missing = [c for c in feature_names if c not in frame.columns]
    if missing:
        raise ValueError(f"Missing {len(missing)} model features: {missing[:10]}")
    x = frame.loc[:, feature_names].apply(pd.to_numeric, errors="coerce")
    return x.replace([np.inf, -np.inf], np.nan).fillna(0)


def make_weights(counts: dict[str, int], mode: str, cap: float) -> dict[str, float]:
    total = sum(counts.values())
    n_classes = len(counts)
    weights = {}
    for label, count in counts.items():
        base = total / (n_classes * count)
        value = np.sqrt(base) if mode == "sqrt" else base
        weights[label] = float(min(value, cap))
    return weights


def main() -> None:
    print("=" * 72)
    print("TRAWIQ SECURITY - ML V4 TRAINING / VALIDATION")
    print("=" * 72)

    if not DATA_FILE.exists():
        raise FileNotFoundError(f"Training CSV not found: {DATA_FILE}")
    if not BASELINE_SCALER.exists():
        raise FileNotFoundError(f"Baseline scaler not found: {BASELINE_SCALER}")
    if OUTPUT_DIR.exists():
        raise FileExistsError(f"Refusing to overwrite existing V4 directory: {OUTPUT_DIR}")
    if TEMP_DIR.exists():
        raise FileExistsError(
            f"Temporary directory already exists: {TEMP_DIR}. "
            "Inspect it before deleting; the script will not overwrite it."
        )

    scaler = joblib.load(BASELINE_SCALER)
    feature_names = list(getattr(scaler, "feature_names_in_", []))
    if not feature_names or len(feature_names) != int(scaler.n_features_in_):
        raise RuntimeError("Baseline scaler feature schema is unavailable or inconsistent.")
    print(f"Features: {len(feature_names)} | Scaler: {BASELINE_SCALER.name}")

    print("\nStep 1/6: Reading labels and creating stratified validation split...")
    labels = pd.read_csv(DATA_FILE, usecols=[LABEL_COLUMN])[LABEL_COLUMN]
    if labels.isna().any():
        raise ValueError("Training labels contain missing values.")
    labels = labels.astype(str).str.strip()
    classes = np.array(sorted(labels.unique()))
    if len(classes) != 15:
        raise ValueError(f"Expected 15 classes, found {len(classes)}")
    counts = labels.value_counts()
    too_small = counts[counts < 2]
    if not too_small.empty:
        raise ValueError(f"Cannot stratify classes with fewer than 2 rows: {too_small.to_dict()}")

    indices = np.arange(len(labels), dtype=np.int64)
    train_indices, val_indices = train_test_split(
        indices, test_size=VALIDATION_SIZE, random_state=RANDOM_STATE,
        stratify=labels.to_numpy()
    )
    train_mask = np.zeros(len(labels), dtype=bool)
    val_mask = np.zeros(len(labels), dtype=bool)
    train_mask[train_indices] = True
    val_mask[val_indices] = True
    del indices, train_indices, val_indices

    train_counts = {
        str(k): int(v)
        for k, v in labels.iloc[np.flatnonzero(train_mask)].value_counts().items()
    }
    print(f"Rows: {len(labels):,} | Train: {int(train_mask.sum()):,} | Validation: {int(val_mask.sum()):,}")
    print(f"Classes: {len(classes)}")

    print("\nStep 2/6: Preparing validation matrix...")
    val_x_parts, val_y_parts = [], []
    position = 0
    for chunk in pd.read_csv(DATA_FILE, chunksize=CHUNK_SIZE, low_memory=False):
        end = position + len(chunk)
        mask = val_mask[position:end]
        if mask.any():
            part = chunk.loc[mask]
            x = ordered_features(part, feature_names)
            val_x_parts.append(scaler.transform(x))
            val_y_parts.append(part[LABEL_COLUMN].astype(str).str.strip().to_numpy())
        position = end
        del chunk
    if position != len(labels):
        raise RuntimeError("Training CSV row count changed while preparing validation.")
    X_val = np.concatenate(val_x_parts, axis=0)
    y_val = np.concatenate(val_y_parts, axis=0)
    del val_x_parts, val_y_parts
    gc.collect()
    print(f"Validation matrix: {X_val.shape}")

    print("\nStep 3/6: Creating shuffled training chunks...")
    TEMP_DIR.mkdir(parents=True, exist_ok=False)
    chunk_files = []
    position = 0
    for chunk_no, chunk in enumerate(pd.read_csv(DATA_FILE, chunksize=CHUNK_SIZE, low_memory=False)):
        end = position + len(chunk)
        mask = train_mask[position:end]
        if mask.any():
            part = chunk.loc[mask].copy()
            part = part.sample(frac=1.0, random_state=RANDOM_STATE + chunk_no).reset_index(drop=True)
            path = TEMP_DIR / f"train_{chunk_no:05d}.csv"
            part.to_csv(path, index=False)
            chunk_files.append(path)
        position = end
        del chunk
        gc.collect()
    if position != len(labels):
        raise RuntimeError("Training CSV row count changed while preparing shuffled chunks.")
    if not chunk_files:
        raise RuntimeError("No training chunks were created.")
    print(f"Prepared {len(chunk_files)} chunks. Each epoch will shuffle chunk order and rows.")

    results = []
    best_model = None
    best_candidate = None
    best_score = -1.0
    try:
        print("\nStep 4/6: Training candidate models...")
        for candidate in CANDIDATES:
            weights = make_weights(train_counts, candidate["weight_mode"], candidate["weight_cap"])
            print(
                f"\n--- Candidate: {candidate['name']} | "
                f"mode={candidate['weight_mode']} | cap={candidate['weight_cap']} "
                f"| alpha={candidate['alpha']} ---"
            )
            model = SGDClassifier(
                loss="log_loss", penalty="l2", alpha=candidate["alpha"],
                max_iter=1, learning_rate="optimal", random_state=RANDOM_STATE,
                class_weight=weights, tol=None
            )
            for epoch in range(EPOCHS):
                epoch_files = chunk_files.copy()
                random.Random(RANDOM_STATE + epoch * 100 + len(results)).shuffle(epoch_files)
                for batch_no, chunk_path in enumerate(epoch_files, start=1):
                    part = pd.read_csv(chunk_path, low_memory=False)
                    # A different deterministic row shuffle on every epoch.
                    part = part.sample(
                        frac=1.0,
                        random_state=RANDOM_STATE + epoch * 10000 + batch_no
                    )
                    x = ordered_features(part, feature_names)
                    y = part[LABEL_COLUMN].astype(str).str.strip().to_numpy()
                    x_scaled = scaler.transform(x)
                    if epoch == 0 and batch_no == 1:
                        model.partial_fit(x_scaled, y, classes=classes)
                    else:
                        model.partial_fit(x_scaled, y)
                    del part, x, y, x_scaled
                print(f"Epoch {epoch + 1}/{EPOCHS} completed | batches={len(epoch_files)}")
                gc.collect()

            pred = model.predict(X_val)
            macro = float(f1_score(y_val, pred, labels=classes, average="macro", zero_division=0))
            weighted = float(f1_score(y_val, pred, average="weighted", zero_division=0))
            accuracy = float(accuracy_score(y_val, pred))
            attack_classes = [c for c in classes if c != "BENIGN"]
            attack_recall = float(recall_score(
                y_val, pred, labels=attack_classes, average="macro", zero_division=0
            ))
            benign = y_val == "BENIGN"
            benign_fpr = float(np.mean(pred[benign] != "BENIGN")) if benign.any() else 0.0
            metrics = {
                "candidate": candidate,
                "accuracy": accuracy,
                "macro_f1": macro,
                "weighted_f1": weighted,
                "macro_attack_recall": attack_recall,
                "benign_false_positive_rate": benign_fpr,
                "validation_rows": int(len(y_val)),
                "classification_report": classification_report(
                    y_val, pred, labels=classes, output_dict=True, zero_division=0
                ),
            }
            results.append(metrics)
            print(
                f"Accuracy={accuracy:.4%} | Macro F1={macro:.4%} | "
                f"Weighted F1={weighted:.4%} | Attack macro recall={attack_recall:.4%} | "
                f"BENIGN FPR={benign_fpr:.4%}"
            )
            if macro > best_score:
                best_score = macro
                best_model = model
                best_candidate = candidate.copy()
            del pred, model
            gc.collect()

        print("\nStep 5/6: Saving selected candidate to a new V4 directory...")
        OUTPUT_DIR.mkdir(parents=True, exist_ok=False)
        joblib.dump(best_model, OUTPUT_DIR / "sgd_model_v4.pkl")
        joblib.dump(scaler, OUTPUT_DIR / "scaler_v4.pkl")
        (OUTPUT_DIR / "classes_v4.json").write_text(
            json.dumps(classes.tolist(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        report = {
            "model": "TRAWIQ Security V4",
            "selection_metric": "validation_macro_f1",
            "selected_candidate": best_candidate,
            "selected_validation_macro_f1": best_score,
            "candidate_results": results,
            "training_rows": int(train_mask.sum()),
            "validation_rows": int(val_mask.sum()),
            "total_rows": int(len(labels)),
            "feature_count": len(feature_names),
            "classes": classes.tolist(),
            "test_set_used_for_training_or_selection": False,
            "training_order": "deterministically shuffled chunk order and row order each epoch",
            "notes": [
                "V2 and V3 artifacts were not modified.",
                "The final test split was not read or used.",
                "Candidate selection used validation Macro F1 only.",
                "This remains an offline CIC-style feature model; it is not directly integrated with the 37-feature live flow extractor."
            ],
        }
        (OUTPUT_DIR / "validation_report_v4.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        best_pred = best_model.predict(X_val)
        cm = confusion_matrix(y_val, best_pred, labels=classes)
        pd.DataFrame(cm, index=classes, columns=classes).to_csv(
            OUTPUT_DIR / "validation_confusion_matrix_v4.csv"
        )
        print("\nStep 6/6: Cleaning temporary chunks...")
        shutil.rmtree(TEMP_DIR)
        print("\n" + "=" * 72)
        print("V4 TRAINING / VALIDATION COMPLETED")
        print("=" * 72)
        print(f"Selected candidate: {best_candidate['name']}")
        print(f"Validation Macro F1: {best_score:.4%}")
        print(f"Saved: {OUTPUT_DIR}")
        print("V2/V3 artifacts and the final test split were not modified.")
    except Exception:
        print("\nTraining failed. Temporary chunks were preserved for inspection.")
        raise


if __name__ == "__main__":
    main()
