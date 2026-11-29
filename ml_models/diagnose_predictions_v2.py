"""Detailed error analysis for TRAWIQ Security ML V2 predictions."""
from __future__ import annotations
import argparse, json
from pathlib import Path
import pandas as pd
from sklearn.metrics import confusion_matrix, classification_report

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEST = ROOT / "data/processed/splits/test.csv"
DEFAULT_PRED = ROOT / "data/processed/ml_predictions_v2.csv"
DEFAULT_OUT = ROOT / "data/processed/ml_diagnostics_v2"
CHUNK_SIZE = 50000


def run(test_path: Path, pred_path: Path, out_dir: Path) -> dict:
    if not test_path.exists(): raise FileNotFoundError(test_path)
    if not pred_path.exists(): raise FileNotFoundError(pred_path)
    # Labels only are loaded from the test set; predictions remain chunked.
    truth_parts, pred_parts = [], []
    for frame in pd.read_csv(test_path, usecols=["Label"], chunksize=CHUNK_SIZE):
        truth_parts.extend(frame["Label"].astype(str).str.strip().tolist())
    for frame in pd.read_csv(pred_path, usecols=["predicted_label"], chunksize=CHUNK_SIZE):
        pred_parts.extend(frame["predicted_label"].astype(str).str.strip().tolist())
    if len(truth_parts) != len(pred_parts):
        raise ValueError(f"Row count mismatch: test={len(truth_parts)}, predictions={len(pred_parts)}")
    if not truth_parts: raise ValueError("No rows found in input files")

    labels = sorted(set(truth_parts) | set(pred_parts))
    report = classification_report(truth_parts, pred_parts, labels=labels, output_dict=True, zero_division=0)
    matrix = confusion_matrix(truth_parts, pred_parts, labels=labels)
    out_dir.mkdir(parents=True, exist_ok=True)

    per_class = []
    for i, label in enumerate(labels):
        true_count = int(matrix[i, :].sum())
        predicted_count = int(matrix[:, i].sum())
        row = report[label]
        per_class.append({
            "class": label, "support": true_count, "predicted_count": predicted_count,
            "precision": row["precision"], "recall": row["recall"], "f1": row["f1-score"],
            "missed": int(true_count - matrix[i, i]),
        })
    per_class_df = pd.DataFrame(per_class).sort_values(["recall", "support"], ascending=[True, False])
    per_class_df.to_csv(out_dir / "per_class_diagnostics.csv", index=False)
    pd.DataFrame(matrix, index=labels, columns=labels).to_csv(out_dir / "confusion_matrix.csv")

    errors = []
    for i, actual in enumerate(labels):
        for j, predicted in enumerate(labels):
            if i != j and matrix[i, j] > 0:
                errors.append({"actual": actual, "predicted_as": predicted, "count": int(matrix[i, j])})
    errors.sort(key=lambda x: x["count"], reverse=True)
    pd.DataFrame(errors[:100]).to_csv(out_dir / "top_confusions.csv", index=False)

    summary = {
        "rows": len(truth_parts),
        "accuracy": float(report["accuracy"]),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "weighted_f1": float(report["weighted avg"]["f1-score"]),
        "classes": len(labels),
        "classes_with_zero_recall": [x["class"] for x in per_class if x["recall"] == 0],
        "top_confusions": errors[:20],
        "outputs": ["per_class_diagnostics.csv", "confusion_matrix.csv", "top_confusions.csv"],
        "note": "Rows are compared in file order. Ensure predictions were generated from this exact test.csv without reordering."
    }
    (out_dir / "diagnostic_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print("=" * 65)
    print("TRAWIQ SECURITY - ML V2 DIAGNOSTICS")
    print("=" * 65)
    print(f"Rows: {len(truth_parts):,} | Accuracy: {summary['accuracy']:.4%} | Macro F1: {summary['macro_f1']:.4%} | Weighted F1: {summary['weighted_f1']:.4%}")
    print("Zero-recall classes:", ", ".join(summary["classes_with_zero_recall"]) or "None")
    print("Top confusions:")
    for item in errors[:10]: print(f"  {item['actual']} -> {item['predicted_as']}: {item['count']:,}")
    print(f"Reports saved to: {out_dir}")
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--test", type=Path, default=DEFAULT_TEST)
    p.add_argument("--predictions", type=Path, default=DEFAULT_PRED)
    p.add_argument("--output-dir", type=Path, default=DEFAULT_OUT)
    a = p.parse_args(); run(a.test, a.predictions, a.output_dir)

if __name__ == "__main__": main()
