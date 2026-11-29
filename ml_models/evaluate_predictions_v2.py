"""Evaluate V2 predictions against the original test CSV labels."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score


def evaluate(test_csv: Path, predictions_csv: Path, output_dir: Path) -> dict:
    if not test_csv.is_file():
        raise FileNotFoundError(f"Test CSV not found: {test_csv}")
    if not predictions_csv.is_file():
        raise FileNotFoundError(f"Predictions CSV not found: {predictions_csv}")

    truth_df = pd.read_csv(test_csv, usecols=["Label"])
    pred_df = pd.read_csv(predictions_csv, usecols=["predicted_label"])
    if len(truth_df) != len(pred_df):
        raise ValueError(f"Row count mismatch: test={len(truth_df):,}, predictions={len(pred_df):,}. Ensure predictions were produced from this exact test file in original order.")

    y_true = truth_df["Label"].astype(str).str.strip()
    y_pred = pred_df["predicted_label"].astype(str).str.strip()
    labels = sorted(set(y_true) | set(y_pred))

    report = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    summary = {
        "rows_evaluated": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "labels": labels,
        "classification_report": report,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "evaluation_summary_v2.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    pd.DataFrame(confusion_matrix(y_true, y_pred, labels=labels), index=labels, columns=labels).to_csv(output_dir / "confusion_matrix_v2.csv", encoding="utf-8")
    pd.DataFrame(report).T.to_csv(output_dir / "classification_report_v2.csv", encoding="utf-8")

    print("=" * 65)
    print("TRAWIQ SECURITY - ML V2 PREDICTION EVALUATION")
    print("=" * 65)
    print(f"Rows evaluated : {summary['rows_evaluated']:,}")
    print(f"Accuracy      : {summary['accuracy']:.4%}")
    print(f"Weighted F1   : {summary['weighted_f1']:.4%}")
    print(f"Macro F1      : {summary['macro_f1']:.4%}")
    print("\nClass metrics:")
    print(classification_report(y_true, y_pred, labels=labels, zero_division=0))
    print(f"\nReports saved to: {output_dir}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate V2 prediction output against test labels")
    parser.add_argument("--test", default="data/processed/splits/test.csv", help="Test CSV with Label column")
    parser.add_argument("--predictions", default="data/processed/ml_predictions_v2.csv", help="Prediction CSV with predicted_label column")
    parser.add_argument("--output-dir", default="data/processed/ml_evaluation_v2", help="Folder for evaluation reports")
    args = parser.parse_args()
    evaluate(Path(args.test), Path(args.predictions), Path(args.output_dir))


if __name__ == "__main__":
    main()
