from pathlib import Path
import pandas as pd
import joblib
import json
import sys

# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_DIR = BASE_DIR / "ml_models" / "saved" / "v3"

MODEL_FILE = MODEL_DIR / "sgd_model_v3.pkl"
SCALER_FILE = MODEL_DIR / "scaler_v3.pkl"
CLASSES_FILE = MODEL_DIR / "classes_v3.json"

DEFAULT_INPUT = (
    BASE_DIR / "data" / "processed" / "splits" / "test.csv"
)

OUTPUT_DIR = BASE_DIR / "ml_models" / "predictions"

CHUNK_SIZE = 50000
TARGET_COLUMN = "Label"
DUPLICATE_COLUMN = "Fwd Header Length.1"


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 55)
    print("TRAWIQ SECURITY - V3 PREDICTION")
    print("=" * 55)

    # Select input file
    input_file = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else DEFAULT_INPUT
    )

    if not input_file.is_absolute():
        input_file = BASE_DIR / input_file

    if not input_file.exists():
        raise FileNotFoundError(
            f"Input file not found: {input_file}"
        )

    # Check model files
    for file in [
        MODEL_FILE,
        SCALER_FILE,
        CLASSES_FILE
    ]:
        if not file.exists():
            raise FileNotFoundError(
                f"Required file not found: {file}"
            )

    print("\nLoading V3 model and scaler...")

    model = joblib.load(MODEL_FILE)
    scaler = joblib.load(SCALER_FILE)

    with open(
        CLASSES_FILE,
        "r",
        encoding="utf-8"
    ) as f:
        classes = json.load(f)

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    output_file = OUTPUT_DIR / "predictions_v3.csv"

    if output_file.exists():
        output_file.unlink()

    print("Model loaded successfully.")
    print(f"Number of classes: {len(classes)}")

    total_samples = 0
    first_batch = True

    print("\nStarting prediction...")

    for batch_number, chunk in enumerate(
        pd.read_csv(
            input_file,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ),
        start=1
    ):

        original_labels = None

        if TARGET_COLUMN in chunk.columns:
            original_labels = (
                chunk[TARGET_COLUMN]
                .astype(str)
                .reset_index(drop=True)
            )

        features = chunk.drop(
            columns=[
                TARGET_COLUMN,
                DUPLICATE_COLUMN
            ],
            errors="ignore"
        )

        # Match exact training feature order
        if hasattr(scaler, "feature_names_in_"):

            expected_features = list(
                scaler.feature_names_in_
            )

            missing = (
                set(expected_features)
                - set(features.columns)
            )

            if missing:
                raise ValueError(
                    f"Missing features: {sorted(missing)}"
                )

            features = features[expected_features]

        if features.shape[1] != scaler.n_features_in_:
            raise ValueError(
                f"Expected {scaler.n_features_in_} features, "
                f"but received {features.shape[1]}"
            )

        features = features.apply(
            pd.to_numeric,
            errors="raise"
        )

        scaled_features = scaler.transform(features)

        predictions = model.predict(scaled_features)

        result = pd.DataFrame({
            "Predicted_Label": predictions
        })

        if original_labels is not None:
            result.insert(
                0,
                "Actual_Label",
                original_labels
            )

        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(
                scaled_features
            )

            result["Confidence"] = (
                probabilities.max(axis=1)
            )

        result.to_csv(
            output_file,
            mode="w" if first_batch else "a",
            header=first_batch,
            index=False
        )

        first_batch = False
        total_samples += len(chunk)

        print(
            f"Batch {batch_number}: "
            f"{len(chunk):,} samples predicted"
        )

    print("\n" + "=" * 55)
    print("V3 PREDICTION COMPLETED SUCCESSFULLY")
    print("=" * 55)

    print(f"Total samples: {total_samples:,}")
    print(f"Output file: {output_file}")


if __name__ == "__main__":
    main()