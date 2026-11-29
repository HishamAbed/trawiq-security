TRAWIQ SECURITY - FUNCTION 4
V3 FINAL TEST EVALUATION BUNDLE

INSTALL
1. Extract this ZIP.
2. Copy ml_models/evaluate_v3.py into your project's ml_models folder.
3. Activate your existing .venv.
4. Run from the project root:

   python -m ml_models.evaluate_v3

DEFAULT INPUTS
- data/processed/splits/test.csv
- ml_models/saved/v3/sgd_model_v3.pkl
- ml_models/saved/v3/scaler_v3.pkl
- ml_models/saved/v3/classes_v3.json

OUTPUTS
Created under data/processed/ml_evaluation_v3:
- evaluation_summary_v3.json
- classification_report_v3.csv
- confusion_matrix_v3.csv
- v3_test_predictions.csv

IMPORTANT
- This script only evaluates. It does not train or modify V2/V3 artifacts.
- It reads the existing test split in chunks.
- Do not use the test results to tune or select another model. The test split is reserved for final reporting.
- If your scaler does not contain feature_names_in_, the script falls back to the V2 feature_schema_v2.json.
