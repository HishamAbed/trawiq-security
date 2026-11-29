TRAWIQ Security - ML V2 Predictor patch


1) Activate your project venv in PowerShell:
   .\.venv\Scripts\Activate.ps1

2) Install dependencies if pandas is missing:
   python -m pip install pandas numpy scikit-learn joblib

3) Copy the contents of this patch ZIP into the project root, allowing overwrite:
   - ml_models\predict.py
   - tests\test_ml_predict_v2.py

4) Run the tests:
   python -m unittest tests.test_ml_predict_v2 -v

5) Run the prediction on test split:
   python -m ml_models.predict --input data/processed/splits/test.csv --output data/processed/ml_predictions_v2.csv

This patch does not retrain or replace the existing model/scaler/classes artifacts.
