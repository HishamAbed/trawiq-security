TRAWIQ SECURITY - FUNCTION 4 / V4 TRAINING

WHAT THIS PATCH DOES
- Adds ml_models/train_v4.py.
- Creates a stratified validation split from the training CSV only.
- Trains three conservative class-weight candidates using shuffled incremental SGD.
- Selects the candidate by validation Macro F1.
- Saves all V4 artifacts under ml_models/saved/v4.
- Does not modify V2 or V3 and does not read the final test split.

INSTALL
1. Extract this ZIP.
2. Copy ml_models/train_v4.py into your project's ml_models folder.
3. From the project root, activate .venv.
4. Run:
   python -m ml_models.train_v4

EXPECTED OUTPUT FILES
ml_models/saved/v4/
- sgd_model_v4.pkl
- scaler_v4.pkl
- classes_v4.json
- validation_report_v4.json
- validation_confusion_matrix_v4.csv

IMPORTANT DISK SPACE
The script creates temporary shuffled CSV chunks under:
ml_models/saved/v4_temp_chunks
They can require substantial free disk space (roughly comparable to another copy of the training subset). The script removes this directory after successful training. If training fails, it preserves the directory for inspection and will refuse to overwrite it on a retry.

SAFETY
- It refuses to overwrite an existing V4 directory or temp directory.
- It does not train on the test set.
- V4 is an experiment, not a production-ready NIDS model.
- Direct integration remains blocked until the 69 CIC-style features are mapped correctly from the current 37-feature flow extractor.
