
from pathlib import Path
import pandas as pd

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "data" / "processed" / "splits" / "train.csv"
OUTPUT_DIR = BASE_DIR / "data" / "processed" / "shuffled"
OUTPUT_FILE = OUTPUT_DIR / "train_shuffled.csv"

CHUNK_SIZE = 50000
RANDOM_STATE = 42

def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"Training file not found: {INPUT_FILE}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Reading training dataset...")

    df = pd.read_csv(INPUT_FILE, low_memory=False)

    print(f"Original rows: {len(df):,}")
    print("Shuffling dataset...")

    df = df.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)

    print("Saving shuffled dataset...")

    df.to_csv(OUTPUT_FILE, index=False)

    print("\nSHUFFLING COMPLETED SUCCESSFULLY")
    print(f"Output: {OUTPUT_FILE}")
    print(f"Total rows: {len(df):,}")

if __name__ == "__main__":
    main()