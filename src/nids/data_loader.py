import numpy as np
import pandas as pd


def load_dataset(path, label_column: str, normal_label: str):
    """Load a CSV and return (X, y) with y binary: 0 = normal, 1 = attack."""
    df = pd.read_csv(path)
    df.columns = [c.strip() for c in df.columns]
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    if label_column not in df.columns:
        raise ValueError(f"Label column '{label_column}' not found in {path}")
    labels = df[label_column].astype(str).str.strip().str.lower()
    y = (labels != normal_label.lower()).astype(int)
    X = df.drop(columns=[label_column])
    return X, y
