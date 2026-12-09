import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from .config import CATEGORICAL, FEATURES, LABEL_COLUMN, NORMAL_LABEL, NUMERIC


def load_dataset(path):
    """Return (X, y). y: 0 = normal, 1 = malicious."""
    df = pd.read_csv(path)
    df.columns = [c.strip() for c in df.columns]
    missing = [c for c in FEATURES + [LABEL_COLUMN] if c not in df.columns]
    if missing:
        raise SystemExit(f"{path} lacks columns {missing}. Run: python -m ml_engine.prepare_dataset")
    df = df.dropna()
    y = (df[LABEL_COLUMN].astype(str).str.strip().str.lower() != NORMAL_LABEL).astype(int)
    return df[FEATURES], y


def build_preprocessor() -> ColumnTransformer:
    """Scale numeric features, one-hot encode categorical ones."""
    return ColumnTransformer([
        ("num", StandardScaler(), NUMERIC),
        ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
    ])
