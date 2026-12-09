"""Find/prepare datasets and map them to the shared feature schema.

  python -m ml_engine.prepare_dataset --source synthetic --rows 20000
  python -m ml_engine.prepare_dataset --source cic --input path/to/CICIDS2017_csv_folder

Real dataset sources: CIC-IDS2017 (unb.ca/cic/datasets/ids-2017.html), UNSW-NB15, NSL-KDD.
"""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from .config import DATA_RAW, FEATURES, LABEL_COLUMN, NORMAL_LABEL, NUMERIC

rng = np.random.default_rng(42)


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Remove inf/NaN/duplicates and impossible negative values."""
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    for c in NUMERIC:
        df = df[df[c] >= 0]
    return df.reset_index(drop=True)


def _synthetic_class(n, kind):
    if kind == "normal":
        proto = rng.choice(["tcp", "udp", "other"], n, p=[0.7, 0.25, 0.05])
        pk = rng.poisson(20, n) + 2
        avg = rng.normal(600, 200, n).clip(60, 1400)
        frac = rng.uniform(0.2, 0.8, n)
        syn = np.where(proto == "tcp", rng.integers(1, 3, n), 0)
        dur = rng.exponential(2.0, n).clip(0.01, 5)
    elif kind == "dos":      # SYN flood
        proto = rng.choice(["tcp", "udp"], n, p=[0.9, 0.1])
        pk = rng.poisson(900, n) + 100
        avg = rng.normal(60, 8, n).clip(40, 80)
        frac = rng.uniform(0.95, 1.0, n)
        syn = (pk * rng.uniform(0.8, 1.0, n)).astype(int)
        dur = rng.exponential(1.5, n).clip(0.01, 5)
    else:                    # probe / port scan
        proto = rng.choice(["tcp", "udp"], n, p=[0.95, 0.05])
        pk = rng.poisson(120, n) + 20
        avg = rng.normal(56, 6, n).clip(40, 90)
        frac = rng.uniform(0.7, 0.9, n)
        syn = (pk * rng.uniform(0.7, 0.95, n)).astype(int)
        dur = rng.exponential(2.0, n).clip(0.01, 5)
    total = pk * avg
    return pd.DataFrame({
        "protocol_type": proto, "duration": dur,
        "src_bytes": (total * frac).round(), "dst_bytes": (total * (1 - frac)).round(),
        "packet_count": pk, "syn_count": syn, "avg_packet_size": avg.round(2),
        LABEL_COLUMN: kind,
    })


def synthetic(rows: int) -> pd.DataFrame:
    parts = [_synthetic_class(int(rows * s), k)
             for k, s in [("normal", 0.7), ("dos", 0.15), ("probe", 0.15)]]
    return pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)


def from_cic(folder: str, max_rows: int) -> pd.DataFrame:
    """Map CIC-IDS2017 'MachineLearningCVE'/'TrafficLabelling' CSVs to the shared schema."""
    files = sorted(Path(folder).glob("*.csv"))
    if not files:
        raise SystemExit(f"No CSV files found in {folder}")
    raw = pd.concat((pd.read_csv(f, encoding="latin-1", low_memory=False) for f in files))
    raw.columns = [c.strip() for c in raw.columns]
    need = ["Protocol", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "SYN Flag Count", "Label"]
    missing = [c for c in need if c not in raw.columns]
    if missing:
        raise SystemExit(f"Missing CIC-IDS2017 columns: {missing}")
    pk = raw["Total Fwd Packets"] + raw["Total Backward Packets"]
    fwd, bwd = raw["Total Length of Fwd Packets"], raw["Total Length of Bwd Packets"]
    label = raw["Label"].astype(str).str.strip().str.lower()
    df = pd.DataFrame({
        "protocol_type": raw["Protocol"].map({6: "tcp", 17: "udp"}).fillna("other"),
        "duration": raw["Flow Duration"] / 1e6,           # microseconds -> seconds
        "src_bytes": fwd, "dst_bytes": bwd, "packet_count": pk,
        "syn_count": raw["SYN Flag Count"],
        "avg_packet_size": (fwd + bwd) / pk.replace(0, np.nan),
        LABEL_COLUMN: label.where(label != "benign", NORMAL_LABEL),
    })
    df = clean(df)
    return df.sample(min(len(df), max_rows), random_state=42)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["synthetic", "cic"], default="synthetic")
    ap.add_argument("--input", help="folder with CIC-IDS2017 CSV files")
    ap.add_argument("--rows", type=int, default=20000)
    ap.add_argument("--max-rows", type=int, default=200000)
    ap.add_argument("--out", default=str(DATA_RAW))
    a = ap.parse_args()
    df = clean(synthetic(a.rows)) if a.source == "synthetic" else from_cic(a.input, a.max_rows)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df[FEATURES + [LABEL_COLUMN]].to_csv(a.out, index=False)
    print(f"Saved {len(df)} rows -> {a.out}")
    print(df[LABEL_COLUMN].value_counts().to_string())


if __name__ == "__main__":
    main()
