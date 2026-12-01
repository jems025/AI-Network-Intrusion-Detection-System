"""Batch inference:  python -m nids.predict --input new_traffic.csv --output preds.csv"""
import argparse

import joblib
import pandas as pd

from .config import load_config, resolve


def load_model(cfg):
    return joblib.load(resolve(cfg["model"]["path"]))


def predict_df(bundle, df: pd.DataFrame) -> pd.DataFrame:
    X = df[bundle["features"]]
    out = df.copy()
    out["attack_probability"] = bundle["model"].predict_proba(X)[:, 1]
    out["prediction"] = bundle["model"].predict(X)
    out["prediction"] = out["prediction"].map({0: "normal", 1: "attack"})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", default="predictions.csv")
    ap.add_argument("--config", default=None)
    args = ap.parse_args()
    cfg = load_config(args.config)
    result = predict_df(load_model(cfg), pd.read_csv(args.input))
    result.to_csv(args.output, index=False)
    print(result["prediction"].value_counts().to_string())
    print(f"Saved -> {args.output}")


if __name__ == "__main__":
    main()
