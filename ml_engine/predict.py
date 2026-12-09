"""Batch prediction:  python -m ml_engine.predict --input flows.csv --output preds.csv"""
import argparse

import pandas as pd

from .detector import Detector


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", default="predictions.csv")
    a = ap.parse_args()
    df = pd.read_csv(a.input)
    res = pd.DataFrame(Detector().predict(df.to_dict("records")))
    out = pd.concat([df, res], axis=1)
    out.to_csv(a.output, index=False)
    print(out["label"].value_counts().to_string())
    print(f"Saved -> {a.output}")


if __name__ == "__main__":
    main()
