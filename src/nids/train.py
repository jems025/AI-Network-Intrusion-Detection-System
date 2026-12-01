"""Train the detector:  python -m nids.train [--config config.yaml]"""
import argparse

import joblib
from sklearn.model_selection import train_test_split

from .config import load_config, resolve
from .data_loader import load_dataset
from .evaluate import evaluate
from .models import build_model


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None)
    args = ap.parse_args()
    cfg = load_config(args.config)
    d = cfg["data"]

    X, y = load_dataset(resolve(d["raw_path"]), d["label_column"], d["normal_label"])
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=d["test_size"], stratify=y, random_state=d["random_state"]
    )
    print(f"Train: {len(X_tr)} rows | Test: {len(X_te)} rows | Attack ratio: {y.mean():.2%}")

    model = build_model(cfg, X_tr)
    model.fit(X_tr, y_tr)

    model_path = resolve(cfg["model"]["path"])
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": list(X.columns)}, model_path)
    print(f"Saved model -> {model_path}")

    m = evaluate(model, X_te, y_te,
                 resolve(cfg["reports"]["metrics_path"]),
                 resolve(cfg["reports"]["confusion_matrix_path"]))
    print({k: round(v, 4) for k, v in m.items() if k != "report"})


if __name__ == "__main__":
    main()
