"""Train and compare several models, keep the best one.
   python -m ml_engine.train [--model random_forest|decision_tree|logistic_regression|knn]
"""
import argparse
import json

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import Pipeline
from sklearn.tree import DecisionTreeClassifier

from .config import DATA_RAW, FEATURES, MODEL_PATH, RANDOM_STATE, REPORTS, TEST_SIZE
from .evaluate import compute_metrics, save_confusion_matrix
from .preprocessing import build_preprocessor, load_dataset


def candidates():
    return {
        "random_forest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=RANDOM_STATE),
        "decision_tree": DecisionTreeClassifier(
            max_depth=12, class_weight="balanced", random_state=RANDOM_STATE),
        "logistic_regression": LogisticRegression(max_iter=1000, class_weight="balanced"),
        "knn": KNeighborsClassifier(n_neighbors=5, n_jobs=-1),
    }


def make_pipeline(estimator) -> Pipeline:
    return Pipeline([("prep", build_preprocessor()), ("clf", estimator)])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", choices=list(candidates()), help="train one model only")
    ap.add_argument("--data", default=str(DATA_RAW))
    args = ap.parse_args()

    X, y = load_dataset(args.data)
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE)
    print(f"Train {len(X_tr)} | Test {len(X_te)} | Malicious ratio {y.mean():.1%}\n")

    results, fitted = {}, {}
    for name, est in candidates().items():
        if args.model and name != args.model:
            continue
        pipe = make_pipeline(est).fit(X_tr, y_tr)
        fitted[name], results[name] = pipe, compute_metrics(pipe, X_te, y_te)

    table = pd.DataFrame(results).T.round(4).sort_values(["f1", "recall"], ascending=False)
    print(table.to_string())
    best = table.index[0]
    print(f"\nBest model: {best}")

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": fitted[best], "features": FEATURES, "name": best,
                 "metrics": results[best]}, MODEL_PATH)
    REPORTS.mkdir(parents=True, exist_ok=True)
    table.to_csv(REPORTS / "model_comparison.csv")
    (REPORTS / "metrics.json").write_text(json.dumps({"best": best, "results": results}, indent=2))
    save_confusion_matrix(fitted[best], X_te, y_te, REPORTS / "figures" / "confusion_matrix.png",
                          f"Confusion Matrix - {best}")
    print(f"Saved model -> {MODEL_PATH}")


if __name__ == "__main__":
    main()
