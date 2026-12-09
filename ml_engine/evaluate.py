from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score, f1_score,
                             precision_score, recall_score, roc_auc_score)


def compute_metrics(model, X, y) -> dict:
    pred = model.predict(X)
    m = {"accuracy": accuracy_score(y, pred),
         "precision": precision_score(y, pred, zero_division=0),
         "recall": recall_score(y, pred, zero_division=0),
         "f1": f1_score(y, pred, zero_division=0)}
    if hasattr(model, "predict_proba"):
        m["roc_auc"] = roc_auc_score(y, model.predict_proba(X)[:, 1])
    return {k: float(v) for k, v in m.items()}


def save_confusion_matrix(model, X, y, path, title="Confusion Matrix"):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    ConfusionMatrixDisplay.from_predictions(
        y, model.predict(X), display_labels=["normal", "malicious"], cmap="Blues")
    plt.title(title)
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
