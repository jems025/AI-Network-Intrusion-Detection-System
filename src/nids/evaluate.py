import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (
    ConfusionMatrixDisplay, accuracy_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)


def evaluate(model, X_test, y_test, metrics_path, cm_path) -> dict:
    y_pred = model.predict(X_test)
    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1": f1_score(y_test, y_pred, zero_division=0),
    }
    if hasattr(model, "predict_proba"):
        metrics["roc_auc"] = roc_auc_score(y_test, model.predict_proba(X_test)[:, 1])
    metrics["report"] = classification_report(
        y_test, y_pred, target_names=["normal", "attack"], output_dict=True, zero_division=0
    )
    Path(metrics_path).parent.mkdir(parents=True, exist_ok=True)
    Path(cm_path).parent.mkdir(parents=True, exist_ok=True)
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2)

    cm = confusion_matrix(y_test, y_pred)
    ConfusionMatrixDisplay(cm, display_labels=["normal", "attack"]).plot(cmap="Blues")
    plt.title("NIDS Confusion Matrix")
    plt.savefig(cm_path, dpi=150, bbox_inches="tight")
    plt.close()
    return metrics
