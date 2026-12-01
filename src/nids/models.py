from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline

from .preprocessing import build_preprocessor


def build_model(cfg: dict, X) -> Pipeline:
    mtype = cfg["model"]["type"]
    params = dict(cfg["model"].get(mtype, {}))
    if mtype == "random_forest":
        clf = RandomForestClassifier(
            random_state=cfg["data"]["random_state"], n_jobs=-1, **params
        )
    elif mtype == "mlp":
        params["hidden_layer_sizes"] = tuple(params.get("hidden_layer_sizes", (64, 32)))
        clf = MLPClassifier(random_state=cfg["data"]["random_state"], **params)
    elif mtype == "logistic_regression":
        clf = LogisticRegression(**params)
    else:
        raise ValueError(f"Unknown model type: {mtype}")
    return Pipeline([("prep", build_preprocessor(X)), ("clf", clf)])
