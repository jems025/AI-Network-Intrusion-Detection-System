import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nids.config import load_config  # noqa: E402
from nids.models import build_model  # noqa: E402


def _toy():
    rng = np.random.default_rng(0)
    X = pd.DataFrame({
        "protocol_type": rng.choice(["tcp", "udp"], 200),
        "packet_count": np.r_[rng.poisson(10, 100), rng.poisson(500, 100)],
    })
    y = np.r_[np.zeros(100), np.ones(100)].astype(int)
    return X, y


def test_model_learns_simple_signal():
    cfg = load_config()
    X, y = _toy()
    model = build_model(cfg, X).fit(X, y)
    assert (model.predict(X) == y).mean() > 0.95


def test_predict_proba_shape():
    cfg = load_config()
    X, y = _toy()
    model = build_model(cfg, X).fit(X, y)
    assert model.predict_proba(X).shape == (len(X), 2)
