"""AI detection engine used by the backend (and by the monitor in --local mode)."""
import joblib
import pandas as pd

from .config import MODEL_PATH, NUMERIC


def attack_type(f: dict) -> str:
    pk = max(float(f.get("packet_count", 0)), 1.0)
    syn_heavy = float(f.get("syn_count", 0)) >= 0.5 * pk
    if syn_heavy and pk >= 500:
        return "DoS (SYN flood)"
    if syn_heavy:
        return "Port scan / probe"
    return "Suspicious traffic"


def severity(prob: float) -> str:
    return "High" if prob >= 0.9 else "Medium" if prob >= 0.75 else "Low"


class Detector:
    def __init__(self, path=MODEL_PATH):
        bundle = joblib.load(path)          # raises FileNotFoundError if not trained yet
        self.model, self.features = bundle["model"], bundle["features"]
        self.name = bundle.get("name", "model")

    def predict(self, flows: list[dict]) -> list[dict]:
        df = pd.DataFrame(flows)
        missing = [c for c in self.features if c not in df.columns]
        if missing:
            raise ValueError(f"Missing features: {missing}")
        df = df[self.features].copy()
        for c in NUMERIC:
            df[c] = pd.to_numeric(df[c], errors="coerce")
        if df.isna().any().any():
            raise ValueError("Features contain non-numeric or empty values")
        probs = self.model.predict_proba(df)[:, 1]
        out = []
        for flow, p in zip(flows, probs):
            bad = p >= 0.5
            out.append({
                "label": "malicious" if bad else "normal",
                "is_attack": bool(bad),
                "probability": round(float(p), 4),
                "attack_type": attack_type(flow) if bad else None,
                "severity": severity(float(p)) if bad else None,
            })
        return out
