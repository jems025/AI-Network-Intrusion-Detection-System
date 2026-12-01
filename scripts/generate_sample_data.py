"""Create a synthetic traffic dataset so the pipeline runs end-to-end.
Replace data/raw/traffic.csv with a real dataset (NSL-KDD, CIC-IDS2017, UNSW-NB15) for real work.
"""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

rng = np.random.default_rng(42)


def make(n, kind):
    if kind == "normal":
        return pd.DataFrame({
            "protocol_type": rng.choice(["tcp", "udp", "other"], n, p=[0.7, 0.25, 0.05]),
            "duration": rng.exponential(2.0, n),
            "src_bytes": rng.lognormal(7, 1, n),
            "dst_bytes": rng.lognormal(7.5, 1, n),
            "packet_count": rng.poisson(20, n),
            "syn_count": rng.poisson(1, n),
            "avg_packet_size": rng.normal(600, 150, n).clip(40),
            "unique_dst_ports": rng.poisson(2, n) + 1,
        })
    if kind == "dos":
        return pd.DataFrame({
            "protocol_type": rng.choice(["tcp", "udp"], n, p=[0.8, 0.2]),
            "duration": rng.exponential(0.3, n),
            "src_bytes": rng.lognormal(6, 0.8, n),
            "dst_bytes": rng.lognormal(2, 1, n),
            "packet_count": rng.poisson(900, n),
            "syn_count": rng.poisson(700, n),
            "avg_packet_size": rng.normal(60, 15, n).clip(40),
            "unique_dst_ports": rng.poisson(1, n) + 1,
        })
    return pd.DataFrame({  # probe / port scan
        "protocol_type": rng.choice(["tcp", "udp"], n, p=[0.9, 0.1]),
        "duration": rng.exponential(1.0, n),
        "src_bytes": rng.lognormal(4, 0.5, n),
        "dst_bytes": rng.lognormal(2, 0.8, n),
        "packet_count": rng.poisson(120, n),
        "syn_count": rng.poisson(110, n),
        "avg_packet_size": rng.normal(54, 8, n).clip(40),
        "unique_dst_ports": rng.poisson(80, n) + 10,
    })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=10000)
    ap.add_argument("--out", default="data/raw/traffic.csv")
    a = ap.parse_args()
    parts = []
    for kind, share in [("normal", 0.7), ("dos", 0.15), ("probe", 0.15)]:
        d = make(int(a.rows * share), kind)
        d["label"] = kind
        parts.append(d)
    df = pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(a.out, index=False)
    print(f"Wrote {len(df)} rows -> {a.out}")


if __name__ == "__main__":
    main()
