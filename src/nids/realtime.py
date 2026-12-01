"""Live monitoring (requires scapy + admin/root):  sudo -E python -m nids.realtime

Aggregates packets per source IP in fixed windows and scores each with the model.
Features match the sample dataset from scripts/generate_sample_data.py.
If you train on a different dataset, adapt `flows_to_frame` to produce its features.
Only monitor networks you own or are authorised to test.
"""
import argparse
import time
from collections import defaultdict

import pandas as pd

from .config import load_config
from .predict import load_model


def flows_to_frame(flows: dict):
    rows, keys = [], []
    for key, f in flows.items():
        n = f["packets"]
        rows.append({
            "protocol_type": f["proto"],
            "duration": max(f["last"] - f["first"], 1e-6),
            "src_bytes": f["bytes"],
            "dst_bytes": 0,
            "packet_count": n,
            "syn_count": f["syn"],
            "avg_packet_size": f["bytes"] / max(n, 1),
            "unique_dst_ports": len(f["ports"]),
        })
        keys.append(key)
    return pd.DataFrame(rows), keys


def main():
    from scapy.all import IP, TCP, UDP, sniff  # imported lazily

    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None)
    args = ap.parse_args()
    cfg = load_config(args.config)
    rt = cfg["realtime"]
    bundle = load_model(cfg)

    flows = defaultdict(lambda: {"packets": 0, "bytes": 0, "syn": 0, "first": None,
                                 "last": None, "proto": "other", "ports": set()})

    def handle(pkt):
        if IP not in pkt:
            return
        proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "other"
        f = flows[pkt[IP].src]
        now = float(pkt.time)
        f["first"] = f["first"] or now
        f["last"] = now
        f["packets"] += 1
        f["bytes"] += len(pkt)
        f["proto"] = proto
        if TCP in pkt:
            f["ports"].add(pkt[TCP].dport)
            if int(pkt[TCP].flags) & 0x02:
                f["syn"] += 1
        elif UDP in pkt:
            f["ports"].add(pkt[UDP].dport)

    print("Monitoring... Ctrl+C to stop")
    while True:
        flows.clear()
        sniff(iface=rt["interface"], prn=handle, store=False, timeout=rt["window_seconds"])
        if not flows:
            continue
        frame, keys = flows_to_frame(flows)
        probs = bundle["model"].predict_proba(frame[bundle["features"]])[:, 1]
        for src, p in zip(keys, probs):
            if p >= rt["alert_threshold"]:
                print(f"[ALERT] {time.strftime('%H:%M:%S')} source={src} attack_prob={p:.2f}")


if __name__ == "__main__":
    main()
