"""
AI-NIDS Live Dashboard
Run from the project root:
    streamlit run dashboard/app.py

Requires Windows Npcap in WinPcap API-compatible mode and an elevated terminal.
Only monitor networks you own or are authorised to test.
"""
from __future__ import annotations

import queue
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from nids.config import load_config
from nids.predict import load_model
from nids.realtime import flows_to_frame


st.set_page_config(
    page_title="AI-NIDS Live Monitor",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ AI Network Intrusion Detection System")
st.caption("Live packet monitoring and ML-based traffic scoring")


def put_latest(q: queue.Queue, item: dict) -> None:
    """Keep only recent snapshots so the dashboard never builds a backlog."""
    try:
        q.put_nowait(item)
    except queue.Full:
        try:
            q.get_nowait()
        except queue.Empty:
            pass
        try:
            q.put_nowait(item)
        except queue.Full:
            pass


def capture_worker(config_path: str | None, stop_event: threading.Event,
                   output_queue: queue.Queue) -> None:
    """Capture one window at a time and score source-IP aggregates."""
    try:
        from scapy.all import IP, TCP, UDP, sniff

        cfg = load_config(config_path)
        rt = cfg["realtime"]
        bundle = load_model(cfg)
        threshold = float(rt["alert_threshold"])
        window_seconds = float(rt["window_seconds"])
        interface = rt.get("interface")

        while not stop_event.is_set():
            flows = defaultdict(lambda: {
                "packets": 0, "bytes": 0, "syn": 0,
                "first": None, "last": None, "proto": "other", "ports": set()
            })

            def handle(pkt):
                if IP not in pkt:
                    return
                proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "other"
                source = pkt[IP].src
                flow = flows[source]
                now = float(pkt.time)
                flow["first"] = flow["first"] or now
                flow["last"] = now
                flow["packets"] += 1
                flow["bytes"] += len(pkt)
                flow["proto"] = proto
                if TCP in pkt:
                    flow["ports"].add(int(pkt[TCP].dport))
                    if int(pkt[TCP].flags) & 0x02:
                        flow["syn"] += 1
                elif UDP in pkt:
                    flow["ports"].add(int(pkt[UDP].dport))

            sniff(
                iface=interface,
                prn=handle,
                store=False,
                timeout=window_seconds,
                stop_filter=lambda _: stop_event.is_set(),
            )

            if stop_event.is_set():
                break
            if not flows:
                put_latest(output_queue, {
                    "kind": "snapshot", "timestamp": time.time(),
                    "rows": [], "packet_count": 0, "source_count": 0,
                    "alert_count": 0,
                })
                continue

            frame, source_keys = flows_to_frame(flows)
            X = frame[bundle["features"]]
            probabilities = bundle["model"].predict_proba(X)[:, 1]

            rows = []
            for source, probability, (_, features) in zip(
                source_keys, probabilities, frame.iterrows()
            ):
                p = float(probability)
                rows.append({
                    "source_ip": source,
                    "protocol": features["protocol_type"],
                    "packets": int(features["packet_count"]),
                    "bytes": int(features["src_bytes"]),
                    "syn_count": int(features["syn_count"]),
                    "attack_probability": p,
                    "status": "ATTACK" if p >= threshold else "NORMAL",
                })

            put_latest(output_queue, {
                "kind": "snapshot",
                "timestamp": time.time(),
                "rows": rows,
                "packet_count": sum(r["packets"] for r in rows),
                "source_count": len(rows),
                "alert_count": sum(r["status"] == "ATTACK" for r in rows),
            })

    except Exception as exc:
        put_latest(output_queue, {"kind": "error", "message": str(exc)})


def stop_monitoring():
    stop_event = st.session_state.get("stop_event")
    if stop_event:
        stop_event.set()
    st.session_state["running"] = False


with st.sidebar:
    st.header("Monitor settings")
    config_file = st.text_input("Config file", value="config.yaml")
    st.caption("Run this app from your project root folder.")
    st.divider()
    st.write("**Current project settings**")
    try:
        sidebar_cfg = load_config(config_file)
        st.write(f"Interface: `{sidebar_cfg['realtime'].get('interface') or 'Default'}`")
        st.write(f"Window: `{sidebar_cfg['realtime']['window_seconds']} seconds`")
        st.write(f"Alert threshold: `{sidebar_cfg['realtime']['alert_threshold']}`")
        st.write(f"Model: `{sidebar_cfg['model']['path']}`")
    except Exception as exc:
        st.error(f"Could not read config: {exc}")

    start = st.button(
        "▶ Start monitoring",
        type="primary",
        use_container_width=True,
        disabled=st.session_state.get("running", False),
    )
    stop = st.button(
        "■ Stop monitoring",
        use_container_width=True,
        disabled=not st.session_state.get("running", False),
    )

if "running" not in st.session_state:
    st.session_state.running = False
if "snapshots" not in st.session_state:
    st.session_state.snapshots = []
if "latest_rows" not in st.session_state:
    st.session_state.latest_rows = pd.DataFrame()
if "monitor_queue" not in st.session_state:
    st.session_state.monitor_queue = queue.Queue(maxsize=3)

if start:
    q = st.session_state.monitor_queue
    # Clear stale messages from a previous run.
    while True:
        try:
            q.get_nowait()
        except queue.Empty:
            break
    event = threading.Event()
    worker = threading.Thread(
        target=capture_worker,
        args=(config_file, event, q),
        daemon=True,
    )
    st.session_state.stop_event = event
    st.session_state.worker = worker
    st.session_state.running = True
    worker.start()
    st.rerun()

if stop:
    stop_monitoring()
    st.rerun()


@st.fragment(run_every="2s")
def live_panel():
    q = st.session_state.monitor_queue
    latest_error = None

    while True:
        try:
            item = q.get_nowait()
        except queue.Empty:
            break
        if item.get("kind") == "error":
            latest_error = item.get("message", "Unknown monitoring error")
            st.session_state.running = False
        else:
            st.session_state.latest_rows = pd.DataFrame(item["rows"])
            history = st.session_state.snapshots
            history.append({
                "time": pd.to_datetime(item["timestamp"], unit="s"),
                "packets": item["packet_count"],
                "sources": item["source_count"],
                "alerts": item["alert_count"],
            })
            st.session_state.snapshots = history[-60:]

    if latest_error:
        st.error(
            "Monitoring stopped because of an error: "
            f"{latest_error}\n\n"
            "Check Npcap installation, run the terminal as Administrator, "
            "confirm the network interface, and verify that the model exists."
        )

    status = "LIVE" if st.session_state.running else "STOPPED"
    st.markdown(f"**Monitoring status:** `{status}`")
    rows = st.session_state.latest_rows
    history = pd.DataFrame(st.session_state.snapshots)

    if not history.empty:
        latest = history.iloc[-1]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Packets (latest window)", int(latest["packets"]))
        c2.metric("Source IPs (latest window)", int(latest["sources"]))
        c3.metric("Alerts (latest window)", int(latest["alerts"]))
        c4.metric("Windows recorded", len(history))

        left, right = st.columns(2)
        with left:
            st.subheader("Traffic over time")
            st.plotly_chart(
                px.line(history, x="time", y="packets", markers=True,
                        title="Packets per monitoring window"),
                use_container_width=True,
            )
        with right:
            st.subheader("Alerts over time")
            st.plotly_chart(
                px.bar(history, x="time", y="alerts",
                       title="Attack alerts per monitoring window"),
                use_container_width=True,
            )

    st.subheader("Latest source-IP predictions")
    if rows.empty:
        st.info("No IP traffic has been scored yet. Start monitoring and generate authorised network traffic.")
    else:
        display = rows.sort_values("attack_probability", ascending=False)
        st.dataframe(
            display.style.format({"attack_probability": "{:.1%}"}),
            use_container_width=True,
            hide_index=True,
        )
        chart = display.copy()
        st.plotly_chart(
            px.bar(
                chart,
                x="source_ip",
                y="attack_probability",
                color="status",
                hover_data=["protocol", "packets", "bytes", "syn_count"],
                title="Model attack probability by source IP",
                range_y=[0, 1],
            ),
            use_container_width=True,
        )

    st.caption(
        "Predictions are model scores for the features extracted in each time window. "
        "They are not proof that a device is malicious."
    )


live_panel()
