"""
AI-NIDS Dashboard
Run from the project root:
    python -m streamlit run dashboard/app.py

Local live capture requires Npcap on Windows and an elevated terminal.
PCAP upload works with authorised capture files and does not require live capture privileges.
Only monitor networks and analyse captures you own or are authorised to inspect.
"""
from __future__ import annotations

import io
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
    page_title="AI-NIDS Monitor",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ AI Network Intrusion Detection System")
st.caption("Local live packet monitoring and ML-based PCAP analysis")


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


def empty_flows():
    return defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "syn": 0,
            "first": None,
            "last": None,
            "proto": "other",
            "ports": set(),
        }
    )


def add_packet_to_flows(pkt, flows, IP, TCP, UDP) -> None:
    """Aggregate IPv4 packets by source IP, matching realtime.py features."""
    if IP not in pkt:
        return

    proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "other"
    source = pkt[IP].src
    flow = flows[source]
    now = float(pkt.time)

    if flow["first"] is None:
        flow["first"] = now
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


def score_flows(flows, bundle, threshold: float) -> pd.DataFrame:
    """Convert packet aggregates to the trained feature schema and score them."""
    if not flows:
        return pd.DataFrame()

    frame, source_keys = flows_to_frame(flows)
    required_features = list(bundle["features"])
    missing = [name for name in required_features if name not in frame.columns]
    if missing:
        raise ValueError(
            "The trained model expects features that packet extraction does not "
            f"currently create: {missing}. Available extracted features: "
            f"{list(frame.columns)}"
        )

    probabilities = bundle["model"].predict_proba(frame[required_features])[:, 1]
    rows = []
    for source, probability, (_, features) in zip(
        source_keys, probabilities, frame.iterrows()
    ):
        p = float(probability)
        rows.append(
            {
                "source_ip": source,
                "protocol": features["protocol_type"],
                "packets": int(features["packet_count"]),
                "bytes": int(features["src_bytes"]),
                "syn_count": int(features["syn_count"]),
                "attack_probability": p,
                "status": "ATTACK" if p >= threshold else "NORMAL",
            }
        )
    return pd.DataFrame(rows)


def capture_worker(
    config_path: str | None,
    stop_event: threading.Event,
    output_queue: queue.Queue,
) -> None:
    """Capture local traffic in fixed windows and score source-IP aggregates."""
    try:
        from scapy.all import IP, TCP, UDP, sniff

        cfg = load_config(config_path)
        rt = cfg["realtime"]
        bundle = load_model(cfg)
        threshold = float(rt["alert_threshold"])
        window_seconds = float(rt["window_seconds"])
        interface = rt.get("interface")

        while not stop_event.is_set():
            flows = empty_flows()

            sniff(
                iface=interface,
                prn=lambda pkt: add_packet_to_flows(pkt, flows, IP, TCP, UDP),
                store=False,
                timeout=window_seconds,
                stop_filter=lambda _: stop_event.is_set(),
            )

            if stop_event.is_set():
                break

            if not flows:
                put_latest(
                    output_queue,
                    {
                        "kind": "snapshot",
                        "timestamp": time.time(),
                        "rows": [],
                        "packet_count": 0,
                        "source_count": 0,
                        "alert_count": 0,
                    },
                )
                continue

            rows = score_flows(flows, bundle, threshold)
            put_latest(
                output_queue,
                {
                    "kind": "snapshot",
                    "timestamp": time.time(),
                    "rows": rows.to_dict("records"),
                    "packet_count": int(rows["packets"].sum()),
                    "source_count": len(rows),
                    "alert_count": int((rows["status"] == "ATTACK").sum()),
                },
            )

    except Exception as exc:
        put_latest(output_queue, {"kind": "error", "message": str(exc)})


def read_pcap_to_flows(uploaded_bytes: bytes):
    """Read a PCAP/PCAPNG upload and aggregate its IPv4 packets by source IP."""
    from scapy.all import IP, TCP, UDP
    from scapy.utils import PcapReader

    flows = empty_flows()
    packet_count = 0

    with PcapReader(io.BytesIO(uploaded_bytes)) as reader:
        for pkt in reader:
            if IP in pkt:
                add_packet_to_flows(pkt, flows, IP, TCP, UDP)
                packet_count += 1

    return flows, packet_count


def stop_monitoring():
    stop_event = st.session_state.get("stop_event")
    if stop_event:
        stop_event.set()
    st.session_state["running"] = False


# Session state
if "running" not in st.session_state:
    st.session_state.running = False
if "snapshots" not in st.session_state:
    st.session_state.snapshots = []
if "latest_rows" not in st.session_state:
    st.session_state.latest_rows = pd.DataFrame()
if "monitor_queue" not in st.session_state:
    st.session_state.monitor_queue = queue.Queue(maxsize=3)
if "pcap_rows" not in st.session_state:
    st.session_state.pcap_rows = pd.DataFrame()
if "pcap_packet_count" not in st.session_state:
    st.session_state.pcap_packet_count = 0
if "pcap_filename" not in st.session_state:
    st.session_state.pcap_filename = ""


with st.sidebar:
    st.header("Settings")
    config_file = st.text_input("Config file", value="config.yaml")
    st.caption("Run this app from your project root folder.")

    try:
        sidebar_cfg = load_config(config_file)
        st.write("**Current project settings**")
        st.write(
            f"Interface: `{sidebar_cfg['realtime'].get('interface') or 'Default'}`"
        )
        st.write(f"Window: `{sidebar_cfg['realtime']['window_seconds']} seconds`")
        st.write(f"Alert threshold: `{sidebar_cfg['realtime']['alert_threshold']}`")
        st.write(f"Model: `{sidebar_cfg['model']['path']}`")
    except Exception as exc:
        st.error(f"Could not read config: {exc}")

    st.divider()
    st.subheader("Local live capture")
    start = st.button(
        "▶ Start monitoring",
        type="primary",
        use_container_width=True,
        disabled=st.session_state.running,
    )
    stop = st.button(
        "■ Stop monitoring",
        use_container_width=True,
        disabled=not st.session_state.running,
    )
    st.caption("Live capture requires Npcap and Administrator privileges on Windows.")


if start:
    q = st.session_state.monitor_queue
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
    st.session_state.snapshots = []
    st.session_state.latest_rows = pd.DataFrame()
    worker.start()
    st.rerun()

if stop:
    stop_monitoring()
    st.rerun()


def render_live_panel():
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
            history.append(
                {
                    "time": pd.to_datetime(item["timestamp"], unit="s"),
                    "packets": item["packet_count"],
                    "sources": item["source_count"],
                    "alerts": item["alert_count"],
                }
            )
            st.session_state.snapshots = history[-60:]

    if latest_error:
        st.error(
            "Live monitoring stopped because of an error: "
            f"{latest_error}\n\n"
            "Check that Npcap is installed in WinPcap-compatible mode, "
            "run PowerShell as Administrator, and verify the interface setting."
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
                px.line(
                    history,
                    x="time",
                    y="packets",
                    markers=True,
                    title="Packets per monitoring window",
                ),
                use_container_width=True,
            )
        with right:
            st.subheader("Alerts over time")
            st.plotly_chart(
                px.bar(
                    history,
                    x="time",
                    y="alerts",
                    title="Attack alerts per monitoring window",
                ),
                use_container_width=True,
            )

    st.subheader("Latest source-IP predictions")
    if rows.empty:
        st.info(
            "No IP traffic has been scored yet. Start monitoring and generate "
            "authorised network traffic."
        )
    else:
        display = rows.sort_values("attack_probability", ascending=False)
        st.dataframe(
            display.style.format({"attack_probability": "{:.1%}"}),
            use_container_width=True,
            hide_index=True,
        )
        st.plotly_chart(
            px.bar(
                display,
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
        "Predictions are model scores for features extracted in each time window. "
        "They are not proof that a device is malicious."
    )


def render_pcap_panel():
    st.subheader("Upload a network capture")
    st.write(
        "Upload an authorised `.pcap`, `.pcapng`, or `.cap` file. "
        "The dashboard extracts IPv4 packet statistics and scores each source IP."
    )

    uploaded_file = st.file_uploader(
        "Choose a PCAP file",
        type=["pcap", "pcapng", "cap"],
        key="pcap_uploader",
    )

    max_size_mb = 100
    if uploaded_file is not None:
        file_size_mb = uploaded_file.size / (1024 * 1024)
        st.caption(f"Selected: {uploaded_file.name} ({file_size_mb:.2f} MB)")

        if file_size_mb > max_size_mb:
            st.error(f"Please upload a file smaller than {max_size_mb} MB.")
        elif st.button("🔍 Analyse PCAP", type="primary"):
            try:
                with st.spinner("Reading packets and running the model..."):
                    cfg = load_config(config_file)
                    bundle = load_model(cfg)
                    threshold = float(cfg["realtime"]["alert_threshold"])
                    flows, packet_count = read_pcap_to_flows(uploaded_file.getvalue())

                    if not flows:
                        st.session_state.pcap_rows = pd.DataFrame()
                        st.session_state.pcap_packet_count = packet_count
                        st.session_state.pcap_filename = uploaded_file.name
                        st.warning(
                            "No IPv4 packets were found in this capture. "
                            "This version extracts IPv4 traffic only."
                        )
                    else:
                        results = score_flows(flows, bundle, threshold)
                        st.session_state.pcap_rows = results
                        st.session_state.pcap_packet_count = packet_count
                        st.session_state.pcap_filename = uploaded_file.name
            except Exception as exc:
                st.error(f"PCAP analysis failed: {exc}")

    results = st.session_state.pcap_rows
    if not results.empty:
        st.divider()
        st.subheader(f"Analysis results: {st.session_state.pcap_filename}")

        total_sources = len(results)
        alert_count = int((results["status"] == "ATTACK").sum())
        normal_count = total_sources - alert_count

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("IPv4 packets read", st.session_state.pcap_packet_count)
        c2.metric("Source IPs", total_sources)
        c3.metric("Attack alerts", alert_count)
        c4.metric("Normal sources", normal_count)

        display = results.sort_values("attack_probability", ascending=False)
        st.dataframe(
            display.style.format({"attack_probability": "{:.1%}"}),
            use_container_width=True,
            hide_index=True,
        )
        st.plotly_chart(
            px.bar(
                display,
                x="source_ip",
                y="attack_probability",
                color="status",
                hover_data=["protocol", "packets", "bytes", "syn_count"],
                title="Attack probability by source IP",
                range_y=[0, 1],
            ),
            use_container_width=True,
        )

        csv_data = display.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇ Download prediction results (CSV)",
            data=csv_data,
            file_name="nids_pcap_predictions.csv",
            mime="text/csv",
        )

    st.caption(
        "PCAP predictions are based on source-IP aggregates for the entire uploaded "
        "file. The current model was trained on synthetic data, so these scores are "
        "for project demonstration and must not be treated as validated real-world "
        "threat detections."
    )


live_tab, pcap_tab = st.tabs(["🟢 Live monitoring", "📁 PCAP upload"])

with live_tab:
    @st.fragment(run_every="2s")
    def live_panel():
        render_live_panel()

    live_panel()

with pcap_tab:
    render_pcap_panel()
