"""Network monitoring agent.

  sudo python -m monitoring.run_monitor --interface eth0          # live (Admin/root needed)
  python -m monitoring.run_monitor --list-interfaces
  python -m monitoring.run_monitor --pcap data/demo.pcap          # replay a Wireshark capture
  python -m monitoring.run_monitor --pcap data/demo.pcap --local  # no backend, print results
Only monitor networks you own or are authorised to monitor.
"""
import argparse
import logging
import os
import sys
import time
from urllib.parse import urlparse

from dotenv import load_dotenv

from ml_engine.config import ROOT

from .capture import CaptureError, list_interfaces, live_windows, offline_windows
from .sender import BackendClient

log = logging.getLogger("monitor")


def main():
    load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser(description="AI NIDS monitoring agent")
    ap.add_argument("--backend", default=os.getenv("NIDS_BACKEND", "http://127.0.0.1:5000"))
    ap.add_argument("--api-key", default=os.getenv("NIDS_API_KEY", "change-this-api-key"))
    ap.add_argument("--interface")
    ap.add_argument("--window", type=float, default=5.0, help="seconds per analysis window")
    ap.add_argument("--pcap", help="replay a .pcap/.pcapng file instead of live capture")
    ap.add_argument("--local", action="store_true", help="run the AI engine locally, no backend")
    ap.add_argument("--list-interfaces", action="store_true")
    ap.add_argument("--max-retries", type=int, default=5)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    if args.list_interfaces:
        try:
            print("\n".join(list_interfaces()))
        except CaptureError as e:
            log.error(e)
            sys.exit(1)
        return

    client = detector = None
    if args.local:
        from ml_engine.detector import Detector
        try:
            detector = Detector()
        except FileNotFoundError:
            log.error("No trained model. Run: python -m ml_engine.train")
            sys.exit(1)
    else:
        client = BackendClient(args.backend, args.api_key)
    # never capture our own traffic to the backend (would create a feedback loop)
    ignore = {urlparse(args.backend).port or 80} if client and not args.pcap else set()

    def handle(flows):
        if not flows:
            return client and client.heartbeat(args.interface)
        if detector:
            for flow, res in zip(flows, detector.predict([f["features"] for f in flows])):
                if res["is_attack"]:
                    log.warning("ALERT %s -> %s %s (p=%.2f)", flow["src_ip"], flow["dst_ip"],
                                res["attack_type"], res["probability"])
            log.info("Analysed %d flows", len(flows))
        else:
            client.send(flows, args.interface)

    failures = 0
    log.info("Monitoring started (%s)", args.pcap or args.interface or "default interface")
    while True:
        try:
            windows = (offline_windows(args.pcap, args.window) if args.pcap
                       else live_windows(args.interface, args.window, ignore))
            for flows in windows:
                failures = 0
                handle(flows)
            if args.pcap:
                break
        except KeyboardInterrupt:
            log.info("Stopped by user")
            break
        except CaptureError as e:
            failures += 1
            log.error("%s", e)
            if client:
                client.heartbeat(args.interface, f"error: {e}"[:200])
            if e.fatal or failures > args.max_retries:
                sys.exit(1)
            delay = min(2 ** failures, 30)
            log.info("Retrying in %ss (%d/%d)", delay, failures, args.max_retries)
            time.sleep(delay)
        except Exception as e:                # model/backend problems must not kill the agent
            failures += 1
            log.exception("Unexpected error: %s", e)
            if failures > args.max_retries:
                sys.exit(1)
            time.sleep(2)


if __name__ == "__main__":
    main()
