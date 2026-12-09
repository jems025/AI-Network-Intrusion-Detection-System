"""Live capture (Scapy + Npcap/libpcap) and offline PCAP replay (e.g. files saved from Wireshark).
Both are generators yielding one list of flows per time window."""
import logging

from .features import FlowTable, handle_packet

log = logging.getLogger("monitor")

NPCAP_HELP = ("Npcap/libpcap not available. On Windows install Npcap from https://npcap.com "
              "(tick 'WinPcap API-compatible mode'); on Linux install libpcap/tcpdump.")


class CaptureError(Exception):
    def __init__(self, message, fatal=False):
        super().__init__(message)
        self.fatal = fatal


def _scapy():
    try:
        import scapy.all as sc
        return sc
    except ImportError as e:
        raise CaptureError("Scapy is not installed. Run: pip install scapy", fatal=True) from e


def list_interfaces():
    return _scapy().get_if_list()


def live_windows(interface=None, window=5.0, ignore_ports=()):
    sc = _scapy()
    table = FlowTable(ignore_ports)
    while True:
        try:
            sc.sniff(iface=interface, prn=lambda p: handle_packet(p, table),
                     store=False, timeout=window)
        except PermissionError as e:
            raise CaptureError("Permission denied: run as Administrator (Windows) "
                               "or with sudo (Linux/macOS).", fatal=True) from e
        except (RuntimeError, OSError, sc.Scapy_Exception) as e:
            msg = str(e)
            low = msg.lower()
            if "winpcap" in low or "npcap" in low or "libpcap" in low or "tcpdump" in low:
                raise CaptureError(NPCAP_HELP, fatal=True) from e
            if "no such device" in low or "not found" in low:
                raise CaptureError(f"Interface '{interface}' not found. "
                                   "Use --list-interfaces.", fatal=True) from e
            raise CaptureError(f"Capture failed: {msg}") from e
        yield table.flush()


def offline_windows(path, window=5.0):
    sc = _scapy()
    table, start = FlowTable(), None
    try:
        with sc.PcapReader(path) as reader:
            for pkt in reader:
                t = float(pkt.time)
                start = t if start is None else start
                if t - start >= window:
                    yield table.flush()
                    start = t
                handle_packet(pkt, table)
    except FileNotFoundError as e:
        raise CaptureError(f"PCAP file not found: {path}", fatal=True) from e
    except (OSError, sc.Scapy_Exception) as e:
        raise CaptureError(f"Could not read PCAP '{path}': {e}", fatal=True) from e
    yield table.flush()
