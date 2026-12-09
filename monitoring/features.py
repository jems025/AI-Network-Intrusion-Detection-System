"""Turn raw packets into per-flow features (same schema as ml_engine.config.FEATURES).

A flow = one host pair + protocol within one time window (direction-agnostic).
src_bytes = bytes sent by the host that spoke first, dst_bytes = bytes in reply.
"""


class FlowTable:
    def __init__(self, ignore_ports=()):
        self.flows = {}
        self.ignore_ports = set(ignore_ports)

    def add_packet(self, src, dst, proto, length, ts, syn=False):
        key = tuple(sorted((src, dst))) + (proto,)
        f = self.flows.get(key)
        if f is None:
            f = self.flows[key] = {"init": src, "resp": dst, "proto": proto, "first": ts,
                                   "last": ts, "fwd": 0, "bwd": 0, "packets": 0, "syn": 0}
        f["last"] = max(f["last"], ts)
        f["packets"] += 1
        f["syn"] += int(syn)
        f["fwd" if src == f["init"] else "bwd"] += length

    def flush(self) -> list[dict]:
        """Return finished flows as {'src_ip','dst_ip','features'} and reset the table."""
        out = []
        for f in self.flows.values():
            total = f["fwd"] + f["bwd"]
            out.append({
                "src_ip": f["init"], "dst_ip": f["resp"],
                "features": {
                    "protocol_type": f["proto"],
                    "duration": round(max(f["last"] - f["first"], 0.001), 6),
                    "src_bytes": f["fwd"], "dst_bytes": f["bwd"],
                    "packet_count": f["packets"], "syn_count": f["syn"],
                    "avg_packet_size": round(total / f["packets"], 2),
                },
            })
        self.flows = {}
        return out


def handle_packet(pkt, table: FlowTable):
    """Scapy callback: extract IP/TCP/UDP info and add it to the flow table."""
    from scapy.layers.inet import IP, TCP, UDP
    if IP not in pkt:
        return
    ip, syn, proto = pkt[IP], False, "other"
    if TCP in pkt:
        proto, syn = "tcp", bool(int(pkt[TCP].flags) & 0x02)
        if {pkt[TCP].sport, pkt[TCP].dport} & table.ignore_ports:
            return
    elif UDP in pkt:
        proto = "udp"
        if {pkt[UDP].sport, pkt[UDP].dport} & table.ignore_ports:
            return
    table.add_packet(ip.src, ip.dst, proto, len(pkt), float(pkt.time), syn)
