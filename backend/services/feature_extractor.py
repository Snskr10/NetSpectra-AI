PROTO_MAP = {"ICMP": 0, "UDP": 1, "TCP": 2}

def extract(flow):
    raw_proto = flow.get("protocol", "TCP")
    enc = PROTO_MAP.get(raw_proto.upper(), 2)

    pkt_sz = flow.get("packet_size", 0)
    if pkt_sz == 0:
        pkt_sz = flow.get("avg_packet_size", 0)

    avg_sz = flow.get("avg_packet_size", 0)
    if avg_sz == 0:
        avg_sz = pkt_sz

    feats = {
        "protocol_encoded": enc,
        "packet_size": float(pkt_sz),
        "packets_per_second": float(flow.get("packets_per_second", 0)),
        "bytes_per_second": float(flow.get("bytes_per_second", 0)),
        "avg_packet_size": float(avg_sz),
        "flow_duration": float(flow.get("flow_duration", 0)),
        "dst_port": int(flow.get("dst_port", 0)),
        "syn_flag_rate": float(flow.get("syn_flag_rate", 0)),
    }
    return feats
