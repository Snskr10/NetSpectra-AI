import random
import time
from pathlib import Path
import pandas as pd
from backend.config import SIM_ATTACK_RATIO
from backend.helpers import rand_ip, rand_ext_ip

_DATA_FILE = Path(__file__).resolve().parent.parent / "ml" / "data" / "processed" / "cicids2017_clean.csv"
_atk_pool = {}
_norm_pool = []
_ready = False
POOL_SZ = 500

PROTO_LOOKUP = {0: "ICMP", 1: "UDP", 2: "TCP"}
ATK_DIST = [("PORT_SCAN", 0.35), ("DOS", 0.30), ("BRUTE_FORCE", 0.25), ("BOTNET", 0.10)]


def _init_pools():
    global _atk_pool, _norm_pool, _ready

    if not _DATA_FILE.exists():
        _ready = True
        return

    df = pd.read_csv(_DATA_FILE)

    for lbl in ["PORT_SCAN", "DOS", "BRUTE_FORCE", "BOTNET"]:
        sub = df[df["label"] == lbl]
        if len(sub) == 0:
            continue
        n = min(POOL_SZ, len(sub))
        _atk_pool[lbl] = sub.sample(n, random_state=42).to_dict("records")

    n_norm = min(POOL_SZ, len(df[df["label"] == "NORMAL"]))
    _norm_pool = df[df["label"] == "NORMAL"].sample(n_norm, random_state=42).to_dict("records")
    _ready = True


def _make_flow(row, tag):
    proto_code = row.get("protocol_encoded", 2)
    proto_str = PROTO_LOOKUP.get(proto_code, "TCP")

    out = {
        "src_ip": rand_ip(),
        "dst_ip": rand_ext_ip(),
        "protocol": proto_str,
        "src_port": random.randint(1024, 65535),
        "dst_port": int(row.get("dst_port", 80)),
        "packet_size": row.get("packet_size", 0),
        "packets_per_second": row.get("packets_per_second", 0),
        "bytes_per_second": row.get("bytes_per_second", 0),
        "avg_packet_size": row.get("avg_packet_size", 0),
        "flow_duration": row.get("flow_duration", 0),
        "syn_flag_rate": row.get("syn_flag_rate", 0),
        "timestamp": time.time(),
        "_expected_label": tag,
    }
    return out


def _fallback():
    return {
        "src_ip": rand_ip(), "dst_ip": rand_ext_ip(),
        "protocol": random.choice(["TCP", "UDP"]),
        "src_port": random.randint(1024, 65535),
        "dst_port": random.choice([80, 443, 53, 8080]),
        "packet_size": random.uniform(64, 1500),
        "packets_per_second": random.uniform(1, 200),
        "bytes_per_second": random.uniform(500, 50000),
        "avg_packet_size": random.uniform(64, 1500),
        "flow_duration": random.uniform(0.01, 60),
        "syn_flag_rate": random.uniform(0, 0.2),
        "timestamp": time.time(),
    }


def generate_flow():
    global _ready
    if not _ready:
        _init_pools()

    is_attack = random.random() < SIM_ATTACK_RATIO
    if is_attack and _atk_pool:
        r = random.random()
        acc = 0.0
        pick = "PORT_SCAN"
        for lbl, w in ATK_DIST:
            acc += w
            if r <= acc:
                pick = lbl
                break
        if pick in _atk_pool:
            row = random.choice(_atk_pool[pick])
            return _make_flow(row, pick)

    if _norm_pool:
        row = random.choice(_norm_pool)
        return _make_flow(row, "NORMAL")

    return _fallback()
