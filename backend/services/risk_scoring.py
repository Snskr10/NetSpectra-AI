import math
import time
import threading
from backend.config import RISK_WEIGHTS, DECAY_WINDOW, VOL_FACTOR
from backend.helpers import clamp, risk_label

_events = {}
_scores = {}
_lock = threading.Lock()


def _calc_decay(evt_time, now):
    age = now - evt_time
    if age < 0:
        age = 0
    return math.exp(-age / DECAY_WINDOW)


def update(src_ip, atk_type, conf, pps=0, ts=None):
    now = ts or time.time()

    evt = {"attack_type": atk_type, "confidence": conf, "pps": pps, "timestamp": now}

    with _lock:
        if src_ip not in _events:
            _events[src_ip] = []
        _events[src_ip].append(evt)

        cutoff = now - DECAY_WINDOW
        _events[src_ip] = [e for e in _events[src_ip] if e["timestamp"] > cutoff]

        w_score = 0.0
        w_total = 0.0
        atk_hits = 0
        for e in _events[src_ip]:
            base = RISK_WEIGHTS.get(e["attack_type"], 0)
            if base > 0:
                atk_hits += 1
            d = _calc_decay(e["timestamp"], now)
            c = base * e["confidence"] * d
            vol = min(e.get("pps", 0) * VOL_FACTOR, 8)
            if base == 0:
                vol *= 0.12
            c += vol
            w_score += c
            w_total += d

        raw = w_score / w_total if w_total > 0 else 0.0
        if atk_hits <= 2:
            raw *= 0.75
        if atk_hits == 0:
            raw *= 0.3
        score = clamp(raw, 0, 100)
        score = round(score, 2)
        lvl = risk_label(score)

        _scores[src_ip] = {
            "ip": src_ip, "current_risk_score": score,
            "risk_level": lvl, "last_seen": now,
            "total_events": len(_events[src_ip]),
            "last_attack_type": atk_type,
        }
        return _scores[src_ip].copy()


def get_risk(ip):
    with _lock:
        return _scores.get(ip, None)


def get_all():
    with _lock:
        return list(_scores.values())


def top_risky(n=10):
    with _lock:
        tmp = sorted(_scores.values(), key=lambda x: x["current_risk_score"], reverse=True)
        return tmp[:n]
