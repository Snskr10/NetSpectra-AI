import argparse
import random
import socket
import threading
import time
import urllib.request
from datetime import datetime


def _log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")


def _hit(url, timeout=2.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            r.read(32)
            return r.status
    except Exception:
        return 0


def benign(url, loops, delay):
    _log(f"benign mode start loops={loops} delay={delay}")
    for i in range(loops):
        st = _hit(url, timeout=2.0)
        _log(f"request {i + 1}/{loops} status={st}")
        time.sleep(delay)
    _log("benign mode done")


def _probe(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        return True
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        return False


def port_scan(ip, start_port, end_port, delay):
    lo = min(start_port, end_port)
    hi = max(start_port, end_port)
    _log(f"scan mode start target={ip} range={lo}-{hi}")
    open_ports = []
    for p in range(lo, hi + 1):
        ok = _probe(ip, p, 0.08)
        if ok:
            open_ports.append(p)
            _log(f"open {ip}:{p}")
        if delay > 0:
            time.sleep(delay)
    _log(f"scan mode done open_count={len(open_ports)}")


def _burst(url, n):
    ok = 0
    for _ in range(n):
        st = _hit(url, timeout=1.2)
        if st:
            ok += 1
    return ok


def dos_lite(url, workers, bursts, req_per_burst):
    _log(f"dos-lite start workers={workers} bursts={bursts} req_per_burst={req_per_burst}")
    for b in range(bursts):
        done = []
        lk = threading.Lock()

        def run_one():
            v = _burst(url, req_per_burst)
            with lk:
                done.append(v)

        ts = []
        for _ in range(workers):
            t = threading.Thread(target=run_one, daemon=True)
            t.start()
            ts.append(t)
        for t in ts:
            t.join()

        total_ok = sum(done)
        _log(f"burst {b + 1}/{bursts} ok={total_ok}")
        time.sleep(0.35 + random.random() * 0.25)
    _log("dos-lite done")


def auth_probe(ip, loops, delay):
    ports = [21, 22, 80, 443, 445, 3389, 8080]
    _log(f"auth-probe start target={ip} loops={loops}")
    for i in range(loops):
        p = random.choice(ports)
        _probe(ip, p, 0.06)
        if i % 20 == 0:
            _log(f"probe {i + 1}/{loops} port={p}")
        if delay > 0:
            time.sleep(delay)
    _log("auth-probe done")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["benign", "scan", "dos-lite", "auth-probe"], default="benign")
    ap.add_argument("--url", default="http://127.0.0.1:8000/api/system")
    ap.add_argument("--ip", default="127.0.0.1")
    ap.add_argument("--loops", type=int, default=120)
    ap.add_argument("--delay", type=float, default=0.02)
    ap.add_argument("--start-port", type=int, default=1)
    ap.add_argument("--end-port", type=int, default=1024)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--bursts", type=int, default=10)
    ap.add_argument("--req-per-burst", type=int, default=22)
    args = ap.parse_args()

    if args.mode == "benign":
        benign(args.url, args.loops, max(0.02, args.delay))
    elif args.mode == "scan":
        port_scan(args.ip, args.start_port, args.end_port, max(0.0, args.delay))
    elif args.mode == "dos-lite":
        dos_lite(args.url, max(1, args.workers), max(1, args.bursts), max(1, args.req_per_burst))
    elif args.mode == "auth-probe":
        auth_probe(args.ip, max(1, args.loops), max(0.0, args.delay))


if __name__ == "__main__":
    main()
