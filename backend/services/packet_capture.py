import time
import threading
import queue
import ctypes
import sys
from backend.config import (
    FORCE_SIMULATOR, SNIFF_IFACE, SNIFF_FILTER,
    FLOW_IDLE_TIMEOUT, FLOW_MAX_DURATION, FLOW_QUEUE_MAX, SIM_INTERVAL,
)
from backend.services.traffic_simulator import generate_flow

_sim_mode = False
_flowTable = {}
_mtx = threading.Lock()
_ready_q = queue.Queue(maxsize=FLOW_QUEUE_MAX)
_sniff_thread = None
_reaper_thread = None
_stop_evt = threading.Event()
_pkt_count = 0
_flow_count = 0
_iface_name = None
_npcap_ok = False


def _is_admin():
    try:
        if sys.platform == "win32":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            import os
            return os.geteuid() == 0
    except Exception:
        return False


def _check_npcap():
    global _npcap_ok
    try:
        from scapy.all import conf
        if conf.use_pcap or conf.use_npcap:
            _npcap_ok = True
            return True
        from scapy.arch.windows import get_windows_if_list
        ifaces = get_windows_if_list()
        _npcap_ok = len(ifaces) > 0
        return _npcap_ok
    except Exception:
        try:
            from scapy.all import get_if_list
            ifaces = get_if_list()
            _npcap_ok = len(ifaces) > 0
            return _npcap_ok
        except Exception:
            return False


def _probe_scapy():
    try:
        from scapy.all import sniff, conf
        iface = SNIFF_IFACE or conf.iface
        pkts = sniff(iface=iface, count=2, timeout=4, filter=SNIFF_FILTER)
        if len(pkts) >= 1:
            return True, iface, "L2"
        return False, iface, None
    except Exception as e:
        print(f"[Capture] L2 probe failed: {e}")

    try:
        from scapy.all import conf, sniff
        if hasattr(conf, "L3socket6"):
            from scapy.all import conf as sc
            pkts = sniff(count=2, timeout=4)
            if len(pkts) >= 1:
                iface = SNIFF_IFACE or conf.iface
                print("[Capture] L3 fallback capture works")
                return True, iface, "L3"
        return False, None, None
    except Exception as e2:
        print(f"[Capture] L3 probe also failed: {e2}")
        return False, None, None


def _fkey(src, dst, proto, sp, dp):
    return f"{src}:{dst}:{proto}:{sp}:{dp}"


def _parse_pkt(raw):
    global _pkt_count
    try:
        from scapy.all import IP, TCP, UDP, ICMP
        if not raw.haslayer(IP):
            return None
        ip = raw[IP]
        proto = "OTHER"
        sp = dp = 0
        sf = 0
        if raw.haslayer(TCP):
            proto = "TCP"
            sp = raw[TCP].sport
            dp = raw[TCP].dport
            sf = 1 if raw[TCP].flags & 0x02 else 0
        elif raw.haslayer(UDP):
            proto = "UDP"
            sp = raw[UDP].sport
            dp = raw[UDP].dport
        elif raw.haslayer(ICMP):
            proto = "ICMP"

        _pkt_count += 1

        return {
            "src_ip": ip.src, "dst_ip": ip.dst,
            "protocol": proto, "src_port": sp, "dst_port": dp,
            "packet_size": len(raw), "syn_flag": sf,
            "timestamp": time.time(),
        }
    except Exception:
        return None


def _ingest_pkt(raw):
    pdata = _parse_pkt(raw)
    if pdata is None:
        return

    k = _fkey(pdata["src_ip"], pdata["dst_ip"], pdata["protocol"],
              pdata["src_port"], pdata["dst_port"])
    ts = pdata["timestamp"]

    with _mtx:
        if k not in _flowTable:
            _flowTable[k] = {
                "src_ip": pdata["src_ip"], "dst_ip": pdata["dst_ip"],
                "protocol": pdata["protocol"],
                "src_port": pdata["src_port"], "dst_port": pdata["dst_port"],
                "start_time": ts, "last_time": ts,
                "pkt_cnt": 0, "byte_cnt": 0, "syn_cnt": 0, "total_sz": 0,
            }

        f = _flowTable[k]
        f["last_time"] = ts
        f["pkt_cnt"] += 1
        sz = pdata["packet_size"]
        f["byte_cnt"] += sz
        f["total_sz"] += sz
        f["syn_cnt"] += pdata["syn_flag"]


def _finalize_flow(f):
    global _flow_count
    dur = f["last_time"] - f["start_time"]
    if dur < 0.001:
        dur = 0.001

    f["flow_duration"] = dur
    f["packets_per_second"] = f["pkt_cnt"] / dur
    f["bytes_per_second"] = f["byte_cnt"] / dur
    f["avg_packet_size"] = f["total_sz"] / f["pkt_cnt"] if f["pkt_cnt"] > 0 else 0
    f["packet_size"] = f["avg_packet_size"]
    f["syn_flag_rate"] = f["syn_cnt"] / f["pkt_cnt"] if f["pkt_cnt"] > 0 else 0
    f["timestamp"] = f["last_time"]
    _flow_count += 1
    return f


def _reaper_loop():
    while not _stop_evt.is_set():
        time.sleep(1.0)
        now = time.time()
        finished = []

        with _mtx:
            to_remove = []
            for k, f in _flowTable.items():
                idle = now - f["last_time"]
                age = now - f["start_time"]

                if idle >= FLOW_IDLE_TIMEOUT or age >= FLOW_MAX_DURATION:
                    if f["pkt_cnt"] > 0:
                        finished.append(_finalize_flow(dict(f)))
                    to_remove.append(k)

            for k in to_remove:
                del _flowTable[k]

        for fl in finished:
            try:
                _ready_q.put_nowait(fl)
            except queue.Full:
                try:
                    _ready_q.get_nowait()
                    _ready_q.put_nowait(fl)
                except Exception:
                    pass


def _sniff_loop(iface):
    try:
        from scapy.all import sniff
        sniff(
            iface=iface,
            prn=_ingest_pkt,
            store=0,
            filter=SNIFF_FILTER,
            stop_filter=lambda _: _stop_evt.is_set(),
        )
    except Exception as e:
        print(f"[Capture] L2 sniff failed ({e}), trying without filter...")
        try:
            from scapy.all import sniff
            sniff(
                prn=_ingest_pkt,
                store=0,
                stop_filter=lambda _: _stop_evt.is_set(),
            )
        except Exception as e2:
            print(f"[Capture] Fallback sniff also failed: {e2}")
            print("[Capture] Live capture stopped")


def get_next_flow():
    if _sim_mode:
        time.sleep(SIM_INTERVAL)
        return generate_flow()

    try:
        flow = _ready_q.get(timeout=2.0)
        return flow
    except queue.Empty:
        return None


def get_capture_stats():
    return {
        "sim_mode": _sim_mode,
        "iface": _iface_name,
        "npcap": _npcap_ok,
        "admin": _is_admin(),
        "packets_captured": _pkt_count,
        "flows_completed": _flow_count,
        "flow_table_size": len(_flowTable),
        "queue_size": _ready_q.qsize(),
    }


def init_capture():
    global _sim_mode, _sniff_thread, _reaper_thread, _iface_name

    if FORCE_SIMULATOR:
        _sim_mode = True
        print("[Capture] FORCE_SIMULATOR=true, using traffic simulator")
        return True

    print("[Capture] Checking system...")

    admin = _is_admin()
    print(f"[Capture] Admin/root: {admin}")

    if sys.platform == "win32":
        npcap = _check_npcap()
        print(f"[Capture] Npcap available: {npcap}")
        if not npcap:
            print("[Capture] !! Npcap not found. Install from https://npcap.com")
            print("[Capture] !! Enable 'WinPcap API-compatible Mode' during install")
            _sim_mode = True
            print("[Capture] Falling back to simulator")
            return True

    if not admin:
        print("[Capture] !! Not running as admin — live capture may fail")
        print("[Capture] !! Run: powershell Start-Process python -Verb RunAs")

    ok, iface, layer = _probe_scapy()
    if not ok:
        _sim_mode = True
        print("[Capture] Scapy probe failed, using traffic simulator")
        print("[Capture] To enable live capture:")
        print("[Capture]   1. Install/reinstall Npcap from https://npcap.com")
        print("[Capture]      Check 'WinPcap API-compatible Mode' during install")
        print("[Capture]   2. Run terminal as Administrator:")
        print("[Capture]      Start-Process powershell -Verb RunAs")
        print("[Capture]   3. Restart the server")
        return True

    _sim_mode = False
    _iface_name = str(iface)
    print(f"[Capture] LIVE MODE on interface: {_iface_name} (layer: {layer})")

    _stop_evt.clear()

    _sniff_thread = threading.Thread(target=_sniff_loop, args=(_iface_name,), daemon=True)
    _sniff_thread.start()
    print("[Capture] Sniff thread started")

    _reaper_thread = threading.Thread(target=_reaper_loop, daemon=True)
    _reaper_thread.start()
    print("[Capture] Flow reaper started")

    return False


def stop_capture():
    _stop_evt.set()
    if _sniff_thread and _sniff_thread.is_alive():
        _sniff_thread.join(timeout=3)
    if _reaper_thread and _reaper_thread.is_alive():
        _reaper_thread.join(timeout=3)
