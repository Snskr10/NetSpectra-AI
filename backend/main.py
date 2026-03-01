import asyncio
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from backend.config import CORS_ORIGINS, ALERT_THRESHOLD
from backend.database.db import init_db, SessionLocal
from backend.database.models import PacketEvent, IpRisk
from backend.ml.inference import load_model, predict
from backend.services.packet_capture import get_next_flow, init_capture, stop_capture, _sim_mode
from backend.services.feature_extractor import extract
from backend.services.risk_scoring import update as update_risk
from backend.services import stream_publisher
from backend.services import watchlist

_stop = threading.Event()
_evloop = None


def _reason_text(atype, flow):
    p = flow.get("packets_per_second", 0)
    dp = flow.get("dst_port", 0)
    bps = flow.get("bytes_per_second", 0)

    if atype == "PORT_SCAN":
        return f"High PPS ({p:.0f}) scanning port {dp}"
    elif atype == "DOS":
        return f"Flood detected: {p:.0f} pps, {bps:.0f} bps"
    elif atype == "BRUTE_FORCE":
        return f"Repeated connections to auth port {dp}"
    elif atype == "BOTNET":
        return f"Suspicious periodic traffic to port {dp}"
    return ""


def _save_event(flow, feats, atype, conf, rinfo):
    db = SessionLocal()
    try:
        evt = PacketEvent(
            src_ip=flow.get("src_ip", ""),
            dst_ip=flow.get("dst_ip", ""),
            protocol=flow.get("protocol", ""),
            src_port=flow.get("src_port", 0),
            dst_port=flow.get("dst_port", 0),
            packet_size=feats.get("packet_size", 0),
            pps=feats.get("packets_per_second", 0),
            bps=feats.get("bytes_per_second", 0),
            avg_packet_size=feats.get("avg_packet_size", 0),
            flow_duration=feats.get("flow_duration", 0),
            attack_type=atype,
            confidence=round(conf, 4),
            risk_score=rinfo.get("current_risk_score", 0),
            risk_level=rinfo.get("risk_level", "LOW"),
            created_at=datetime.now(timezone.utc),
        )
        db.add(evt)

        src = flow.get("src_ip", "")
        existing = db.query(IpRisk).filter(IpRisk.ip == src).first()
        if existing:
            existing.current_risk_score = rinfo.get("current_risk_score", 0)
            existing.risk_level = rinfo.get("risk_level", "LOW")
            existing.last_seen = datetime.now(timezone.utc)
            existing.total_events = rinfo.get("total_events", 0)
            existing.last_attack_type = atype
        else:
            new_entry = IpRisk(
                ip=src,
                current_risk_score=rinfo.get("current_risk_score", 0),
                risk_level=rinfo.get("risk_level", "LOW"),
                last_seen=datetime.now(timezone.utc),
                total_events=rinfo.get("total_events", 0),
                last_attack_type=atype,
            )
            db.add(new_entry)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def _make_alert(flow, atype, conf, rinfo):
    src = flow.get("src_ip", "")
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": src,
        "dst_ip": flow.get("dst_ip", ""),
        "protocol": flow.get("protocol", ""),
        "dst_port": flow.get("dst_port", 0),
        "packet_size": flow.get("packet_size", 0),
        "pps": flow.get("packets_per_second", 0),
        "attack_type": atype,
        "confidence": round(conf, 4),
        "risk_score": rinfo.get("current_risk_score", 0),
        "risk_level": rinfo.get("risk_level", "LOW"),
        "brief_reason": _reason_text(atype, flow),
        "is_pinned": watchlist.is_pinned(src),
        "is_suppressed": watchlist.is_suppressed(src),
    }


def _jitter_conf(c, atype):
    import random
    if atype == "NORMAL":
        n = random.uniform(-0.22, -0.03)
        lo, hi = 0.51, 0.91
    elif atype in ("PORT_SCAN", "BRUTE_FORCE"):
        n = random.uniform(-0.16, 0.05)
        lo, hi = 0.55, 0.96
    else:
        n = random.uniform(-0.14, 0.08)
        lo, hi = 0.58, 0.98
    val = c + n
    return round(max(lo, min(val, hi)), 2)


def _worker():
    from backend.services.packet_capture import _sim_mode as sim
    while not _stop.is_set():
        try:
            flow = get_next_flow()
            if flow is None:
                continue

            feats = extract(flow)
            atype, conf = predict(feats)
            conf = _jitter_conf(conf, atype)

            rinfo = update_risk(
                src_ip=flow.get("src_ip", ""),
                atk_type=atype, conf=conf,
                pps=feats.get("packets_per_second", 0),
                ts=time.time(),
            )
            _save_event(flow, feats, atype, conf, rinfo)

            src_ip = flow.get("src_ip", "")
            muted = watchlist.is_suppressed(src_ip)
            should_push = (not muted and (atype != "NORMAL"
                           or rinfo.get("risk_level") == "HIGH"
                           or rinfo.get("current_risk_score", 0) >= ALERT_THRESHOLD))

            if should_push and _evloop:
                payload = _make_alert(flow, atype, conf, rinfo)
                asyncio.run_coroutine_threadsafe(stream_publisher.push(payload), _evloop)

        except Exception as ex:
            print(f"[worker] {ex}")
            time.sleep(0.5)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _evloop

    print("[Startup] Creating database tables...")
    init_db()

    print("[Startup] Loading ML model...")
    try:
        load_model()
        print("[Startup] ML model loaded")
    except FileNotFoundError as e:
        print(f"[Startup] WARNING: {e}")
        print("[Startup] Run 'python -m backend.ml.train' first")

    print("[Startup] Initializing packet capture...")
    init_capture()

    _evloop = asyncio.get_event_loop()
    _stop.clear()
    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    print("[Startup] Background worker started")

    yield

    print("[Shutdown] Stopping worker...")
    _stop.set()
    stop_capture()
    t.join(timeout=5)
    print("[Shutdown] Done")


app = FastAPI(
    title="NetSpectra AI",
    description="Real-Time Attack-Aware Deep Packet Inspection & Risk Scoring",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS, allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

from backend.api.routes import router
app.include_router(router)


@app.websocket("/ws/stream")
async def ws_endpoint(ws: WebSocket):
    await stream_publisher.add(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        await stream_publisher.remove(ws)


@app.get("/")
def index():
    return {
        "name": "NetSpectra AI",
        "status": "running",
        "ws_endpoint": "/ws/stream",
        "api_docs": "/docs",
    }
