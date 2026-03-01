import io
import csv
import os
import platform
import time
import psutil
from datetime import datetime
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from backend.database.db import get_db
from backend.database.models import PacketEvent, IpRisk
from backend.services import risk_scoring
from backend.services import watchlist
from backend.config import PKT_LIMIT, ALERT_LIMIT

router = APIRouter(prefix="/api")

_start_time = time.time()
_start_dt = datetime.utcnow()


def _serialize_event(r):
    pin = watchlist.is_pinned(r.src_ip)
    sup = watchlist.is_suppressed(r.src_ip)
    return {
        "id": r.id, "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "protocol": r.protocol, "src_port": r.src_port, "dst_port": r.dst_port,
        "packet_size": r.packet_size, "pps": r.pps, "bps": r.bps,
        "avg_packet_size": r.avg_packet_size, "flow_duration": r.flow_duration,
        "attack_type": r.attack_type, "confidence": r.confidence,
        "risk_score": r.risk_score, "risk_level": r.risk_level,
        "is_pinned": pin, "is_suppressed": sup,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def _serialize_alert(r):
    pin = watchlist.is_pinned(r.src_ip)
    sup = watchlist.is_suppressed(r.src_ip)
    return {
        "id": r.id, "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "protocol": r.protocol, "dst_port": r.dst_port,
        "attack_type": r.attack_type, "confidence": r.confidence,
        "risk_score": r.risk_score, "risk_level": r.risk_level,
        "is_pinned": pin, "is_suppressed": sup,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


@router.get("/system")
def get_system():
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    uptime_sec = time.time() - _start_time
    hrs = int(uptime_sec // 3600)
    mins = int((uptime_sec % 3600) // 60)
    secs = int(uptime_sec % 60)

    from backend.services.packet_capture import get_capture_stats
    from backend.services.stream_publisher import count as ws_count

    cap = get_capture_stats()

    hostname = platform.node()
    if len(hostname) > 6:
        hostname = hostname[:3] + "***" + hostname[-2:]

    mode_label = "Simulator"
    if not cap["sim_mode"]:
        mode_label = f"Live ({cap['iface'] or 'auto'})"

    return {
        "os": f"{platform.system()} {platform.release()}",
        "hostname": hostname,
        "cpu_cores": psutil.cpu_count(logical=True),
        "cpu_pct": psutil.cpu_percent(interval=0),
        "ram_total_gb": round(mem.total / (1024**3), 1),
        "ram_used_pct": mem.percent,
        "disk_free_pct": round(100 - disk.percent, 1),
        "uptime": f"{hrs}h {mins}m {secs}s",
        "uptime_sec": round(uptime_sec, 0),
        "capture_mode": mode_label,
        "ws_clients": ws_count(),
        "capture": {
            "admin": cap["admin"],
            "npcap": cap["npcap"],
            "packets_captured": cap["packets_captured"],
            "flows_completed": cap["flows_completed"],
            "active_flows": cap["flow_table_size"],
            "queue_depth": cap["queue_size"],
        },
    }


@router.get("/packets")
def get_packets(
    limit: int = Query(PKT_LIMIT, ge=1, le=1000),
    q: str | None = Query(None),
    risk_level: str | None = Query(None),
    since_minutes: int | None = Query(None, ge=1, le=1440),
    db: Session = Depends(get_db),
):
    qry = db.query(PacketEvent).filter(PacketEvent.created_at >= _start_dt)
    if since_minutes:
        cutoff = datetime.utcnow().timestamp() - (since_minutes * 60)
        cutoff_dt = datetime.utcfromtimestamp(cutoff)
        qry = qry.filter(PacketEvent.created_at >= cutoff_dt)
    if risk_level and risk_level.upper() != "ALL":
        qry = qry.filter(PacketEvent.risk_level == risk_level.upper())
    if q:
        txt = f"%{q.strip()}%"
        qry = qry.filter(
            PacketEvent.src_ip.ilike(txt) |
            PacketEvent.dst_ip.ilike(txt) |
            PacketEvent.attack_type.ilike(txt) |
            PacketEvent.protocol.ilike(txt)
        )
    rows = qry.order_by(desc(PacketEvent.created_at)).limit(limit).all()
    return [_serialize_event(r) for r in rows]


@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    total = (db.query(func.count(PacketEvent.id))
             .filter(PacketEvent.created_at >= _start_dt)
             .scalar()) or 0

    atk_cnt = db.query(func.count(PacketEvent.id)).filter(
        PacketEvent.attack_type != "NORMAL",
        PacketEvent.created_at >= _start_dt
    ).scalar() or 0

    breakdown_raw = db.query(
        PacketEvent.attack_type, func.count(PacketEvent.id)
    ).filter(
        PacketEvent.created_at >= _start_dt
    ).group_by(PacketEvent.attack_type).all()
    breakdown = {}
    for atype, cnt in breakdown_raw:
        breakdown[atype] = cnt

    pct = 0
    if total > 0:
        pct = round(atk_cnt / total * 100, 2)

    return {
        "total_events": total,
        "attack_events": atk_cnt,
        "suspicious_pct": pct,
        "attack_breakdown": breakdown,
        "top_risky_ips": risk_scoring.top_risky(10),
        "session_started_at": _start_dt.isoformat(),
    }


@router.get("/traffic")
def get_traffic(db: Session = Depends(get_db)):
    rows = (db.query(PacketEvent)
            .filter(PacketEvent.created_at >= _start_dt)
            .order_by(desc(PacketEvent.created_at))
            .limit(500).all())

    buckets = {}
    for r in rows:
        if not r.created_at:
            continue
        key = r.created_at.strftime("%H:%M")
        if key not in buckets:
            buckets[key] = {"time": key, "packets": 0, "attacks": 0}
        buckets[key]["packets"] += 1
        if r.attack_type != "NORMAL":
            buckets[key]["attacks"] += 1

    result = sorted(buckets.values(), key=lambda x: x["time"])
    return result


@router.get("/alerts")
def get_alerts(
    limit: int = Query(ALERT_LIMIT, ge=1, le=500),
    q: str | None = Query(None),
    risk_level: str | None = Query(None),
    attack_type: str | None = Query(None),
    since_minutes: int | None = Query(None, ge=1, le=1440),
    db: Session = Depends(get_db),
):
    qry = (db.query(PacketEvent)
           .filter(PacketEvent.attack_type != "NORMAL")
           .filter(PacketEvent.created_at >= _start_dt))
    if since_minutes:
        cutoff = datetime.utcnow().timestamp() - (since_minutes * 60)
        cutoff_dt = datetime.utcfromtimestamp(cutoff)
        qry = qry.filter(PacketEvent.created_at >= cutoff_dt)
    if risk_level and risk_level.upper() != "ALL":
        qry = qry.filter(PacketEvent.risk_level == risk_level.upper())
    if attack_type and attack_type.upper() != "ALL":
        qry = qry.filter(PacketEvent.attack_type == attack_type.upper())
    if q:
        txt = f"%{q.strip()}%"
        qry = qry.filter(
            PacketEvent.src_ip.ilike(txt) |
            PacketEvent.dst_ip.ilike(txt) |
            PacketEvent.attack_type.ilike(txt)
        )
    rows = qry.order_by(desc(PacketEvent.created_at)).limit(limit).all()
    return [_serialize_alert(r) for r in rows]


@router.get("/alerts/export")
def export_alerts(limit: int = Query(500, ge=1, le=5000), db: Session = Depends(get_db)):
    rows = (db.query(PacketEvent)
            .filter(PacketEvent.attack_type != "NORMAL")
            .filter(PacketEvent.created_at >= _start_dt)
            .order_by(desc(PacketEvent.created_at))
            .limit(limit).all())

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ID", "Timestamp", "Source IP", "Dest IP", "Protocol",
        "Dst Port", "Attack Type", "Confidence", "Risk Score", "Risk Level",
    ])
    for r in rows:
        writer.writerow([
            r.id,
            r.created_at.isoformat() if r.created_at else "",
            r.src_ip, r.dst_ip, r.protocol, r.dst_port,
            r.attack_type,
            round(r.confidence, 4) if r.confidence else "",
            r.risk_score, r.risk_level,
        ])

    buf.seek(0)
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    fname = f"netspectra_alerts_{ts}.csv"
    return StreamingResponse(
        buf,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={fname}"},
    )


@router.get("/ip/{ip}")
def get_ip_detail(ip: str, db: Session = Depends(get_db)):
    risk_info = risk_scoring.get_risk(ip)

    recent = (db.query(PacketEvent)
              .filter((PacketEvent.src_ip == ip) | (PacketEvent.dst_ip == ip))
              .order_by(desc(PacketEvent.created_at))
              .limit(50).all())
    evts = [_serialize_event(r) for r in recent]

    db_entry = db.query(IpRisk).filter(IpRisk.ip == ip).first()

    if not risk_info:
        risk_info = {
            "ip": ip,
            "current_risk_score": db_entry.current_risk_score if db_entry else 0,
            "risk_level": db_entry.risk_level if db_entry else "LOW",
            "total_events": db_entry.total_events if db_entry else 0,
            "last_attack_type": db_entry.last_attack_type if db_entry else "NORMAL",
        }

    return {"ip": ip, "risk": risk_info, "recent_events": evts}


@router.post("/model/train")
def retrain():
    from backend.ml.train import train
    try:
        train()
        return {"status": "success", "message": "Model trained successfully"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


@router.get("/watchlist")
def get_watchlist():
    return watchlist.get_all()


@router.post("/watchlist/pin/{ip}")
def pin_ip(ip: str):
    ok = watchlist.pin(ip)
    return {"status": "ok" if ok else "ignored", "ip": ip}


@router.delete("/watchlist/pin/{ip}")
def unpin_ip(ip: str):
    ok = watchlist.unpin(ip)
    return {"status": "ok" if ok else "not_found", "ip": ip}


@router.post("/watchlist/suppress/{ip}")
def suppress_ip(ip: str):
    ok = watchlist.suppress(ip)
    return {"status": "ok" if ok else "ignored", "ip": ip}


@router.delete("/watchlist/suppress/{ip}")
def unsuppress_ip(ip: str):
    ok = watchlist.unsuppress(ip)
    return {"status": "ok" if ok else "not_found", "ip": ip}
