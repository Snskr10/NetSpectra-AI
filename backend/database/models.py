from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class PacketEvent(Base):
    __tablename__ = "packet_events"
    id = Column(Integer, primary_key=True, autoincrement=True)
    src_ip = Column(String, nullable=False)
    dst_ip = Column(String, nullable=False)
    protocol = Column(String, nullable=False)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    packet_size = Column(Float)
    pps = Column(Float)
    bps = Column(Float)
    avg_packet_size = Column(Float)
    flow_duration = Column(Float)
    attack_type = Column(String, default="NORMAL")
    confidence = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)
    risk_level = Column(String, default="LOW")
    created_at = Column(DateTime, default=datetime.utcnow)

class IpRisk(Base):
    __tablename__ = "ip_risks"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ip = Column(String, unique=True, index=True, nullable=False)
    current_risk_score = Column(Float, default=0.0)
    risk_level = Column(String, default="LOW")
    last_seen = Column(DateTime, default=datetime.utcnow)
    total_events = Column(Integer, default=0)
    last_attack_type = Column(String, default="NORMAL")
