import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DB_URL = f"sqlite:///{BASE_DIR / 'netspectra.db'}"

CORS_ORIGINS = ["http://localhost:5173", "http://localhost:3000"]

ATTACK_TYPES = ["NORMAL", "PORT_SCAN", "DOS", "BRUTE_FORCE", "BOTNET"]

RISK_WEIGHTS = {
    "NORMAL": 0, "PORT_SCAN": 60, "BRUTE_FORCE": 70,
    "DOS": 90, "BOTNET": 95,
}

RISK_LOW = 29
RISK_MED = 69
ALERT_THRESHOLD = 70

DECAY_WINDOW = 600
VOL_FACTOR = 0.05

FLOW_WINDOW = 60
FLOW_CLEANUP = 30

SIM_INTERVAL = 0.5
SIM_ATTACK_RATIO = 0.15

FORCE_SIMULATOR = os.environ.get("NETSPECTRA_SIM", "").lower() in ("1", "true", "yes")

SNIFF_IFACE = os.environ.get("NETSPECTRA_IFACE", None)
FLOW_IDLE_TIMEOUT = 3.0
FLOW_MAX_DURATION = 120.0
FLOW_QUEUE_MAX = 500
SNIFF_FILTER = "ip"

AUTH_PORTS = [21, 22, 80, 443, 445, 3389, 8080]

ML_DIR = BASE_DIR / "ml"
MODEL_PATH = ML_DIR / "artifacts" / "model.pkl"
ENCODER_PATH = ML_DIR / "artifacts" / "encoder.pkl"
SAMPLE_DATA_PATH = ML_DIR / "data" / "sample.csv"

N_SAMPLES = 5000
TEST_SIZE = 0.2
RAND_STATE = 42

PKT_LIMIT = 200
ALERT_LIMIT = 100

FEATURE_COLS = [
    "protocol_encoded", "packet_size", "packets_per_second",
    "bytes_per_second", "avg_packet_size", "flow_duration",
    "dst_port", "syn_flag_rate",
]
