# NetSpectra AI

**Real-Time Attack-Aware Deep Packet Inspection & Risk Scoring Platform**

A real-time DPI system that captures network packets, extracts flow features, classifies traffic into multiple attack types using ML, computes per-IP risk scores, and pushes real-time alerts via WebSockets.

---

## Features

- **Real-Time Packet Capture** — Live capture via Scapy with automatic fallback to a traffic simulator
- **Flow Aggregation** — 5-tuple flow tracking with rolling window stats (PPS, BPS, duration)
- **Multi-Class Attack Detection** — Classifies traffic as NORMAL, PORT_SCAN, DOS, BRUTE_FORCE, or BOTNET
- **Per-IP Risk Scoring** — Rolling risk score (0–100) with recency decay and confidence weighting
- **Real-Time Alerts** — WebSocket streaming of high-risk events to connected clients
- **REST API** — Full API for packets, stats, traffic time-series, alerts, and IP details
- **SQLite Persistence** — Lightweight database for event and risk storage
- **System Insights** — Local host telemetry and capture mode visibility in dashboard
- **Analyst Utilities** — Search, time/risk filters, pin IP, mute IP alerts, CSV export
- **SOC UI** — Black-theme live dashboard with inspector drawer for event deep-dive

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    NetSpectra AI Backend                │
│                                                         │
│  ┌──────────────┐    ┌───────────────────┐              │
│  │ Scapy Capture│───►│ Feature Extractor │              │
│  │   (or Sim)   │    └────────┬──────────┘              │
│  └──────────────┘             │                         │
│                               ▼                         │
│                     ┌─────────────────┐                 │
│                     │  ML Inference   │                 │
│                     │ (RandomForest)  │                 │
│                     └────────┬────────┘                 │
│                              │                          │
│                    ┌─────────▼─────────┐                │
│                    │  Risk Scoring     │                │
│                    │  Engine (per-IP)  │                │
│                    └────────┬──────────┘                │
│                             │                           │
│              ┌──────────────┼──────────────┐            │
│              ▼              ▼              ▼            │
│        ┌──────────┐  ┌──────────┐  ┌────────────┐       │
│        │ SQLite   │  │ REST API │  │ WebSocket  │       │
│        │ Database │  │ /api/*   │  │ /ws/stream │       │
│        └──────────┘  └──────────┘  └────────────┘       │
└─────────────────────────────────────────────────────────┘
```

---

## Project Structure

```
NetSpectraAI/
├── backend/
│   ├── main.py                  # FastAPI app entry point
│   ├── config.py                # All configurable thresholds & settings
│   ├── api/
│   │   └── routes.py            # REST API endpoints
│   ├── services/
│   │   ├── packet_capture.py    # Scapy live capture
│   │   ├── traffic_simulator.py # Synthetic traffic generator (fallback)
│   │   ├── feature_extractor.py # Packet → ML feature vector
│   │   ├── risk_scoring.py      # Per-IP rolling risk engine
│   │   └── stream_publisher.py  # WebSocket broadcast manager
│   ├── ml/
│   │   ├── train.py             # Model training script
│   │   ├── inference.py         # Load model & predict
│   │   ├── data/
│   │   │   └── sample.csv       # Auto-generated training data
│   │   └── artifacts/
│   │       ├── model.pkl        # Trained model
│   │       └── encoder.pkl      # Label encoder
│   └── database/
│       ├── db.py                # SQLAlchemy engine & session
│       └── models.py            # ORM models (PacketEvent, IpRisk)
├── frontend/                    # React SOC dashboard
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Quick Start (Backend)

### 1. Create virtual environment

```bash
python -m venv .venv
```

### 2. Activate it

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\Activate.ps1
```

**Windows (CMD):**
```cmd
.venv\Scripts\activate.bat
```

**Linux/macOS:**
```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Train the ML model (generates sample data if needed)

```bash
python -m backend.ml.train
```

### 5. Run the server

```bash
uvicorn backend.main:app --reload --port 8000
```

The API will be live at `http://localhost:8000` and the WebSocket stream at `ws://localhost:8000/ws/stream`.

### 6. Run frontend

```bash
cd frontend
npm install
npx vite --host localhost --port 5173
```

---

## API Endpoints

| Method | Endpoint             | Description                              |
|--------|----------------------|------------------------------------------|
| GET    | `/api/packets`       | Latest packet/flow events (limit param)  |
| GET    | `/api/stats`         | Attack breakdown, totals, top risky IPs  |
| GET    | `/api/traffic`       | Time-series data for charts              |
| GET    | `/api/alerts`        | Recent high-risk alerts                  |
| GET    | `/api/ip/{ip}`       | Detail view for a specific IP            |
| GET    | `/api/watchlist`     | Pinned and suppressed IP sets            |
| POST   | `/api/watchlist/pin/{ip}` | Pin source IP for analyst priority  |
| POST   | `/api/watchlist/suppress/{ip}` | Suppress alerts from source IP |
| POST   | `/api/model/train`   | Trigger model re-training                |
| WS     | `/ws/stream`         | Real-time event & alert stream           |

---

## Attack Types & Risk Weights

| Attack Type  | Risk Weight | Characteristics                                    |
|--------------|-------------|-----------------------------------------------------|
| NORMAL       | 0           | Mixed ports, low PPS, varied packet sizes           |
| PORT_SCAN    | 60          | Many dst ports, small packets, high PPS             |
| DOS          | 90          | Extreme PPS/BPS to same destination, repetitive     |
| BRUTE_FORCE  | 70          | Repeated connections to auth ports (22, 3389, etc.) |
| BOTNET       | 95          | Periodic beaconing, C2-like patterns                |

Risk levels: **LOW** (0–29) · **MEDIUM** (30–69) · **HIGH** (70–100)

---

## Troubleshooting

### Scapy requires admin/root permissions
The system automatically falls back to the **traffic simulator** if Scapy can't capture packets. No action needed — the simulator generates realistic attack patterns.

### Windows + Scapy
Install [Npcap](https://npcap.com/) (with WinPcap API compatibility mode) if you want live capture on Windows.

### Port 8000 already in use
```bash
uvicorn backend.main:app --reload --port 8001
```

---

## Real Traffic Testing Lab

You can generate controlled traffic without external tools:

```bash
python -m backend.tools.traffic_lab --mode benign --loops 80 --delay 0.08
python -m backend.tools.traffic_lab --mode scan --ip 127.0.0.1 --start-port 1 --end-port 900 --delay 0
python -m backend.tools.traffic_lab --mode dos-lite --url http://127.0.0.1:8000/api/system --workers 16 --bursts 12 --req-per-burst 24
python -m backend.tools.traffic_lab --mode auth-probe --ip 127.0.0.1 --loops 300 --delay 0.01
```

---

## Build Order (How to Implement)

Follow this order when building out each module:

1. **`backend/config.py`** — Define all constants, thresholds, window sizes
2. **`backend/database/models.py`** — Define PacketEvent and IpRisk ORM models
3. **`backend/database/db.py`** — Set up SQLAlchemy engine, session, table creation
4. **`backend/ml/train.py`** — Synthetic data generator + RandomForest training
5. **`backend/ml/inference.py`** — Load model artifacts + predict function
6. **`backend/services/traffic_simulator.py`** — Fake traffic/flow generator
7. **`backend/services/packet_capture.py`** — Scapy capture with simulator fallback
8. **`backend/services/feature_extractor.py`** — Raw packet → feature vector
9. **`backend/services/risk_scoring.py`** — Per-IP rolling risk calculator
10. **`backend/services/stream_publisher.py`** — WebSocket connection manager + broadcast
11. **`backend/api/routes.py`** — All REST endpoints
12. **`backend/main.py`** — Wire everything together, background worker, startup/shutdown

---

## License

MIT
#   N e t S p e c t r a - A I 
 
 