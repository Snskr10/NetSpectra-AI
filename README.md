# NetSpectra AI

**Real-Time Attack-Aware Deep Packet Inspection & Risk Scoring Platform**

A real-time DPI system that captures network packets, extracts flow features, classifies traffic into multiple attack types using ML, computes per-IP risk scores, and pushes real-time alerts via WebSockets.

---

## Features

- **Real-Time Packet Capture** — Live capture via Scapy with automatic fallback to traffic simulator
- **Flow Aggregation** — 5-tuple flow tracking with rolling window stats (PPS, BPS, duration)
- **Multi-Class Attack Detection** — NORMAL, PORT_SCAN, DOS, BRUTE_FORCE, BOTNET
- **Per-IP Risk Scoring** — Rolling score (0–100) with recency decay and confidence weighting
- **Real-Time Alerts** — WebSocket streaming of high-risk events
- **REST API** — Packets, stats, traffic time-series, alerts, IP details
- **SQLite Persistence** — Event and risk storage
- **System Insights** — Local host telemetry and capture mode visibility
- **Analyst Utilities** — Search, filters, pin IP, mute alerts, CSV export
- **SOC UI** — Black-theme dashboard with inspector drawer

---

## Architecture

```mermaid
flowchart TB
    subgraph Backend
        A[Scapy Capture / Simulator] --> B[Feature Extractor]
        B --> C[ML Inference - RandomForest]
        C --> D[Risk Scoring Engine]
        D --> E[SQLite Database]
        D --> F[REST API /api/*]
        D --> G[WebSocket /ws/stream]
    end
```

**Data flow:** Packet capture → Feature extraction → ML classification → Risk scoring → Database + API + WebSocket

---

## Project Structure

```
NetSpectraAI/
├── backend/
│   ├── main.py              # FastAPI app entry
│   ├── config.py            # Thresholds & settings
│   ├── api/routes.py        # REST endpoints
│   ├── services/
│   │   ├── packet_capture.py
│   │   ├── traffic_simulator.py
│   │   ├── feature_extractor.py
│   │   ├── risk_scoring.py
│   │   └── stream_publisher.py
│   ├── ml/
│   │   ├── train.py
│   │   ├── inference.py
│   │   └── data/
│   └── database/
│       ├── db.py
│       └── models.py
├── frontend/                # React SOC dashboard
├── requirements.txt
└── README.md
```

---

## Quick Start

### 1. Virtual environment

```bash
python -m venv .venv
```

**Activate:**

- Windows (PowerShell): `.\.venv\Scripts\Activate.ps1`
- Linux/macOS: `source .venv/bin/activate`

### 2. Install & train

```bash
pip install -r requirements.txt
python -m backend.ml.train
```

### 3. Run backend

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

API: `http://localhost:8000` · WebSocket: `ws://localhost:8000/ws/stream`

### 4. Run frontend

```bash
cd frontend
npm install
npx vite --host localhost --port 5173
```

Open `http://localhost:5173`

### Simulator mode (no Npcap needed)

```powershell
$env:NETSPECTRA_SIM="1"; uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/packets` | Latest flow events |
| GET | `/api/stats` | Attack breakdown, top risky IPs |
| GET | `/api/traffic` | Time-series for charts |
| GET | `/api/alerts` | Recent alerts |
| GET | `/api/ip/{ip}` | IP detail view |
| GET | `/api/watchlist` | Pinned & suppressed IPs |
| POST | `/api/watchlist/pin/{ip}` | Pin IP |
| POST | `/api/watchlist/suppress/{ip}` | Mute alerts from IP |
| POST | `/api/model/train` | Re-train model |
| WS | `/ws/stream` | Real-time event stream |

---

## Attack Types & Risk Weights

| Type | Weight | Description |
|------|--------|-------------|
| NORMAL | 0 | Mixed ports, low PPS |
| PORT_SCAN | 60 | Many ports, high PPS |
| DOS | 90 | Flood, extreme PPS/BPS |
| BRUTE_FORCE | 70 | Auth port probes |
| BOTNET | 95 | Beaconing, C2 patterns |

**Risk levels:** LOW (0–29) · MEDIUM (30–69) · HIGH (70–100)

---

## Troubleshooting

- **Scapy fails** → System falls back to simulator. Set `NETSPECTRA_SIM=1` to force it.
- **Windows live capture** → Install [Npcap](https://npcap.com/) (WinPcap API mode).
- **Port 8000 busy** → Use `--port 8001`.

---

## Traffic Testing Lab

```bash
python -m backend.tools.traffic_lab --mode benign --loops 80 --delay 0.08
python -m backend.tools.traffic_lab --mode scan --ip 127.0.0.1 --start-port 1 --end-port 900
python -m backend.tools.traffic_lab --mode dos-lite --url http://127.0.0.1:8000/api/system --workers 16 --bursts 12
python -m backend.tools.traffic_lab --mode auth-probe --ip 127.0.0.1 --loops 300 --delay 0.01
```

---

## License

MIT
