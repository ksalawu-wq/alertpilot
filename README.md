# AlertPilot 🛡️
### Autonomous SOC Triage Agent | QwenCloud Hackathon 2026 — Track 4: Autopilot Agent

AlertPilot is an autonomous Security Operations Center (SOC) agent that receives security alerts, enriches them with real-time threat intelligence, reasons over the data using Qwen, takes action autonomously, and logs every decision to a tamper-evident audit trail — all without human input.

---

## Demo Video
[Watch on YouTube](#) <!-- Replace with your YouTube link -->

---

## How It Works

```
Alert Ingested → Enrich (AbuseIPDB + VirusTotal) → Qwen Reasons → Agent Acts → Audit Logged
```

**Four-stage autonomous pipeline:**
1. **Ingest** — Autonomous alert feed generates realistic security events every 30 seconds
2. **Enrich** — Real-time IP reputation lookup via AbuseIPDB and VirusTotal
3. **Reason** — Qwen analyzes enriched context, assigns severity, confidence, and remediation steps
4. **Act** — Agent executes autonomously based on severity:
   - `CRITICAL` → Auto-block IP + escalate to analyst queue
   - `HIGH` → Flag for monitoring + queue for human review
   - `MEDIUM` → Add to watchlist
   - `LOW/INFO` → Log to incident register

---

## Features

- **Autonomous Agent Loop** — runs continuously without human input, configurable interval
- **Real Threat Intelligence** — live AbuseIPDB and VirusTotal enrichment per alert
- **Qwen-Powered Reasoning** — structured JSON analysis with severity, confidence, reasoning, and remediation steps
- **Human-in-the-Loop Queue** — analysts can Approve, Reject, or Monitor agent decisions
- **Full Audit Trail** — every agent decision logged with timestamp, actor, and reasoning
- **Real-time Dashboard** — live feed, stats, HITL queue, and toast notifications
- **Manual Triage** — direct alert submission with immediate Qwen analysis

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    React Dashboard                       │
│  Dashboard | Live Feed | HITL Queue | Audit | Triage    │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTP (REST)
┌──────────────────────▼──────────────────────────────────┐
│                  FastAPI Backend                         │
│                                                         │
│  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │ Agent Loop  │  │  Enrichment  │  │    Actions    │  │
│  │  (30s tick) │  │ AbuseIPDB +  │  │  block/flag/  │  │
│  │             │  │  VirusTotal  │  │  queue/log    │  │
│  └──────┬──────┘  └──────┬───────┘  └───────┬───────┘  │
│         │                │                  │           │
│         └────────────────▼──────────────────┘           │
│                    ┌──────────┐                          │
│                    │   Qwen   │ ← dashscope-intl.        │
│                    │  (LLM)   │   aliyuncs.com           │
│                    └──────────┘                          │
│                    ┌──────────┐                          │
│                    │  SQLite  │                          │
│                    │   DB     │                          │
│                    └──────────┘                          │
└─────────────────────────────────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| LLM | Qwen (via Alibaba Cloud DashScope) |
| Backend | Python 3.11, FastAPI, Uvicorn |
| Threat Intel | AbuseIPDB API, VirusTotal API v3 |
| Database | SQLite |
| Frontend | React 18 |
| HTTP Client | httpx (async) |

---

## Project Structure

```
alertpilot/
├── backend/
│   ├── main.py          # FastAPI app + all endpoints
│   ├── agent.py         # Qwen reasoning engine
│   ├── agent_loop.py    # Autonomous agent loop
│   ├── enrichment.py    # AbuseIPDB + VirusTotal integration
│   ├── actions.py       # Action executor (block/flag/queue/log)
│   ├── alert_feed.py    # Simulated alert feed generator
│   ├── database.py      # SQLite — incidents, audit log, HITL queue
│   ├── requirements.txt
│   └── .env.example
└── frontend/
    └── src/
        └── App.js       # React dashboard
```

---

## Setup & Installation

### Prerequisites
- Python 3.10+
- Node.js 18+
- Qwen Cloud API key (via [Alibaba Cloud DashScope](https://dashscope-intl.aliyuncs.com))
- AbuseIPDB API key (free at [abuseipdb.com](https://www.abuseipdb.com))
- VirusTotal API key (free at [virustotal.com](https://www.virustotal.com))

### Backend

```bash
cd backend
pip install -r requirements.txt

# Create .env file
cp .env.example .env
# Add your API keys to .env

python main.py
# Backend runs at http://localhost:8000
```

### Frontend

```bash
cd frontend
npm install
npm start
# Dashboard runs at http://localhost:3000
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/analyze` | Manually submit and analyze an alert |
| POST | `/analyze/sample` | Run sample brute-force alert |
| GET | `/agent/status` | Agent loop status and stats |
| GET | `/agent/trigger` | Manually trigger one agent cycle |
| GET | `/incidents` | List all incidents |
| GET | `/audit` | Full audit trail |
| GET | `/hitl` | Pending human review queue |
| POST | `/hitl/{id}/resolve` | Resolve HITL item (approve/reject/monitor) |
| GET | `/stats` | Dashboard statistics |

---

## Qwen Cloud Integration

AlertPilot uses the Qwen API via Alibaba Cloud's DashScope infrastructure:

```python
client = AsyncOpenAI(
    api_key=QWEN_API_KEY,
    base_url="https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
)

response = await client.chat.completions.create(
    model="qwen-plus",
    messages=[
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": enriched_alert_prompt},
    ],
    temperature=0.2,
)
```

Qwen returns structured JSON with severity, confidence score, reasoning, false positive indicators, remediation steps, and threat tags — all driven by real threat intelligence data.

---

## Hackathon Track

**Track 4 — Autopilot Agent**

AlertPilot automates the full SOC alert triage workflow end-to-end:
- Alert ingestion → threat investigation → decision-making → action execution → audit logging
- Human oversight via HITL queue without making humans the bottleneck
- Every autonomous decision explainable and reversible

---

## Built By

Kabiru Muhammad Salawu
B.Sc. Cybersecurity, Air Force Institute of Technology (AFIT), Nigeria
QwenCloud Hackathon 2026
