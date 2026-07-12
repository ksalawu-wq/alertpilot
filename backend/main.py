import asyncio
import logging
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import uvicorn

from enrichment import enrich_alert
from agent import analyze_alert
from actions import execute_action, get_blocked_ips
from database import (
    init_db, log_incident, get_incidents,
    get_audit_log, get_hitl_queue, resolve_hitl, get_stats
)
from agent_loop import run_once, agent_loop, start_agent, stop_agent, get_status

logging.basicConfig(level=logging.INFO)

app = FastAPI(title="AlertPilot API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AlertInput(BaseModel):
    title: str
    description: str
    alert_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    file_hash: Optional[str] = None
    url: Optional[str] = None
    timestamp: Optional[str] = None
    raw_log: Optional[str] = None


class HitlDecision(BaseModel):
    decision: str  # "approve" | "reject" | "escalate"
    reviewer: Optional[str] = "analyst"


@app.on_event("startup")
async def startup():
    init_db()
    # Start autonomous agent loop in background
    asyncio.create_task(agent_loop())


# ── Manual Analysis ──────────────────────────────────────────────
@app.post("/analyze")
async def analyze(alert: AlertInput):
    alert_dict = alert.model_dump(exclude_none=True)
    enrichment = await enrich_alert(alert_dict)
    analysis = await analyze_alert(alert_dict, enrichment)
    incident_id = log_incident(alert_dict, enrichment, analysis)
    action = execute_action(incident_id, analysis.get("severity", "INFO"), analysis, alert_dict)
    return {
        "incident_id": incident_id,
        "alert": alert_dict,
        "enrichment": enrichment,
        "analysis": analysis,
        "action_taken": action,
    }


@app.post("/analyze/sample")
async def analyze_sample():
    from alert_feed import generate_alert
    sample = AlertInput(
        title="Suspicious SSH Brute Force Detected",
        description="Multiple failed SSH login attempts from external IP within 2 minutes",
        alert_type="brute_force",
        source_ip="185.220.101.45",
        destination_ip="10.0.0.5",
        timestamp="2026-07-11T14:32:00Z",
        raw_log="Jul 11 14:32:01 server sshd[12345]: Failed password for root from 185.220.101.45 port 54321 ssh2",
    )
    return await analyze(sample)


# ── Agent Control ────────────────────────────────────────────────
@app.get("/agent/status")
async def agent_status():
    return get_status()


@app.api_route("/agent/trigger", methods=["GET", "POST"])
async def trigger_once():
    """Manually trigger one agent cycle — useful for demo."""
    incident_id = await run_once()
    return {"incident_id": incident_id, "message": "Agent cycle complete"}


# ── Incidents & Audit ────────────────────────────────────────────
@app.get("/incidents")
async def list_incidents(limit: int = 50):
    return get_incidents(limit)


@app.get("/incidents/{incident_id}/audit")
async def incident_audit(incident_id: int):
    return get_audit_log(incident_id)


@app.get("/audit")
async def full_audit(limit: int = 100):
    return get_audit_log(limit=limit)


@app.get("/stats")
async def stats():
    s = get_stats()
    s["blocked_ips"] = get_blocked_ips()
    s["agent"] = get_status()
    return s


# ── HITL Queue ───────────────────────────────────────────────────
@app.get("/hitl")
async def hitl_queue():
    return get_hitl_queue()


@app.post("/hitl/{queue_id}/resolve")
async def resolve(queue_id: int, body: HitlDecision):
    ok = resolve_hitl(queue_id, body.decision, body.reviewer)
    if not ok:
        raise HTTPException(status_code=404, detail="Queue item not found")
    return {"message": f"Resolved as: {body.decision}"}


# ── Health ───────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {"status": "ok", "version": "2.0.0"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
