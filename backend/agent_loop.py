import asyncio
import logging
from datetime import datetime

from alert_feed import generate_alert
from enrichment import enrich_alert
from agent import analyze_alert
from actions import execute_action
from database import log_incident, audit

logger = logging.getLogger("alertpilot.agent")

# Agent state
_running = False
_interval = 30  # seconds between alert checks
_processed = 0
_last_run = None


async def run_once():
    """Process a single alert through the full agent pipeline."""
    global _processed, _last_run

    alert = generate_alert()
    logger.info(f"[AGENT] Processing: {alert['title']} from {alert.get('source_ip')}")

    try:
        # Step 1: Enrich
        enrichment = await enrich_alert(alert)

        # Step 2: Qwen analysis
        analysis = await analyze_alert(alert, enrichment)

        # Step 3: Log to DB
        incident_id = log_incident(alert, enrichment, analysis)

        # Step 4: Execute action autonomously
        action = execute_action(incident_id, analysis.get("severity", "INFO"), analysis, alert)

        _processed += 1
        _last_run = datetime.utcnow().isoformat()

        logger.info(f"[AGENT] Incident #{incident_id} | {analysis.get('severity')} | Action: {action}")
        return incident_id

    except Exception as e:
        logger.error(f"[AGENT] Pipeline error: {e}")
        return None


async def agent_loop():
    """Main autonomous loop — runs forever, processing alerts on interval."""
    global _running
    _running = True
    logger.info(f"[AGENT] Autonomous loop started. Interval: {_interval}s")

    while _running:
        await run_once()
        await asyncio.sleep(_interval)


def start_agent(interval: int = 30):
    global _interval
    _interval = interval


def stop_agent():
    global _running
    _running = False
    logger.info("[AGENT] Loop stopped.")


def get_status():
    return {
        "running": _running,
        "interval_seconds": _interval,
        "alerts_processed": _processed,
        "last_run": _last_run,
    }
