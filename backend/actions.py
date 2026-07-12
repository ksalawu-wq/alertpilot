from database import audit, update_incident_action, add_to_hitl_queue

# Simulated blocklist (in production this would call firewall API)
BLOCKED_IPS: set = set()


def execute_action(incident_id: int, severity: str, analysis: dict, alert: dict):
    """
    Agent autonomously decides and executes actions based on severity.
    Returns a description of what was done.
    """
    source_ip = alert.get("source_ip")
    tags = analysis.get("tags", [])

    if severity == "CRITICAL":
        return _handle_critical(incident_id, source_ip, analysis, alert)

    elif severity == "HIGH":
        return _handle_high(incident_id, source_ip, analysis, alert)

    elif severity == "MEDIUM":
        return _handle_medium(incident_id, source_ip, analysis, alert)

    elif severity == "LOW":
        return _handle_low(incident_id, source_ip, analysis)

    else:  # INFO
        return _handle_info(incident_id, analysis)


def _handle_critical(incident_id, source_ip, analysis, alert):
    actions = []

    # Auto-block IP
    if source_ip:
        BLOCKED_IPS.add(source_ip)
        audit(incident_id, "IP_BLOCKED",
              f"AUTO-BLOCKED {source_ip} — CRITICAL severity, immediate threat",
              actor="agent",
              metadata={"ip": source_ip, "reason": analysis.get("summary")})
        actions.append(f"IP {source_ip} auto-blocked at perimeter")

    # Flag for HITL even on auto-action (critical needs human awareness)
    add_to_hitl_queue(incident_id,
                      f"CRITICAL severity auto-action taken. Human review required. {analysis.get('summary', '')}")
    actions.append("Incident escalated to analyst queue")

    audit(incident_id, "ACTION_EXECUTED",
          f"CRITICAL response: {'; '.join(actions)}", actor="agent")

    action_summary = " | ".join(actions)
    update_incident_action(incident_id, action_summary)
    return action_summary


def _handle_high(incident_id, source_ip, analysis, alert):
    actions = []

    # Block IP if confidence is high enough
    confidence = analysis.get("confidence", 0)
    if source_ip and confidence >= 75:
        BLOCKED_IPS.add(source_ip)
        audit(incident_id, "IP_BLOCKED",
              f"AUTO-BLOCKED {source_ip} — HIGH severity, confidence {confidence}%",
              actor="agent",
              metadata={"ip": source_ip, "confidence": confidence})
        actions.append(f"IP {source_ip} auto-blocked (confidence: {confidence}%)")
    elif source_ip:
        audit(incident_id, "IP_FLAGGED",
              f"Flagged {source_ip} for monitoring — HIGH severity but confidence below threshold ({confidence}%)",
              actor="agent")
        actions.append(f"IP {source_ip} flagged for monitoring")

    # Always queue HIGH for human review
    add_to_hitl_queue(incident_id,
                      f"HIGH severity incident requires analyst review. Confidence: {confidence}%")
    actions.append("Queued for analyst review")

    audit(incident_id, "ACTION_EXECUTED",
          f"HIGH response: {'; '.join(actions)}", actor="agent")

    action_summary = " | ".join(actions)
    update_incident_action(incident_id, action_summary)
    return action_summary


def _handle_medium(incident_id, source_ip, analysis, alert):
    actions = []

    # Log and monitor only
    if source_ip:
        audit(incident_id, "IP_MONITORED",
              f"Added {source_ip} to watchlist — MEDIUM severity, monitoring for escalation",
              actor="agent",
              metadata={"ip": source_ip})
        actions.append(f"IP {source_ip} added to watchlist")

    # Check if false positive indicators exist
    fp_indicators = analysis.get("false_positive_indicators", [])
    if fp_indicators and len(fp_indicators) > 0 and "Qwen not yet" not in fp_indicators[0]:
        audit(incident_id, "FALSE_POSITIVE_POSSIBLE",
              f"Possible false positive detected: {fp_indicators[0]}",
              actor="agent")
        actions.append("Flagged as possible false positive")

    actions.append("Logged for 24h monitoring")
    audit(incident_id, "ACTION_EXECUTED",
          f"MEDIUM response: {'; '.join(actions)}", actor="agent")

    action_summary = " | ".join(actions)
    update_incident_action(incident_id, action_summary)
    return action_summary


def _handle_low(incident_id, source_ip, analysis):
    action = "Logged to incident register. No immediate action required."
    audit(incident_id, "ACTION_EXECUTED", action, actor="agent")
    update_incident_action(incident_id, action)
    return action


def _handle_info(incident_id, analysis):
    action = "Informational alert logged. No action taken."
    audit(incident_id, "ACTION_EXECUTED", action, actor="agent")
    update_incident_action(incident_id, action)
    return action


def get_blocked_ips():
    return list(BLOCKED_IPS)
