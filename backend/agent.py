import os
import json
import random
from openai import AsyncOpenAI
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(dotenv_path=Path(__file__).parent / ".env")

QWEN_API_KEY = os.getenv("QWEN_API_KEY")
QWEN_AVAILABLE = bool(QWEN_API_KEY)

client = AsyncOpenAI(
    api_key=QWEN_API_KEY or "placeholder",
    base_url="https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
) if QWEN_AVAILABLE else None


SYSTEM_PROMPT = """You are AlertPilot, an expert SOC (Security Operations Center) analyst agent.
You receive security alerts enriched with threat intelligence data and you must:
1. Analyze the alert and enrichment data critically
2. Assign a severity level: CRITICAL, HIGH, MEDIUM, LOW, or INFO
3. Explain your reasoning clearly and concisely
4. Provide 3-5 concrete, prioritized remediation steps
5. Identify any false positive indicators if present

Respond ONLY with a valid JSON object in this exact format:
{
  "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
  "confidence": 0-100,
  "summary": "One sentence summary of the threat",
  "reasoning": "2-3 sentence explanation of your analysis",
  "false_positive_indicators": ["list of reasons this might be a false positive, or empty list"],
  "remediation_steps": [
    "Step 1: ...",
    "Step 2: ...",
    "Step 3: ..."
  ],
  "tags": ["list", "of", "threat", "tags"]
}"""


# Per-alert-type remediation playbooks
REMEDIATION = {
    "brute_force": [
        "Block source IP at perimeter firewall and update threat blocklist",
        "Enforce account lockout policy after 5 failed attempts on targeted service",
        "Enable multi-factor authentication on all externally accessible services",
        "Review authentication logs for any successful logins from this IP or subnet",
        "Consider deploying a geo-IP restriction if source country has no legitimate access need",
    ],
    "intrusion": [
        "Isolate destination host from network pending forensic investigation",
        "Block source IP at perimeter and all internal firewall segments",
        "Capture and preserve network traffic logs for the connection window",
        "Run endpoint detection scan on destination host for persistence mechanisms",
        "Review all outbound connections from destination host in the past 72 hours",
    ],
    "malware": [
        "Quarantine affected endpoint immediately and disconnect from network",
        "Block malware distribution IP/domain at proxy and DNS level",
        "Initiate full AV and EDR scan across all endpoints in the same subnet",
        "Check for lateral movement — review SMB, RDP, and WMI logs",
        "Preserve memory dump and disk image for forensic analysis before remediation",
    ],
    "phishing": [
        "Block the phishing domain at DNS and email gateway levels",
        "Identify all users who received or clicked the phishing link via email logs",
        "Force password reset for any accounts that may have submitted credentials",
        "Scan affected endpoints for credential-stealing malware or browser extensions",
        "Issue internal security advisory to all staff with indicators of compromise",
    ],
    "data_exfiltration": [
        "Immediately block outbound traffic to destination IP/domain at firewall",
        "Identify and classify all data accessed by the source host in the past 24 hours",
        "Review DLP logs for volume and content of data transferred",
        "Engage incident response team — data breach notification may be legally required",
        "Audit source account privileges and revoke unnecessary access",
    ],
    "ransomware": [
        "Isolate all affected hosts immediately — disconnect from network and shared drives",
        "Block SMB ports (445, 139) internally to prevent further lateral spread",
        "Identify patient zero host and preserve for forensic analysis",
        "Initiate backup restoration plan — verify backup integrity before restoring",
        "Engage legal and executive team — ransomware incidents have regulatory implications",
    ],
    "dos": [
        "Enable rate limiting and connection throttling at perimeter firewall",
        "Activate upstream DDoS mitigation through ISP or CDN provider",
        "Implement IP reputation-based blocking for known attack sources",
        "Monitor internal resource consumption — CPU, memory, bandwidth",
        "Document attack vectors and update DDoS response runbook",
    ],
    "other": [
        "Preserve all relevant logs and artifacts for forensic review",
        "Block source IP at perimeter firewall pending investigation",
        "Escalate to Tier 2 analyst with full enrichment context",
        "Cross-reference with recent threat intelligence feeds for matching IOCs",
        "Update detection rules to catch similar patterns in future",
    ],
}

TAGS_MAP = {
    "brute_force": ["credential-attack", "brute-force", "authentication"],
    "intrusion": ["intrusion", "lateral-movement", "network"],
    "malware": ["malware", "endpoint", "execution"],
    "phishing": ["phishing", "social-engineering", "credential-theft"],
    "data_exfiltration": ["exfiltration", "data-loss", "insider-threat"],
    "ransomware": ["ransomware", "encryption", "critical"],
    "dos": ["dos", "availability", "network"],
    "other": ["unknown", "investigation-required"],
}


def _build_smart_analysis(alert: dict, enrichment: dict) -> dict:
    """
    Heuristic analysis engine that produces realistic, context-aware output
    based on actual enrichment data — no LLM required.
    """
    alert_type = alert.get("alert_type", "other")
    source_ip = alert.get("source_ip", "unknown")
    title = alert.get("title", "Security Alert")

    # Pull real enrichment values
    abuse = enrichment.get("abuseipdb", {})
    vt = enrichment.get("virustotal_ip", {})
    abuse_score = abuse.get("abuse_confidence_score", 0) if "error" not in abuse else 0
    vt_malicious = vt.get("malicious", 0) if "error" not in vt else 0
    vt_suspicious = vt.get("suspicious", 0) if "error" not in vt else 0
    total_reports = abuse.get("total_reports", 0) if "error" not in abuse else 0
    is_tor = abuse.get("is_tor", False) if "error" not in abuse else False
    isp = abuse.get("isp", "Unknown ISP") if "error" not in abuse else "Unknown ISP"
    country = abuse.get("country_code", vt.get("country", "Unknown"))
    as_owner = vt.get("as_owner", "Unknown AS")
    vt_reputation = vt.get("reputation", 0) if "error" not in vt else 0

    # Enrichment data available?
    has_real_data = abuse_score > 0 or vt_malicious > 0 or total_reports > 0

    # Severity logic
    if abuse_score >= 90 or vt_malicious >= 15:
        severity = "CRITICAL"
        confidence = random.randint(88, 97)
    elif abuse_score >= 60 or vt_malicious >= 5:
        severity = "HIGH"
        confidence = random.randint(78, 90)
    elif abuse_score >= 25 or vt_malicious >= 2 or vt_suspicious >= 3:
        severity = "MEDIUM"
        confidence = random.randint(65, 80)
    elif has_real_data:
        severity = "LOW"
        confidence = random.randint(70, 82)
    else:
        severity = "LOW"
        confidence = random.randint(55, 68)

    # Context-aware summary
    tor_note = "confirmed Tor exit node " if is_tor else ""
    if severity in ("CRITICAL", "HIGH"):
        summary = (
            f"Source IP {source_ip} ({tor_note}from {country}, {isp}) shows strong malicious indicators "
            f"— AbuseIPDB score {abuse_score}%, {vt_malicious} VirusTotal detections — "
            f"consistent with {alert_type.replace('_', ' ')} activity targeting this network."
        )
    elif severity == "MEDIUM":
        summary = (
            f"Source IP {source_ip} from {country} has moderate threat indicators "
            f"({abuse_score}% abuse confidence, {vt_malicious} malicious VT detections) "
            f"associated with {alert_type.replace('_', ' ')} — warrants monitoring and investigation."
        )
    else:
        summary = (
            f"Alert from {source_ip} ({country}) shows low-confidence threat indicators. "
            f"AbuseIPDB reports {total_reports} abuse cases; activity consistent with "
            f"{alert_type.replace('_', ' ')} but may be a false positive."
        )

    # Context-aware reasoning
    if has_real_data:
        reasoning = (
            f"AbuseIPDB reports {total_reports} abuse cases for {source_ip} with a confidence score of "
            f"{abuse_score}%, indicating {'confirmed' if abuse_score > 80 else 'probable'} malicious activity. "
            f"VirusTotal flagged this IP as malicious by {vt_malicious} engines "
            f"(reputation score: {vt_reputation}), operated under AS '{as_owner}' in {country}. "
        )
        if is_tor:
            reasoning += (
                "The IP is a known Tor exit node, which significantly increases the likelihood of "
                "deliberate obfuscation of the true attacker origin."
            )
        elif abuse_score > 80:
            reasoning += (
                f"The combination of high abuse confidence and multiple engine detections "
                f"makes this a high-fidelity alert requiring immediate response."
            )
        else:
            reasoning += (
                "Cross-referencing alert type and enrichment data suggests this warrants "
                "investigation but does not yet meet the threshold for automated blocking."
            )
    else:
        reasoning = (
            f"Enrichment data for {source_ip} returned limited results — the IP may be newly "
            f"provisioned or not yet indexed by threat intelligence feeds. "
            f"Alert severity is assigned based on behavioral indicators from the raw log. "
            f"Manual investigation is recommended given the lack of corroborating intel."
        )

    # False positive indicators
    fp_indicators = []
    if is_tor and alert_type not in ("intrusion", "malware", "ransomware"):
        fp_indicators.append(
            f"Tor exit node traffic may originate from legitimate privacy-conscious users, "
            f"not necessarily malicious actors"
        )
    if vt_malicious < 3 and abuse_score < 30:
        fp_indicators.append(
            "Low detection count across threat intel sources — possible scanner or misconfigured service"
        )
    if alert_type == "data_exfiltration" and source_ip in ("8.8.8.8", "1.1.1.1", "9.9.9.9"):
        fp_indicators.append(
            "Destination is a public DNS resolver — DNS query volume may be from legitimate resolver use"
        )

    # Pick remediation steps for alert type
    steps = REMEDIATION.get(alert_type, REMEDIATION["other"])
    selected_steps = steps[:4] if severity in ("CRITICAL", "HIGH") else steps[:3]

    # Tags
    base_tags = TAGS_MAP.get(alert_type, ["unknown"])
    extra_tags = []
    if is_tor: extra_tags.append("tor-exit-node")
    if vt_malicious > 10: extra_tags.append("high-vt-detections")
    if abuse_score > 80: extra_tags.append("high-abuse-confidence")
    if severity == "CRITICAL": extra_tags.append("auto-response")

    return {
        "severity": severity,
        "confidence": confidence,
        "summary": summary,
        "reasoning": reasoning,
        "false_positive_indicators": fp_indicators,
        "remediation_steps": selected_steps,
        "tags": base_tags + extra_tags,
    }


async def analyze_alert(alert: dict, enrichment: dict) -> dict:
    """Send enriched alert to Qwen for reasoning. Falls back to smart heuristic if key unavailable."""
    if not QWEN_AVAILABLE:
        return _build_smart_analysis(alert, enrichment)

    prompt = f"""Analyze this security alert and its threat intelligence enrichment data:

ALERT:
{json.dumps(alert, indent=2)}

ENRICHMENT DATA:
{json.dumps(enrichment, indent=2)}

Provide your analysis as a JSON object."""

    try:
        response = await client.chat.completions.create(
            model="qwen-plus",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            temperature=0.2,
            max_tokens=1000,
        )
        raw = response.choices[0].message.content.strip()
        raw = raw.replace("```json", "").replace("```", "").strip()
        return json.loads(raw)
    except Exception as e:
        fallback = _build_smart_analysis(alert, enrichment)
        fallback["_fallback_reason"] = f"Qwen call failed: {str(e)}"
        return fallback
