import httpx
import os
from dotenv import load_dotenv
from pathlib import Path

# Always load .env from the same directory as this file
load_dotenv(dotenv_path=Path(__file__).parent / ".env")

VT_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")

HTTP_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


async def check_ip_abuseipdb(ip: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSE_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            )
            data = resp.json().get("data", {})
            return {
                "source": "AbuseIPDB",
                "ip": ip,
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country_code": data.get("countryCode", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "domain": data.get("domain", "Unknown"),
                "is_tor": data.get("isTor", False),
                "usage_type": data.get("usageType", "Unknown"),
            }
    except Exception as e:
        return {"source": "AbuseIPDB", "error": str(e), "ip": ip}


async def check_ip_virustotal(ip: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VT_KEY},
            )
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "source": "VirusTotal",
                "ip": ip,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "country": data.get("country", "Unknown"),
                "as_owner": data.get("as_owner", "Unknown"),
                "reputation": data.get("reputation", 0),
            }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e), "ip": ip}


async def check_hash_virustotal(file_hash: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers={"x-apikey": VT_KEY},
            )
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "source": "VirusTotal",
                "hash": file_hash,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "name": data.get("meaningful_name", "Unknown"),
                "type": data.get("type_description", "Unknown"),
            }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e), "hash": file_hash}


async def enrich_alert(alert: dict) -> dict:
    enrichment = {}
    if alert.get("source_ip"):
        enrichment["abuseipdb"] = await check_ip_abuseipdb(alert["source_ip"])
        enrichment["virustotal_ip"] = await check_ip_virustotal(alert["source_ip"])
    if alert.get("file_hash"):
        enrichment["virustotal_hash"] = await check_hash_virustotal(alert["file_hash"])
    return enrichment
