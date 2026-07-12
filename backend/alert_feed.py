import random
from datetime import datetime

# Real-world known malicious IPs for convincing demo data
MALICIOUS_IPS = [
    "185.220.101.45",  # Tor exit - 100% abuse confidence
    "45.155.205.233",  # Known scanner
    "194.165.16.11",   # Brute force source
    "91.92.251.103",   # Malware C2
    "193.32.162.157",  # Port scanner
]

BENIGN_IPS = [
    "8.8.8.8",
    "1.1.1.1",
    "208.67.222.222",
    "9.9.9.9",
]

ALERT_TEMPLATES = [
    {
        "title": "SSH Brute Force Detected",
        "description": "Multiple failed SSH login attempts from external IP. 47 failures in 90 seconds targeting root account.",
        "alert_type": "brute_force",
        "raw_log": "sshd[1234]: Failed password for root from {ip} port 54321 ssh2 (x47)",
        "ip_pool": MALICIOUS_IPS,
    },
    {
        "title": "Suspicious Outbound Connection",
        "description": "Internal host initiated connection to flagged external IP on non-standard port 4444.",
        "alert_type": "intrusion",
        "raw_log": "FIREWALL ALERT: OUTBOUND TCP {ip}:4444 ESTABLISHED from 192.168.1.105",
        "ip_pool": MALICIOUS_IPS,
    },
    {
        "title": "Port Scan Detected",
        "description": "Sequential port scanning activity detected from external IP. 1024 ports probed in under 60 seconds.",
        "alert_type": "intrusion",
        "raw_log": "snort[999]: SCAN NMAP TCP {ip} -> 10.0.0.0/24 ports 1-1024",
        "ip_pool": MALICIOUS_IPS,
    },
    {
        "title": "Repeated Authentication Failure — Admin Panel",
        "description": "Web application admin panel experiencing credential stuffing attack. 200+ attempts in 5 minutes.",
        "alert_type": "brute_force",
        "raw_log": "nginx: 401 POST /admin/login from {ip} [200 attempts]",
        "ip_pool": MALICIOUS_IPS,
    },
    {
        "title": "Unusual DNS Query Volume",
        "description": "Internal host making abnormally high number of external DNS queries, possible DNS tunneling.",
        "alert_type": "data_exfiltration",
        "raw_log": "dns: 850 queries/min from 192.168.1.77 to {ip}",
        "ip_pool": MALICIOUS_IPS + BENIGN_IPS,
    },
    {
        "title": "Malware Download Attempt Blocked",
        "description": "Endpoint attempted to download executable from known malware distribution IP. Blocked by proxy.",
        "alert_type": "malware",
        "raw_log": "proxy: BLOCKED GET http://{ip}/update.exe — category: malware",
        "ip_pool": MALICIOUS_IPS,
    },
    {
        "title": "Internal Host — Lateral Movement Attempt",
        "description": "Compromised internal host attempting SMB connections across subnet. Possible ransomware propagation.",
        "alert_type": "ransomware",
        "raw_log": "SMB: Connection attempts from 192.168.1.55 to 192.168.1.{ip} port 445",
        "ip_pool": BENIGN_IPS,  # lateral movement — internal IPs look benign
    },
    {
        "title": "Phishing Link Click Detected",
        "description": "User clicked link in flagged email. Redirected to credential harvesting site at external IP.",
        "alert_type": "phishing",
        "raw_log": "proxy: GET http://{ip}/login.html — referrer: email-client [flagged phishing]",
        "ip_pool": MALICIOUS_IPS,
    },
]


def generate_alert() -> dict:
    template = random.choice(ALERT_TEMPLATES)
    ip = random.choice(template["ip_pool"])
    return {
        "title": template["title"],
        "description": template["description"],
        "alert_type": template["alert_type"],
        "source_ip": ip,
        "destination_ip": f"10.0.0.{random.randint(1, 254)}",
        "raw_log": template["raw_log"].replace("{ip}", ip),
        "timestamp": datetime.utcnow().isoformat(),
    }
