import json
import random
import threading
import time
from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
OUTPUT_FILE = BASE_DIR / "data" / "sample_alerts.json"
RULE_ID_RANGE = (100000, 100999)
LOG_WRITE_DELAY_SECONDS = 10
SIMULATION_PROFILES = {
    "failed-login": {
        "severity_options": [10, 15],
        "descriptions": [
            "Multiple failed login attempts detected",
            "Brute-force login pattern observed on VPN gateway",
        ],
        "agents": ["finance-laptop-07", "vpn-gateway-01", "identity-node-03"],
        "source_ips": ["203.0.113.10", "198.51.100.77", "45.33.12.9"],
    },
    "malware": {
        "severity_options": [15],
        "descriptions": [
            "Known malware hash detected on endpoint",
            "Ransomware-like binary dropped on monitored host",
        ],
        "agents": ["web-server-01", "db-server-02", "finance-laptop-07"],
        "source_ips": ["198.51.100.23", "203.0.113.10", "185.22.44.91"],
    },
    "suspicious-activity": {
        "severity_options": [5, 10],
        "descriptions": [
            "Unexpected outbound connection to rare destination",
            "Suspicious PowerShell execution observed",
            "Beaconing behavior detected from endpoint",
        ],
        "agents": ["dev-workstation-11", "web-server-01", "db-server-02"],
        "source_ips": ["172.16.0.22", "10.0.0.5", "91.240.118.14"],
    },
    "privilege-escalation": {
        "severity_options": [10, 15],
        "descriptions": [
            "Privilege escalation behavior detected",
            "Unauthorized administrative token usage observed",
        ],
        "agents": ["db-server-02", "identity-node-03", "finance-laptop-07"],
        "source_ips": ["192.168.1.18", "198.51.100.88", "103.77.12.44"],
    },
    "lateral-movement": {
        "severity_options": [10, 15],
        "descriptions": [
            "Remote service creation pattern detected across hosts",
            "Potential lateral movement using SMB and admin shares",
        ],
        "agents": ["web-server-01", "db-server-02", "ops-jumpbox-01"],
        "source_ips": ["10.10.4.7", "192.168.1.12", "198.51.100.155"],
    },
}
_generator_thread = None


def ensure_output_directory():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)


def generate_alert(profile_key=None):
    selected_key = profile_key if profile_key in SIMULATION_PROFILES else random.choice(list(SIMULATION_PROFILES))
    profile = SIMULATION_PROFILES[selected_key]

    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "rule_id": str(random.randint(*RULE_ID_RANGE)),
        "severity": random.choice(profile["severity_options"]),
        "description": random.choice(profile["descriptions"]),
        "agent": random.choice(profile["agents"]),
        "source_ip": random.choice(profile["source_ips"]),
    }


def build_custom_alert(severity, description, agent="monitor-agent-01", source_ip="127.0.0.1"):
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "rule_id": str(random.randint(*RULE_ID_RANGE)),
        "severity": severity,
        "description": description,
        "agent": agent,
        "source_ip": source_ip,
    }


def append_alert_to_file(alert):
    if OUTPUT_FILE.exists():
        existing_content = OUTPUT_FILE.read_text(encoding="utf-8").strip()
        if existing_content:
            try:
                existing_data = json.loads(existing_content)
            except json.JSONDecodeError:
                existing_data = None

            if isinstance(existing_data, dict) and isinstance(existing_data.get("alerts"), list):
                existing_data["alerts"].append(alert)
                OUTPUT_FILE.write_text(json.dumps(existing_data, indent=2) + "\n", encoding="utf-8")
                return

            if isinstance(existing_data, list):
                existing_data.append(alert)
                OUTPUT_FILE.write_text(json.dumps(existing_data, indent=2) + "\n", encoding="utf-8")
                return

    with open(OUTPUT_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(alert) + "\n")


def _persist_alert(alert, prefix):
    ensure_output_directory()
    append_alert_to_file(alert)
    print(f"{prefix}: {alert}")


def schedule_alert_write(alert, prefix="Generated alert", delay_seconds=LOG_WRITE_DELAY_SECONDS):
    timer = threading.Timer(delay_seconds, _persist_alert, args=(alert, prefix))
    timer.daemon = True
    timer.start()
    return timer


def write_alert(alert, prefix="Generated alert"):
    return schedule_alert_write(alert, prefix=prefix)


def run_generator_loop():
    ensure_output_directory()
    print(f"Writing simulated alerts to {OUTPUT_FILE} with a {LOG_WRITE_DELAY_SECONDS}-second delay")
    previous_signature = None
    time.sleep(LOG_WRITE_DELAY_SECONDS)

    while True:
        new_alert = generate_alert()

        # Avoid back-to-back identical simulated alerts except for timestamp.
        current_signature = (
            new_alert["severity"],
            new_alert["description"],
            new_alert["agent"],
            new_alert["source_ip"],
        )
        while current_signature == previous_signature:
            new_alert = generate_alert()
            current_signature = (
                new_alert["severity"],
                new_alert["description"],
                new_alert["agent"],
                new_alert["source_ip"],
            )

        write_alert(new_alert)
        previous_signature = current_signature
        time.sleep(LOG_WRITE_DELAY_SECONDS)


def start_background_generator():
    global _generator_thread

    if _generator_thread and _generator_thread.is_alive():
        return _generator_thread

    _generator_thread = threading.Thread(
        target=run_generator_loop,
        daemon=True,
        name="mini-siem-log-generator",
    )
    _generator_thread.start()
    return _generator_thread


def main():
    run_generator_loop()


if __name__ == "__main__":
    main()
