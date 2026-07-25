import json
import os
from pathlib import Path

from utils.response_simulator import isolate_host, simulate_response
from utils.risk_calculator import calculate_risk_score


PRIMARY_LOG_PATH = "/var/ossec/logs/alerts/alerts.json"
FALLBACK_LOG_PATH = Path(__file__).resolve().parent.parent / "data" / "sample_alerts.json"


def get_log_source():
    if os.path.exists(PRIMARY_LOG_PATH):
        return PRIMARY_LOG_PATH
    return str(FALLBACK_LOG_PATH)


def convert_severity_to_label(severity_value):
    if severity_value >= 12:
        return "high"
    if severity_value >= 8:
        return "medium"
    return "low"


def get_alert_ip(alert):
    return alert.get("threat_source_ip") or alert.get("ip") or alert.get("source_ip") or "Unknown"


def get_affected_host(alert):
    return alert.get("agent") or "Unknown"


def build_empty_summary():
    return {
        "total_alerts": 0,
        "total_incidents": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "total_threats_detected": 0,
        "most_frequent_attacker_ip": "N/A",
    }


def get_most_frequent_ip(ip_frequency_map):
    if not ip_frequency_map:
        return "N/A"
    return max(ip_frequency_map, key=ip_frequency_map.get)


def read_alert_file(file_path):
    if not os.path.exists(file_path):
        return None, f"Log file not found: {file_path}"

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            raw_content = file.read().strip()
    except OSError as error:
        return None, f"Unable to read log file: {error}"

    if not raw_content:
        return [], "Log file is empty."

    try:
        loaded_data = json.loads(raw_content)
        if isinstance(loaded_data, dict) and isinstance(loaded_data.get("alerts"), list):
            return loaded_data["alerts"], ""
        if isinstance(loaded_data, list):
            return loaded_data, ""
        if isinstance(loaded_data, dict):
            return [loaded_data], ""
    except json.JSONDecodeError:
        pass

    lines = [line.strip() for line in raw_content.splitlines() if line.strip()]
    parsed_alerts = []
    corrupted_lines = 0

    for line in lines:
        try:
            parsed_line = json.loads(line)
            if isinstance(parsed_line, list):
                parsed_alerts.extend(parsed_line)
            else:
                parsed_alerts.append(parsed_line)
        except json.JSONDecodeError:
            corrupted_lines += 1

    if parsed_alerts:
        message = ""
        if corrupted_lines:
            message = f"Loaded alerts with {corrupted_lines} corrupted line(s) skipped."
        return parsed_alerts, message
    return None, "Corrupted JSON data: unable to parse alert records."


def load_and_parse_alerts():
    source_file = get_log_source()
    raw_alerts, message = read_alert_file(source_file)

    if raw_alerts is None:
        return {
            "alerts": [],
            "summary": build_empty_summary(),
            "message": message,
            "source_file": source_file,
        }

    if not raw_alerts:
        return {
            "alerts": [],
            "summary": build_empty_summary(),
            "message": message or "No alerts available.",
            "source_file": source_file,
        }

    ip_frequency_map = {}
    for alert in raw_alerts:
        source_ip = get_alert_ip(alert)
        ip_frequency_map[source_ip] = ip_frequency_map.get(source_ip, 0) + 1

    parsed_alerts = []
    summary = build_empty_summary()
    summary["most_frequent_attacker_ip"] = get_most_frequent_ip(ip_frequency_map)

    for alert in raw_alerts:
        severity_value = int(alert.get("severity", 0))
        severity_label = alert.get("severity_label") or convert_severity_to_label(severity_value)
        source_ip = get_alert_ip(alert)
        affected_host = get_affected_host(alert)
        attack_frequency = ip_frequency_map.get(source_ip, 0)
        risk_score = alert.get("risk_score")
        if risk_score is None:
            risk_score = calculate_risk_score(severity_label, source_ip, ip_frequency_map)
        actions = simulate_response(severity_label)
        is_threat = alert.get("is_threat")
        if is_threat is None:
            is_threat = severity_label == "high" or risk_score >= 50 or attack_frequency > 3
        action_taken = alert.get("action_taken", "None")

        if is_threat and action_taken == "None":
            alert_key = f"{alert.get('timestamp', 'Unknown')}|{alert.get('rule_id', 'Unknown')}|{affected_host}|{source_ip}"
            isolate_host(affected_host, source_ip, alert_key=alert_key)
            action_taken = "Host Isolated"

        parsed_alert = {
            "timestamp": alert.get("timestamp", "Unknown"),
            "rule_id": alert.get("rule_id", "Unknown"),
            "description": alert.get("description", "No description available"),
            "severity": severity_value,
            "severity_label": severity_label,
            "agent": affected_host,
            "ip": source_ip,
            "source_ip": alert.get("source_ip", source_ip),
            "destination_ip": alert.get("destination_ip", ""),
            "port": alert.get("port", ""),
            "process": alert.get("process", ""),
            "process_id": alert.get("process_id", ""),
            "is_network_alert": bool(alert.get("is_network_alert")),
            "risk_score": risk_score,
            "is_threat": is_threat,
            "threat_source_ip": alert.get("threat_source_ip", source_ip),
            "affected_host": affected_host,
            "attack_frequency": alert.get("attack_frequency", attack_frequency),
            "action_taken": action_taken,
            "response_actions": actions,
            "detection_reasons": alert.get("detection_reasons", []),
            "firewall_command": alert.get("firewall_command", ""),
        }
        parsed_alerts.append(parsed_alert)

        summary["total_alerts"] += 1
        if severity_label == "high":
            summary["high_count"] += 1
        elif severity_label == "medium":
            summary["medium_count"] += 1
        else:
            summary["low_count"] += 1

        if is_threat:
            summary["total_threats_detected"] += 1

    parsed_alerts.sort(key=lambda item: item["timestamp"])

    return {
        "alerts": parsed_alerts,
        "incidents": [],
        "summary": summary,
        "message": message or "Alerts loaded successfully.",
        "source_file": source_file,
    }
