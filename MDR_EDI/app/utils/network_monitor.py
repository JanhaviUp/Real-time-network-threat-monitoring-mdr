import time
from collections import defaultdict
from datetime import datetime
from ipaddress import ip_address
import os

import psutil

from app.utils.network_response import isolate_node
from log_generator import append_alert_to_file, ensure_output_directory


POLL_INTERVAL_SECONDS = 10
AGENT_NAME = "local-machine"
BLACKLISTED_IPS = {
    "45.33.12.9",
    "91.240.118.14",
    "185.22.44.91",
    "198.51.100.23",
    "203.0.113.10",
}
UNUSUAL_PORTS = {4444, 1337, 8081}
SUSPICIOUS_PROCESSES = {"powershell.exe", "cmd.exe", "pwsh.exe", "wscript.exe", "cscript.exe"}
FREQUENCY_THRESHOLD = 5
HIGH_RISK_THRESHOLD = 70
MEDIUM_RISK_THRESHOLD = 40
IGNORED_PORTS = {5000}
THREAT_ALERT_COOLDOWN_SECONDS = 60
LOG_ALL_NETWORK_ALERTS = os.environ.get("LOG_ALL_NETWORK_ALERTS", "0") == "1"
NETWORK_LOGS_PER_POLL = 1

_seen_connections = set()
_remote_ip_counts = defaultdict(int)
_last_alert_at_by_signature = {}
_sample_cursor = 0


def utc_timestamp():
    return datetime.utcnow().isoformat() + "Z"


def get_process_name(pid):
    if not pid:
        return "Unknown"

    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "Unknown"


def is_known_process(process_name):
    return bool(process_name and process_name != "Unknown")


def build_connection_key(connection):
    local_ip = getattr(connection.laddr, "ip", "")
    local_port = getattr(connection.laddr, "port", "")
    remote_ip = getattr(connection.raddr, "ip", "")
    remote_port = getattr(connection.raddr, "port", "")
    return (connection.pid, local_ip, local_port, remote_ip, remote_port)


def is_loopback_ip(ip_value):
    try:
        return ip_address(ip_value).is_loopback
    except ValueError:
        return False


def should_ignore_connection(local_ip, remote_ip, remote_port):
    if is_loopback_ip(local_ip) or is_loopback_ip(remote_ip):
        return True

    return remote_port in IGNORED_PORTS


def score_connection(remote_ip, remote_port, process_name, frequency):
    reasons = []
    risk_score = 25

    if remote_port in UNUSUAL_PORTS:
        risk_score = max(risk_score, 70)
        reasons.append("suspicious port")

    if process_name.lower() in SUSPICIOUS_PROCESSES:
        risk_score = max(risk_score, 70)
        reasons.append("suspicious process")

    if frequency > FREQUENCY_THRESHOLD:
        risk_score = max(risk_score, 70)
        reasons.append("connection frequency")

    if remote_ip in BLACKLISTED_IPS:
        risk_score = max(risk_score, 80)
        reasons.append("blacklisted IP")

    is_threat = risk_score >= HIGH_RISK_THRESHOLD
    if risk_score >= HIGH_RISK_THRESHOLD:
        severity_label = "high"
        severity = 15
    elif risk_score >= MEDIUM_RISK_THRESHOLD:
        severity_label = "medium"
        severity = 10
    else:
        severity_label = "low"
        severity = 5

    return is_threat, risk_score, severity_label, severity, reasons


def connection_to_alert(connection, frequency=1):
    if not connection.raddr:
        return None

    local_ip = getattr(connection.laddr, "ip", "Unknown")
    remote_ip = getattr(connection.raddr, "ip", "Unknown")
    remote_port = getattr(connection.raddr, "port", 0)

    if should_ignore_connection(local_ip, remote_ip, remote_port):
        return None

    process_name = get_process_name(connection.pid)

    is_threat, risk_score, severity_label, severity, reasons = score_connection(
        remote_ip=remote_ip,
        remote_port=remote_port,
        process_name=process_name,
        frequency=frequency,
    )

    alert = {
        "timestamp": utc_timestamp(),
        "rule_id": "NET-001",
        "agent": AGENT_NAME,
        "source_ip": local_ip,
        "destination_ip": remote_ip,
        "port": remote_port,
        "process": process_name,
        "process_id": connection.pid,
        "description": "Real-time system network connection observed",
        "severity": severity,
        "is_network_alert": True,
        "log_type": "real_network_connection",
        "is_threat": is_threat,
        "risk_score": risk_score,
        "severity_label": severity_label,
        "threat_source_ip": remote_ip if is_threat else local_ip,
        "affected_host": AGENT_NAME,
        "attack_frequency": frequency,
        "detection_reasons": reasons,
        "action_taken": "None",
    }

    if is_threat:
        response = isolate_node(remote_ip)
        alert.update(response)
        alert["description"] = f"Suspicious real network connection detected ({', '.join(reasons)})"

    return alert


def connection_to_live_log(connection):
    if not connection.raddr:
        return None

    local_ip = getattr(connection.laddr, "ip", "Unknown")
    local_port = getattr(connection.laddr, "port", "")
    remote_ip = getattr(connection.raddr, "ip", "Unknown")
    remote_port = getattr(connection.raddr, "port", "")

    if should_ignore_connection(local_ip, remote_ip, remote_port):
        return None

    process_name = get_process_name(connection.pid)
    if not is_known_process(process_name):
        return None

    frequency = _remote_ip_counts.get(remote_ip, 0)
    is_threat, risk_score, severity_label, severity, reasons = score_connection(
        remote_ip=remote_ip,
        remote_port=remote_port,
        process_name=process_name,
        frequency=frequency,
    )

    return {
        "timestamp": utc_timestamp(),
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "pid": connection.pid,
        "process": process_name,
        "status": getattr(connection, "status", "UNKNOWN"),
        "is_threat": is_threat,
        "risk_score": risk_score,
        "severity": severity,
        "severity_label": severity_label,
        "detection_reasons": reasons,
    }


def get_live_network_logs():
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as error:
        return [], f"Unable to inspect network connections: {error}"

    live_logs = []
    for connection in connections:
        live_log = connection_to_live_log(connection)
        if live_log:
            live_logs.append(live_log)

    live_logs.sort(key=lambda item: (item["process"], item["remote_ip"], item["remote_port"]))
    return live_logs, "Live network connections loaded."


def group_network_logs(network_logs):
    grouped_logs = defaultdict(list)
    for log in network_logs:
        if not log.get("remote_ip") or not log.get("process"):
            continue

        group_key = (
            log.get("remote_ip"),
            log.get("remote_port"),
            log.get("process"),
            ",".join(log.get("detection_reasons") or ["normal network activity"]),
        )
        grouped_logs[group_key].append(log)

    groups = []
    group_number = 1
    for (remote_ip, remote_port, process_name, reason_text), logs in grouped_logs.items():
        max_risk = max(int(log.get("risk_score") or 0) for log in logs)
        severity_label = "high" if max_risk >= HIGH_RISK_THRESHOLD else "medium" if max_risk >= MEDIUM_RISK_THRESHOLD else "low"
        reasons = sorted({reason for log in logs for reason in log.get("detection_reasons", [])})
        if not reasons:
            reasons = ["repeated real-time network activity"]

        if len(logs) < 2 and max_risk < HIGH_RISK_THRESHOLD:
            continue

        groups.append(
            {
                "group_id": f"network_group_{group_number}",
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "process": process_name,
                "event_count": len(logs),
                "severity": severity_label,
                "risk_score": max_risk,
                "attention_required": len(logs) >= 2 or max_risk >= HIGH_RISK_THRESHOLD,
                "analysis": f"{process_name} has {len(logs)} live connection log(s) to {remote_ip}:{remote_port}.",
                "why_attention": reasons,
                "action_taken": "Node Detached (Rule Based)" if max_risk >= HIGH_RISK_THRESHOLD else "Attention Required",
                "detach_rule": "Detach remote node when risk_score >= 70",
                "related_logs": logs[:5],
            }
        )
        group_number += 1

    groups.sort(key=lambda item: (item["risk_score"], item["event_count"]), reverse=True)
    return groups


def collect_new_network_alerts():
    global _sample_cursor

    candidates = []

    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as error:
        print(f"[NETWORK MONITOR] Unable to inspect network connections: {error}")
        return []

    snapshot_frequency = defaultdict(int)
    for connection in connections:
        if not connection.raddr:
            continue

        local_ip = getattr(connection.laddr, "ip", "Unknown")
        remote_ip = getattr(connection.raddr, "ip", "Unknown")
        remote_port = getattr(connection.raddr, "port", 0)
        process_name = get_process_name(connection.pid)
        if should_ignore_connection(local_ip, remote_ip, remote_port) or not is_known_process(process_name):
            continue

        snapshot_frequency[remote_ip] += 1

    for connection in connections:
        if not connection.raddr:
            continue

        connection_key = build_connection_key(connection)
        _seen_connections.add(connection_key)
        remote_ip = getattr(connection.raddr, "ip", "Unknown")
        alert = connection_to_alert(connection, frequency=snapshot_frequency.get(remote_ip, 1))
        if alert:
            candidates.append(alert)

    candidates.sort(
        key=lambda alert: (
            alert.get("process", ""),
            alert.get("destination_ip", ""),
            str(alert.get("port", "")),
        )
    )
    return select_network_alerts_for_poll(candidates)


def select_network_alerts_for_poll(candidates):
    global _sample_cursor

    if not candidates:
        return []

    threat_candidates = [
        alert for alert in candidates if alert.get("is_threat") and should_persist_network_alert(alert)
    ]
    if threat_candidates:
        return threat_candidates[:NETWORK_LOGS_PER_POLL]

    selected_alert = candidates[_sample_cursor % len(candidates)]
    _sample_cursor += 1

    return [selected_alert]


def should_persist_network_alert(alert):
    if LOG_ALL_NETWORK_ALERTS:
        return True

    if not alert.get("is_threat"):
        return False

    now = time.time()
    signature = (
        alert.get("destination_ip"),
        alert.get("port"),
        alert.get("process"),
        tuple(alert.get("detection_reasons", [])),
    )
    last_alert_at = _last_alert_at_by_signature.get(signature, 0)

    if now - last_alert_at < THREAT_ALERT_COOLDOWN_SECONDS:
        return False

    _last_alert_at_by_signature[signature] = now
    return True


def seed_existing_connections():
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as error:
        print(f"[NETWORK MONITOR] Unable to build connection baseline: {error}")
        return

    for connection in connections:
        if connection.raddr:
            _seen_connections.add(build_connection_key(connection))

    print(f"[NETWORK MONITOR] Baseline captured for {len(_seen_connections)} existing connections")


def run_network_monitor_loop(poll_interval=POLL_INTERVAL_SECONDS):
    ensure_output_directory()
    print("[NETWORK MONITOR] Real-time network monitoring started")
    if LOG_ALL_NETWORK_ALERTS:
        print("[NETWORK MONITOR] Persisting all network connections as alerts")
    else:
        print("[NETWORK MONITOR] Persisting threat network alerts only")
    seed_existing_connections()

    while True:
        for alert in collect_new_network_alerts():
            append_alert_to_file(alert)
            print(f"[NETWORK MONITOR] Network alert recorded: {alert}")

        time.sleep(poll_interval)
