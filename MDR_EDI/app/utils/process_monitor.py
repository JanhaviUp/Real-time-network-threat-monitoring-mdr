from collections import Counter, defaultdict
from datetime import datetime

import psutil


HIGH_RISK_THRESHOLD = 70
MEDIUM_RISK_THRESHOLD = 40
SUSPICIOUS_PROCESSES = {
    "powershell.exe",
    "cmd.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "regsvr32.exe",
    "rundll32.exe",
}
SYSTEM_PROCESSES = {"system idle process", "system", "registry", "smss.exe", "csrss.exe"}
DETACHED_PROCESS_NODES = set()


def utc_timestamp():
    return datetime.utcnow().isoformat() + "Z"


def severity_from_score(score):
    if score >= HIGH_RISK_THRESHOLD:
        return "high"
    if score >= MEDIUM_RISK_THRESHOLD:
        return "medium"
    return "low"


def safe_join_command_line(command_line):
    if not command_line:
        return ""
    if isinstance(command_line, str):
        return command_line
    return " ".join(str(part) for part in command_line)


def is_unknown_process_name(process_name):
    return not process_name or str(process_name).strip().lower() in {"unknown", "none", "n/a"}


def is_unknown_user_name(user_name):
    return not user_name or str(user_name).strip().lower() in {"unknown", "none", "n/a"}


def score_process(process_info, duplicate_count):
    reasons = []
    score = 20
    name = str(process_info.get("name") or "Unknown")
    normalized_name = name.lower()
    command_line = safe_join_command_line(process_info.get("cmdline")).lower()
    cpu_percent = float(process_info.get("cpu_percent") or 0)
    memory_percent = float(process_info.get("memory_percent") or 0)
    connection_count = int(process_info.get("connection_count") or 0)

    if normalized_name in SUSPICIOUS_PROCESSES:
        score = max(score, 70)
        reasons.append("suspicious process name")

    if any(token in command_line for token in ("-enc", "encodedcommand", "downloadstring", "invoke-webrequest", "bypass")):
        score = max(score, 85)
        reasons.append("suspicious command line")

    if connection_count >= 5:
        score = max(score, 70)
        reasons.append("multiple active network connections")
    elif connection_count >= 2:
        score = max(score, 45)
        reasons.append("repeated network connections")

    if duplicate_count >= 5:
        score = max(score, 65)
        reasons.append("same process repeated 5 or more times")
    elif duplicate_count >= 4:
        score = max(score, 50)
        reasons.append("same process repeated 4 or more times")

    if cpu_percent >= 80:
        score = max(score, 60)
        reasons.append("very high CPU usage")
    elif cpu_percent >= 50:
        score = max(score, 45)
        reasons.append("high CPU usage")

    if memory_percent >= 25:
        score = max(score, 55)
        reasons.append("high memory usage")

    if normalized_name in SYSTEM_PROCESSES:
        score = min(score, 20)
        reasons = []

    return score, severity_from_score(score), reasons


def get_process_connection_counts():
    counts = defaultdict(int)
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return counts

    for connection in connections:
        if connection.pid:
            counts[connection.pid] += 1

    return counts


def detach_process_node(log):
    detach_key = f"{log.get('pid')}:{log.get('process')}"
    if detach_key not in DETACHED_PROCESS_NODES:
        DETACHED_PROCESS_NODES.add(detach_key)
        print(f"[ACTION] Process node detached by rule: {log.get('process')} ({log.get('pid')})")

    return "Node Detached (Rule Based)"


def collect_live_process_logs(limit=80):
    connection_counts = get_process_connection_counts()
    raw_processes = []

    for process in psutil.process_iter(["pid", "name", "username", "status", "cpu_percent", "memory_percent", "cmdline", "create_time"]):
        try:
            info = process.info
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        info["connection_count"] = connection_counts.get(info.get("pid"), 0)
        raw_processes.append(info)

    name_counts = Counter(str(process.get("name") or "Unknown").lower() for process in raw_processes)
    logs = []

    for process_info in raw_processes:
        process_name = process_info.get("name") or "Unknown"
        user_name = process_info.get("username") or "Unknown"
        if is_unknown_process_name(process_name) or is_unknown_user_name(user_name):
            continue

        duplicate_count = name_counts.get(process_name.lower(), 1)
        risk_score, severity_label, reasons = score_process(process_info, duplicate_count)
        action_taken = "None"
        detach_recommended = risk_score >= HIGH_RISK_THRESHOLD

        log = {
            "timestamp": utc_timestamp(),
            "pid": process_info.get("pid"),
            "process": process_name,
            "username": user_name,
            "status": process_info.get("status") or "Unknown",
            "cpu_percent": round(float(process_info.get("cpu_percent") or 0), 2),
            "memory_percent": round(float(process_info.get("memory_percent") or 0), 2),
            "connection_count": process_info.get("connection_count", 0),
            "duplicate_count": duplicate_count,
            "risk_score": risk_score,
            "severity_label": severity_label,
            "is_threat": risk_score >= HIGH_RISK_THRESHOLD,
            "detection_reasons": reasons,
            "command_line": safe_join_command_line(process_info.get("cmdline")),
            "detach_recommended": detach_recommended,
            "action_taken": action_taken,
            "log_type": "real_task_manager_process",
        }

        if detach_recommended:
            log["action_taken"] = detach_process_node(log)
            log["detach_rule"] = "risk_score >= 70"
            log["detach_method"] = "Rule-based simulated process isolation: mark node detached, block future trust, analyst can terminate PID if confirmed malicious."

        logs.append(log)

    logs.sort(key=lambda item: (item["risk_score"], item["connection_count"], item["duplicate_count"]), reverse=True)
    return logs[:limit], "Live Task Manager process logs loaded."


def group_process_logs(process_logs):
    groups = defaultdict(list)
    for log in process_logs:
        key = (
            log.get("process", "Unknown").lower(),
            ",".join(log.get("detection_reasons") or ["normal activity"]),
            log.get("severity_label", "low"),
        )
        groups[key].append(log)

    analyses = []
    group_number = 1
    for (process_name, reason_text, severity), logs in groups.items():
        if len(logs) < 4 and severity != "high":
            continue

        max_risk = max(log.get("risk_score", 0) for log in logs)
        reasons = sorted({reason for log in logs for reason in log.get("detection_reasons", [])})
        if not reasons:
            reasons = ["same type of process activity repeated"]

        analyses.append(
            {
                "group_id": f"process_group_{group_number}",
                "process": logs[0].get("process", process_name),
                "event_count": len(logs),
                "severity": severity_from_score(max_risk),
                "risk_score": max_risk,
                "attention_required": len(logs) >= 4 or max_risk >= HIGH_RISK_THRESHOLD,
                "analysis": f"{len(logs)} similar real-time process logs observed for {logs[0].get('process', process_name)}.",
                "why_attention": reasons,
                "action_taken": "Node Detached (Rule Based)" if max_risk >= HIGH_RISK_THRESHOLD else "Attention Required",
                "detach_rule": "Detach when risk_score >= 70",
                "related_logs": logs[:5],
            }
        )
        group_number += 1

    analyses.sort(key=lambda item: (item["risk_score"], item["event_count"]), reverse=True)
    return analyses
