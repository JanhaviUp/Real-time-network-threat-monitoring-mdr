from collections import defaultdict
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.utils.response_engine import handle_incident


CORRELATION_WINDOW = timedelta(minutes=5)
SUSPICIOUS_PROCESSES = {"powershell.exe", "cmd.exe", "pwsh.exe"}
SUSPICIOUS_PORTS = {4444, 1337}
ATTACK_TYPE_KEYWORDS = (
    ("Brute Force", ("brute-force", "failed login", "multiple failed")),
    ("Backdoor", ("backdoor", "beacon", "port 4444", "port 1337")),
    ("Malware", ("malware", "ransomware", "binary dropped")),
    ("Lateral Movement", ("lateral movement", "smb", "admin shares", "remote service")),
    ("Privilege Escalation", ("privilege escalation", "administrative token")),
    ("Data Exfiltration", ("exfiltration", "outbound connection", "rare destination", "file modified")),
    ("Suspicious Process", ("powershell", "cmd.exe", "process")),
)


def parse_alert_timestamp(timestamp_value):
    if not timestamp_value or timestamp_value == "Unknown":
        return None

    try:
        parsed_timestamp = datetime.fromisoformat(str(timestamp_value).replace("Z", "+00:00"))
    except ValueError:
        return None

    if parsed_timestamp.tzinfo is None:
        return parsed_timestamp.replace(tzinfo=timezone.utc)
    return parsed_timestamp


def normalize_process(alert):
    return str(alert.get("process") or "").lower()


def normalize_description(alert):
    return str(alert.get("description") or "").lower()


def get_host(alert):
    return alert.get("affected_host") or alert.get("agent") or "Unknown"


def get_source_ip(alert):
    return (
        alert.get("threat_source_ip")
        or alert.get("destination_ip")
        or alert.get("ip")
        or alert.get("source_ip")
        or "Unknown"
    )


def get_attack_type(alert):
    description = normalize_description(alert)
    for attack_type, keywords in ATTACK_TYPE_KEYWORDS:
        if any(keyword in description for keyword in keywords):
            return attack_type

    if alert.get("is_network_alert"):
        if is_suspicious_port(alert):
            return "Backdoor"
        return "Network Activity"

    return "Suspicious Activity"


def severity_rank(severity_label):
    return {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(str(severity_label).lower(), 1)


def highest_severity(alerts):
    best = "low"
    for alert in alerts:
        label = str(alert.get("severity_label") or "").lower()
        if not label:
            label = "high" if int(alert.get("severity") or 0) >= 12 else "medium" if int(alert.get("severity") or 0) >= 8 else "low"
        if severity_rank(label) > severity_rank(best):
            best = label
    return best


def build_attack_cluster(cluster_number, alerts):
    sorted_alerts = sorted(alerts, key=lambda item: item.get("_parsed_timestamp") or datetime.min.replace(tzinfo=timezone.utc))
    attack_type = get_attack_type(sorted_alerts[0])
    source_ip = get_source_ip(sorted_alerts[0])
    target_hosts = sorted({get_host(alert) for alert in sorted_alerts})
    risk_score = max([int(alert.get("risk_score") or 0) for alert in sorted_alerts] or [0])

    return {
        "cluster_id": f"cluster_{cluster_number}",
        "attack_type": attack_type,
        "source_ip": source_ip,
        "target_host": target_hosts[0] if len(target_hosts) == 1 else ", ".join(target_hosts),
        "target_hosts": target_hosts,
        "event_count": len(sorted_alerts),
        "severity": highest_severity(sorted_alerts),
        "risk_score": risk_score,
        "first_seen": sorted_alerts[0].get("timestamp", "Unknown"),
        "last_seen": sorted_alerts[-1].get("timestamp", "Unknown"),
        "related_alerts": [clean_alert(alert) for alert in sorted_alerts],
    }


def build_attack_clusters(alerts):
    grouped = defaultdict(list)

    for alert in alerts:
        parsed_timestamp = parse_alert_timestamp(alert.get("timestamp"))
        if parsed_timestamp is None:
            continue

        enriched_alert = dict(alert)
        enriched_alert["_parsed_timestamp"] = parsed_timestamp
        grouped[(get_source_ip(alert), get_attack_type(alert))].append(enriched_alert)

    clusters = []
    cluster_number = 1
    for grouped_alerts in grouped.values():
        grouped_alerts.sort(key=lambda item: item["_parsed_timestamp"])
        current_cluster = []
        previous_timestamp = None

        for alert in grouped_alerts:
            alert_timestamp = alert["_parsed_timestamp"]
            if previous_timestamp and alert_timestamp - previous_timestamp > CORRELATION_WINDOW:
                clusters.append(build_attack_cluster(cluster_number, current_cluster))
                cluster_number += 1
                current_cluster = []

            current_cluster.append(alert)
            previous_timestamp = alert_timestamp

        if current_cluster:
            clusters.append(build_attack_cluster(cluster_number, current_cluster))
            cluster_number += 1

    clusters.sort(key=lambda item: item.get("last_seen", ""), reverse=True)
    return clusters


def build_attack_graph(alerts):
    clusters = build_attack_clusters(alerts)
    node_map = {}
    edge_map = {}

    for cluster in clusters:
        source_ip = cluster["source_ip"]
        node_map[source_ip] = {
            "id": source_ip,
            "label": source_ip,
            "type": "attacker",
            "severity": cluster["severity"],
            "risk_score": max(cluster.get("risk_score", 0), node_map.get(source_ip, {}).get("risk_score", 0)),
        }

        for target_host in cluster.get("target_hosts") or [cluster["target_host"]]:
            node_map.setdefault(
                target_host,
                {
                    "id": target_host,
                    "label": target_host,
                    "type": "target",
                    "severity": cluster["severity"],
                    "risk_score": cluster.get("risk_score", 0),
                },
            )
            if severity_rank(cluster["severity"]) > severity_rank(node_map[target_host].get("severity")):
                node_map[target_host]["severity"] = cluster["severity"]
            node_map[target_host]["risk_score"] = max(node_map[target_host].get("risk_score", 0), cluster.get("risk_score", 0))

            edge_key = (source_ip, target_host, cluster["attack_type"])
            existing_edge = edge_map.get(edge_key)
            if existing_edge:
                existing_edge["event_count"] += cluster["event_count"]
                existing_edge["risk_score"] = max(existing_edge["risk_score"], cluster.get("risk_score", 0))
                if severity_rank(cluster["severity"]) > severity_rank(existing_edge["severity"]):
                    existing_edge["severity"] = cluster["severity"]
            else:
                edge_map[edge_key] = {
                    "from": source_ip,
                    "to": target_host,
                    "label": cluster["attack_type"],
                    "severity": cluster["severity"],
                    "risk_score": cluster.get("risk_score", 0),
                    "event_count": cluster["event_count"],
                    "cluster_id": cluster["cluster_id"],
                }

    return {
        "nodes": list(node_map.values()),
        "edges": list(edge_map.values()),
        "clusters": clusters,
    }


def describe_alert_trigger(alert):
    description = alert.get("description") or "Suspicious alert"
    port = alert.get("port")
    process = alert.get("process")

    if is_failed_login(alert):
        return "Failed login attempts"
    if is_suspicious_port(alert):
        return f"Suspicious port usage ({port})"
    if is_repeated_connection(alert):
        return "Repeated connections"
    if is_suspicious_process(alert):
        return f"Suspicious process execution ({process or 'unknown process'})"
    if is_unknown_outbound(alert):
        return "Unknown process made outbound connection"
    if is_file_modification(alert):
        return "Sensitive file modification activity"
    return description


def analyze_isolation(incident):
    related_alerts = incident.get("related_alerts") or []
    risk_score = max([int(alert.get("risk_score") or 0) for alert in related_alerts] or [int(incident.get("risk_score") or 0)])
    source_ip = incident.get("attack_source_ip") or incident.get("source_ip") or "Unknown"
    impacted_node = incident.get("impacted_node") or incident.get("affected_host") or "Unknown"
    trigger_events = []

    for alert in related_alerts:
        trigger = describe_alert_trigger(alert)
        if trigger not in trigger_events:
            trigger_events.append(trigger)

    if not trigger_events:
        trigger_events.append(incident.get("incident_name", "Correlated suspicious activity"))

    if len(related_alerts) >= 3:
        reason = "Multiple suspicious events were correlated against the same node"
    elif source_ip != "Unknown":
        reason = f"Suspicious activity from {source_ip} targeted {impacted_node}"
    else:
        reason = f"High-risk behavior was observed on {impacted_node}"

    return {
        "reason": reason,
        "trigger_events": trigger_events[:6],
        "decision": f"Node isolated due to high risk score ({risk_score})",
        "risk_score": risk_score,
        "source_ip": source_ip,
        "impacted_node": impacted_node,
        "related_alerts": related_alerts,
    }


def is_external_network_alert(alert):
    if not alert.get("is_network_alert"):
        return False
    remote_ip = alert.get("destination_ip") or alert.get("threat_source_ip") or ""
    return bool(remote_ip and not str(remote_ip).startswith(("10.", "172.16.", "192.168.", "127.")))


def is_failed_login(alert):
    description = normalize_description(alert)
    return "failed login" in description or "brute-force" in description or "multiple failed" in description


def is_suspicious_process(alert):
    process = normalize_process(alert)
    description = normalize_description(alert)
    return process in SUSPICIOUS_PROCESSES or "powershell" in description or "cmd.exe" in description


def is_file_modification(alert):
    description = normalize_description(alert)
    return "file modified" in description or "file modification" in description or "file activity" in description


def is_unknown_outbound(alert):
    return alert.get("is_network_alert") and str(alert.get("process") or "").lower() == "unknown"


def is_high_risk(alert):
    return int(alert.get("risk_score") or 0) >= 50 or alert.get("severity_label") == "high"


def is_suspicious_port(alert):
    try:
        port = int(alert.get("port") or 0)
    except (TypeError, ValueError):
        return False
    return port in SUSPICIOUS_PORTS


def is_repeated_connection(alert):
    try:
        frequency = int(alert.get("attack_frequency") or 0)
    except (TypeError, ValueError):
        return False
    return frequency > 1 or "connection frequency" in alert.get("detection_reasons", [])


def build_event_timeline(alerts, incident_name, incident_timestamp):
    timeline = [
        {
            "timestamp": alert.get("timestamp", "Unknown"),
            "description": alert.get("description", "No description available"),
        }
        for alert in sorted(alerts, key=lambda item: item.get("_parsed_timestamp") or datetime.min.replace(tzinfo=timezone.utc))
    ]
    timeline.append({"timestamp": incident_timestamp, "description": f"{incident_name} triggered"})
    return timeline


def clean_alert(alert):
    return {key: value for key, value in alert.items() if not key.startswith("_")}


def build_incident(name, incident_type, severity, attack_vector, alerts):
    sorted_alerts = sorted(alerts, key=lambda item: item.get("_parsed_timestamp") or datetime.min.replace(tzinfo=timezone.utc))
    incident_timestamp = sorted_alerts[-1].get("timestamp", datetime.utcnow().isoformat() + "Z")
    affected_host = get_host(sorted_alerts[-1])
    attack_source_ip = get_source_ip(sorted_alerts[-1])

    incident_risk_score = max([int(alert.get("risk_score") or 0) for alert in sorted_alerts] or [0])
    incident = {
        "incident_id": f"INC-{uuid4().hex[:8].upper()}",
        "incident_detected": True,
        "incident_name": name,
        "incident_type": incident_type,
        "incident_severity": severity,
        "severity": severity,
        "affected_host": affected_host,
        "impacted_node": affected_host,
        "attack_source_ip": attack_source_ip,
        "source_ip": attack_source_ip,
        "threat_source_ip": attack_source_ip,
        "attack_vector": attack_vector,
        "related_alert_count": len(alerts),
        "risk_score": incident_risk_score,
        "first_seen": sorted_alerts[0].get("timestamp", "Unknown"),
        "last_seen": sorted_alerts[-1].get("timestamp", "Unknown"),
        "incident_timestamp": incident_timestamp,
        "timestamps": [alert.get("timestamp", "Unknown") for alert in sorted_alerts],
        "related_alerts": [clean_alert(alert) for alert in sorted_alerts],
        "event_timeline": build_event_timeline(sorted_alerts, name, incident_timestamp),
    }
    incident = handle_incident(incident)
    isolation_analysis = analyze_isolation(incident)
    incident["isolation_analysis"] = isolation_analysis
    incident["isolation_reason"] = isolation_analysis["reason"]
    incident["risk_score"] = isolation_analysis["risk_score"]
    if incident.get("action_taken") == "Node Isolated":
        incident["decision"] = isolation_analysis["decision"]
    return incident


def group_alerts(alerts):
    alert_windows = defaultdict(list)

    for alert in alerts:
        parsed_timestamp = parse_alert_timestamp(alert.get("timestamp"))
        if parsed_timestamp is None:
            continue

        enriched_alert = dict(alert)
        enriched_alert["_parsed_timestamp"] = parsed_timestamp
        alert_windows[(get_host(alert), get_source_ip(alert))].append(enriched_alert)

    grouped = {}
    group_number = 1
    for grouped_alerts in alert_windows.values():
        grouped_alerts.sort(key=lambda item: item["_parsed_timestamp"])
        current_group = []
        previous_timestamp = None

        for alert in grouped_alerts:
            alert_timestamp = alert["_parsed_timestamp"]
            if previous_timestamp and alert_timestamp - previous_timestamp > CORRELATION_WINDOW:
                grouped[f"group_{group_number}"] = current_group
                group_number += 1
                current_group = []

            current_group.append(alert)
            previous_timestamp = alert_timestamp

        if current_group:
            grouped[f"group_{group_number}"] = current_group
            group_number += 1

    return grouped


def correlate_group(group_alerts_list):
    incidents = []

    failed_logins = [alert for alert in group_alerts_list if is_failed_login(alert)]
    suspicious_processes = [alert for alert in group_alerts_list if is_suspicious_process(alert)]
    external_connections = [alert for alert in group_alerts_list if is_external_network_alert(alert)]
    if len(failed_logins) >= 2 and suspicious_processes and external_connections:
        incidents.append(
            build_incident(
                "Possible Account Compromise",
                "account_compromise",
                "critical",
                "process",
                failed_logins[:3] + suspicious_processes[:2] + external_connections[:2],
            )
        )

    file_modifications = [alert for alert in group_alerts_list if is_file_modification(alert)]
    unknown_outbound = [alert for alert in group_alerts_list if is_unknown_outbound(alert)]
    high_risk_alerts = [alert for alert in group_alerts_list if is_high_risk(alert)]
    if len(file_modifications) >= 3 and unknown_outbound and high_risk_alerts:
        incidents.append(
            build_incident(
                "Possible Data Exfiltration",
                "data_exfiltration",
                "critical",
                "file",
                file_modifications[:5] + unknown_outbound[:2] + high_risk_alerts[:2],
            )
        )

    suspicious_port_alerts = [alert for alert in group_alerts_list if is_suspicious_port(alert)]
    repeated_connections = [alert for alert in group_alerts_list if is_repeated_connection(alert)]
    if suspicious_port_alerts and repeated_connections:
        incidents.append(
            build_incident(
                "Possible Backdoor Activity",
                "backdoor_activity",
                "high",
                "network",
                suspicious_port_alerts[:3] + repeated_connections[:3],
            )
        )

    return incidents


def dedupe_incidents(incidents):
    deduped = []
    seen = set()

    for incident in incidents:
        signature = (
            incident["incident_type"],
            incident["affected_host"],
            incident["attack_source_ip"],
            tuple(alert.get("timestamp") for alert in incident["related_alerts"]),
        )
        if signature in seen:
            continue
        seen.add(signature)
        deduped.append(incident)

    return deduped


def normalize_incident_type(value):
    return str(value).lower().replace(" ", "_").replace("-", "_")


def build_cluster_incidents(alerts):
    incidents = []
    for cluster in build_attack_clusters(alerts):
        if cluster["event_count"] < 2:
            continue
        if severity_rank(cluster["severity"]) < severity_rank("high") and cluster.get("risk_score", 0) < 50:
            continue

        incident_severity = "critical" if cluster.get("risk_score", 0) >= 70 or cluster["event_count"] >= 3 else "high"
        incidents.append(
            build_incident(
                f"Correlated {cluster['attack_type']} Attack",
                normalize_incident_type(cluster["attack_type"]),
                incident_severity,
                "correlated_cluster",
                cluster["related_alerts"],
            )
        )

    return incidents


def correlate_alerts(alerts):
    incidents = []
    for grouped_alerts in group_alerts(alerts).values():
        grouped_alerts.sort(key=lambda item: item["_parsed_timestamp"])
        incidents.extend(correlate_group(grouped_alerts))

    incidents.extend(build_cluster_incidents(alerts))
    incidents = dedupe_incidents(incidents)
    incidents.sort(key=lambda item: item.get("incident_timestamp", ""))
    return incidents
