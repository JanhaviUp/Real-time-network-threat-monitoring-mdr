from flask import Blueprint, jsonify, request

from log_generator import LOG_WRITE_DELAY_SECONDS, SIMULATION_PROFILES, generate_alert, write_alert
from app.utils.correlation_engine import (
    analyze_isolation,
    build_attack_clusters,
    build_attack_graph,
    correlate_alerts,
)
from app.utils.network_monitor import get_live_network_logs, group_network_logs
from app.utils.vulnerability_engine import identify_vulnerabilities
from utils.wazuh_parser import load_and_parse_alerts


alert_blueprint = Blueprint("alerts", __name__)


def build_summary_for_alerts(alerts):
    ip_frequency_map = {}
    summary = {
        "total_alerts": len(alerts),
        "total_incidents": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "total_threats_detected": len([alert for alert in alerts if alert.get("is_threat")]),
        "most_frequent_attacker_ip": "N/A",
    }

    for alert in alerts:
        severity_label = alert.get("severity_label", "low")
        source_ip = alert.get("threat_source_ip") or alert.get("ip") or "Unknown"

        if severity_label == "high":
            summary["high_count"] += 1
        elif severity_label == "medium":
            summary["medium_count"] += 1
        else:
            summary["low_count"] += 1

        ip_frequency_map[source_ip] = ip_frequency_map.get(source_ip, 0) + 1

    if ip_frequency_map:
        summary["most_frequent_attacker_ip"] = max(ip_frequency_map, key=ip_frequency_map.get)

    return summary


@alert_blueprint.route("/api/alerts", methods=["GET"])
def get_alerts():
    result = load_and_parse_alerts()
    if "alerts" in result:
        result["summary"]["total_incidents"] = len(correlate_alerts(result["alerts"]))
    return jsonify(result)


@alert_blueprint.route("/api/incidents", methods=["GET"])
def get_incidents():
    result = load_and_parse_alerts()
    if "alerts" not in result:
        return jsonify(result)

    incidents = correlate_alerts(result["alerts"])
    return jsonify(
        {
            "incidents": incidents,
            "count": len(incidents),
            "message": "Correlated incidents generated from current alert stream.",
            "source_file": result.get("source_file", ""),
        }
    )


@alert_blueprint.route("/api/attack-clusters", methods=["GET"])
def get_attack_clusters():
    result = load_and_parse_alerts()
    if "alerts" not in result:
        return jsonify(result)

    clusters = build_attack_clusters(result["alerts"])
    return jsonify(
        {
            "attack_clusters": clusters,
            "clusters": clusters,
            "count": len(clusters),
            "message": "Attack clusters grouped by source IP, attack type, and 5-minute window.",
            "source_file": result.get("source_file", ""),
        }
    )


@alert_blueprint.route("/api/attack-graph", methods=["GET"])
def get_attack_graph():
    result = load_and_parse_alerts()
    if "alerts" not in result:
        return jsonify(result)

    graph = build_attack_graph(result["alerts"])
    graph["message"] = "Attack graph generated from correlated alert clusters."
    graph["source_file"] = result.get("source_file", "")
    return jsonify(graph)


@alert_blueprint.route("/api/isolation-analysis", methods=["GET"])
def get_isolation_analysis():
    result = load_and_parse_alerts()
    if "alerts" not in result:
        return jsonify(result)

    incidents = correlate_alerts(result["alerts"])
    analyses = []
    for incident in incidents:
        analysis = incident.get("isolation_analysis") or analyze_isolation(incident)
        analyses.append(
            {
                "incident_id": incident.get("incident_id"),
                "incident_name": incident.get("incident_name"),
                "affected_host": incident.get("affected_host"),
                "action_taken": incident.get("action_taken"),
                "isolation_reason": analysis.get("reason"),
                "reason": analysis.get("reason"),
                "trigger_events": analysis.get("trigger_events", []),
                "decision": analysis.get("decision"),
                "risk_score": analysis.get("risk_score", incident.get("risk_score", 0)),
                "related_alerts": analysis.get("related_alerts", incident.get("related_alerts", [])),
            }
        )

    covered_alert_keys = {
        f"{alert.get('timestamp')}|{alert.get('rule_id')}|{alert.get('affected_host')}|{alert.get('threat_source_ip') or alert.get('source_ip')}"
        for incident in incidents
        for alert in incident.get("related_alerts", [])
    }
    isolated_alerts = [
        alert
        for alert in result["alerts"]
        if alert.get("action_taken") in {"Host Isolated", "Node Isolated"}
        and f"{alert.get('timestamp')}|{alert.get('rule_id')}|{alert.get('affected_host')}|{alert.get('threat_source_ip') or alert.get('source_ip')}" not in covered_alert_keys
    ]

    for index, alert in enumerate(isolated_alerts, start=1):
        pseudo_incident = {
            "incident_id": f"ALERT-ISO-{index}",
            "incident_name": alert.get("description", "Isolated high-risk alert"),
            "affected_host": alert.get("affected_host"),
            "impacted_node": alert.get("affected_host"),
            "attack_source_ip": alert.get("threat_source_ip") or alert.get("source_ip"),
            "source_ip": alert.get("threat_source_ip") or alert.get("source_ip"),
            "risk_score": alert.get("risk_score", 0),
            "related_alerts": [alert],
        }
        analysis = analyze_isolation(pseudo_incident)
        analyses.append(
            {
                "incident_id": pseudo_incident["incident_id"],
                "incident_name": pseudo_incident["incident_name"],
                "affected_host": alert.get("affected_host"),
                "action_taken": alert.get("action_taken"),
                "isolation_reason": analysis.get("reason"),
                "reason": analysis.get("reason"),
                "trigger_events": analysis.get("trigger_events", []),
                "decision": analysis.get("decision"),
                "risk_score": analysis.get("risk_score", alert.get("risk_score", 0)),
                "related_alerts": [alert],
            }
        )

    return jsonify(
        {
            "isolation_analysis": analyses,
            "count": len(analyses),
            "message": "Node isolation analysis generated for correlated incidents.",
            "source_file": result.get("source_file", ""),
        }
    )


@alert_blueprint.route("/api/network/logs", methods=["GET"])
def get_network_logs():
    live_logs, message = get_live_network_logs()
    return jsonify(
        {
            "network_logs": live_logs,
            "count": len(live_logs),
            "message": message,
            "source": "psutil.net_connections(kind='inet')",
        }
    )


@alert_blueprint.route("/api/network/groups", methods=["GET"])
def get_network_groups():
    live_logs, _ = get_live_network_logs()
    groups = group_network_logs(live_logs)
    return jsonify(
        {
            "network_groups": groups,
            "groups": groups,
            "count": len(groups),
            "message": "Similar real-time network logs grouped for MDR attention analysis.",
            "threshold": 70,
        }
    )


@alert_blueprint.route("/api/process/logs", methods=["GET"])
def get_process_logs():
    network_logs, message = get_live_network_logs()
    return jsonify(
        {
            "process_logs": network_logs,
            "network_logs": network_logs,
            "count": len(network_logs),
            "high_count": len([log for log in network_logs if log.get("severity_label") == "high"]),
            "medium_count": len([log for log in network_logs if log.get("severity_label") == "medium"]),
            "low_count": len([log for log in network_logs if log.get("severity_label") == "low"]),
            "message": f"{message} Legacy process endpoint is backed by network logs.",
            "source": "psutil.net_connections(kind='inet')",
            "threshold": 70,
        }
    )


@alert_blueprint.route("/api/process/groups", methods=["GET"])
def get_process_groups():
    network_logs, _ = get_live_network_logs()
    groups = group_network_logs(network_logs)
    return jsonify(
        {
            "process_groups": groups,
            "network_groups": groups,
            "groups": groups,
            "count": len(groups),
            "message": "Legacy process grouping endpoint is backed by similar real-time network logs.",
            "threshold": 70,
        }
    )


@alert_blueprint.route("/api/vulnerabilities", methods=["GET"])
def get_vulnerabilities():
    findings, message = identify_vulnerabilities()
    return jsonify(
        {
            "vulnerabilities": findings,
            "count": len(findings),
            "message": message,
            "source": "psutil.net_connections(kind='inet')",
        }
    )


@alert_blueprint.route("/api/alerts/high", methods=["GET"])
def get_high_alerts():
    result = load_and_parse_alerts()

    if "alerts" not in result:
        return jsonify(result)

    high_alerts = [alert for alert in result["alerts"] if alert["severity_label"] == "high"]

    return jsonify(
        {
            "alerts": high_alerts,
            "summary": build_summary_for_alerts(high_alerts),
            "message": result.get("message", ""),
            "source_file": result.get("source_file", ""),
        }
    )


@alert_blueprint.route("/api/threats", methods=["GET"])
def get_threats():
    result = load_and_parse_alerts()

    if "alerts" not in result:
        return jsonify(result)

    threat_alerts = [alert for alert in result["alerts"] if alert.get("is_threat")]

    return jsonify(
        {
            "alerts": threat_alerts,
            "summary": build_summary_for_alerts(threat_alerts),
            "message": result.get("message", ""),
            "source_file": result.get("source_file", ""),
        }
    )


@alert_blueprint.route("/api/alerts/simulate", methods=["POST"])
def simulate_alert():
    request_data = request.get_json(silent=True) or {}
    simulation_type = request_data.get("type", "random")
    selected_type = simulation_type if simulation_type in SIMULATION_PROFILES else None
    new_alert = generate_alert(profile_key=selected_type)

    write_alert(new_alert, prefix="Simulated activity alert created")

    result = load_and_parse_alerts()
    result["message"] = (
        f"New {simulation_type} alert scheduled and will be added after {LOG_WRITE_DELAY_SECONDS} seconds."
        if selected_type
        else f"New random alert scheduled and will be added after {LOG_WRITE_DELAY_SECONDS} seconds."
    )
    return jsonify(result), 201
