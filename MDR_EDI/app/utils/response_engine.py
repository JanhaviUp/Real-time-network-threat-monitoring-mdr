def handle_incident(incident):
    severity = incident.get("incident_severity", "low")
    attacker_ip = incident.get("attack_source_ip") or incident.get("threat_source_ip") or "Unknown"

    if severity == "critical":
        action_taken = "Node Isolated"
        response_status = f"Simulated block for attacker IP {attacker_ip}"
    elif severity == "high":
        action_taken = "Process Terminated + Warning"
        response_status = "Simulated risky process termination and analyst warning"
    elif severity == "medium":
        action_taken = "Alert Logged + Monitor"
        response_status = "Incident logged for continued monitoring"
    else:
        action_taken = "No action"
        response_status = "No automated response required"

    enriched_incident = dict(incident)
    enriched_incident["action_taken"] = action_taken
    enriched_incident["response_status"] = response_status
    print(f"[MDR ACTION] {action_taken}: {response_status}")
    return enriched_incident
