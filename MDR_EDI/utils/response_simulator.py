isolated_hosts = set()


def simulate_response(severity_label):
    if severity_label == "high":
        return ["Host isolated", "Process terminated"]
    if severity_label == "medium":
        return ["Warning generated"]
    return ["Event logged"]


def print_response_actions(severity_label):
    actions = simulate_response(severity_label)
    for action in actions:
        print(action)
    return actions


def isolate_host(agent, ip, alert_key=None):
    dedupe_key = alert_key or f"{agent}:{ip}"
    if dedupe_key in isolated_hosts:
        return False

    isolated_hosts.add(dedupe_key)
    print(f"[ACTION] Host {agent} isolated due to threat from {ip}")
    return True
