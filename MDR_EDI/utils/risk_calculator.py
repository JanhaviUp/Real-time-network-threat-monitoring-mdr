def get_severity_score(severity_label):
    score_map = {
        "high": 70,
        "medium": 40,
        "low": 10,
    }
    return score_map.get(severity_label, 10)


def calculate_risk_score(severity_label, source_ip, ip_frequency_map):
    severity_score = get_severity_score(severity_label)
    frequency_score = 15 if ip_frequency_map.get(source_ip, 0) > 1 else 0
    return min(100, severity_score + frequency_score)
