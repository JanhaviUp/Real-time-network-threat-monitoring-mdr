# Real-time-network-threat-monitoring-mdr

A Python-based real-time network monitoring and Managed Detection and Response (MDR)-style dashboard designed to monitor active network connections, detect suspicious activities, correlate security alerts, and provide explainable response decisions.

Overview

The system continuously monitors active network connections and analyzes network activity using process-level and connection-level information. It applies a modular rule-based detection engine and risk-scoring mechanism to identify potentially suspicious activities.

Key Features
Real-time monitoring of active network connections
Process-level network activity analysis
Detection of suspicious ports and potentially suspicious processes
Blacklisted IP detection
Repeated connection detection
Modular rule-based threat detection
Risk scoring for detected activities
Alert correlation and attack clustering
Graph-based visualization of network relationships
Flask-based monitoring dashboard
REST APIs for network and security data
Explainable response decisions
Simulated node isolation for high-risk activities
Optional Windows Firewall-based IP blocking

