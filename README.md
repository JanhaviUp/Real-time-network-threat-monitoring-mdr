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

Architecture
┌──────────────────────────────┐
│       System Network         │
│   Active Network Connections  │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│      Python Monitoring       │
│            psutil            │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│    Detection & Risk Engine   │
│  Rules + Risk Score Analysis │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│   Alert Correlation Engine   │
│      Attack Clustering       │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│       Flask REST APIs        │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│       MDR Dashboard          │
│ Network Activity & Alerts    │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│      Response Actions        │
│ Node Isolation / IP Blocking │
└──────────────────────────────┘

Installation
1. Clone the Repository
git clone https://github.com/JanhaviUp/Real-time-network-threat-monitoring-mdr.git
cd Real-time-network-threat-monitoring-mdr
2. Create a Virtual Environment
Windows
python -m venv .venv

Activate the environment:

.venv\Scripts\activate
Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
3. Install Dependencies
pip install -r requirements.txt
4. Run the Application
python app.py

The application will start on the configured local host and port.

REST API Examples

Example API endpoints may include:

GET /api/network-connections
GET /api/alerts
GET /api/risk-score
GET /api/attack-clusters

The exact endpoints may vary based on the current implementation.
