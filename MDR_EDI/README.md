# Mini SIEM + MDR System

This project simulates a small cybersecurity monitoring platform using Flask, plain HTML/CSS/JavaScript, and Wazuh-style JSON alerts.

## Project Structure

```text
project/
├── run.py
├── wazuh_parser.py
├── response_simulator.py
├── requirements.txt
├── app/
│   └── __init__.py
├── utils/
│   ├── __init__.py
│   ├── risk_calculator.py
│   ├── response_simulator.py
│   └── wazuh_parser.py
├── routes/
│   └── alert_routes.py
├── templates/
│   └── index.html
├── static/
│   ├── app.js
│   └── style.css
├── data/
│   └── sample_alerts.json
└── log_generator.py
```

## How To Run

1. Install Flask:

```bash
pip install -r requirements.txt
```

2. Start the Flask dashboard:

```bash
python run.py
```

3. In a second terminal, start the real-time log generator:

```bash
python log_generator.py
```

4. Open your browser and visit:

```text
http://127.0.0.1:5000
```

## How It Simulates Wazuh

- `log_generator.py` creates one new JSON alert every 5 seconds.
- Each alert is appended to `data/sample_alerts.json` in newline-delimited JSON format.
- `wazuh_parser.py` checks `/var/ossec/logs/alerts/alerts.json` first to mimic a real Wazuh location.
- If that file does not exist, it falls back to the local simulated alert file.
- Alerts are parsed, severity labels are derived, risk scores are calculated, and automated response actions are attached.
- The dashboard polls the Flask API every 5 seconds so the UI refreshes automatically with the latest alerts.

## Risk Score Logic

- High severity = 50
- Medium severity = 30
- Low severity = 10
- If the same IP appears more than once, `+20` is added for frequency

## Automated Response Logic

- High: `Host isolated`, `Process terminated`
- Medium: `Warning generated`
- Low: `Event logged`

## Error Handling Included

- Missing log file
- Empty log file
- Corrupted JSON data
