# SentinelX — Cybersecurity Monitoring & Threat Detection System

## Project Overview

SentinelX is a Python-based cybersecurity monitoring application designed to monitor authentication logs, identify suspicious login behaviour, detect potential security threats, and provide security analytics through a web dashboard.

## Key Features

- Real-time authentication log monitoring
- Automated security event collection
- SQLite database integration
- Brute-force attack detection
- Password spraying detection
- Rapid login failure detection
- Possible account compromise detection
- Behaviour-based IP reputation analysis
- Interactive security dashboard
- Threat detection and security event management
- Security reports and CSV export

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application framework |
| SQLite | Database management |
| Watchdog | Real-time file monitoring |
| HTML | Web page structure |
| CSS | Interface styling |
| JavaScript | Dashboard interactivity |
| CSV | Security report export |

## Project Structure

```text
SentinelX/
│
├── app/
│   ├── __init__.py
│   ├── modules/
│   │   ├── database.py
│   │   ├── log_analyzer.py
│   │   ├── live_monitor.py
│   │   ├── ip_reputation.py
│   │   └── threat_intelligence.py
│   │
│   ├── templates/
│   └── static/
│       └── css/
│           └── effects.css
│
├── data/
│   └── sentinelx.db
│
├── logs/
│   └── auth.log
│
├── requirements.txt
├── run.py
└── README.md
```

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd SentinelX
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Application

```bash
python run.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

## Threat Detection

SentinelX currently implements four behavioural detection rules:

1. **Brute Force:** Identifies repeated failed login attempts from an IP address.
2. **Password Spraying:** Identifies repeated failed attempts targeting multiple usernames.
3. **Rapid Login Failures:** Identifies multiple failed attempts within a short time window.
4. **Possible Account Compromise:** Flags a successful login following repeated failures for the same username and IP address.

## Important Security Note

SentinelX uses local behavioural analysis and heuristic IP reputation scoring. Its alerts indicate suspicious activity and require further investigation; they do not independently prove malicious activity or account compromise.

## Project Status

Core monitoring, detection, database, dashboard, and reporting functionality has been implemented and tested locally.

**Project:** SentinelX  
**Category:** Cybersecurity / Security Information and Event Monitoring (SIEM)-style application  
**Language:** Python