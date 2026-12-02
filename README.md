# SentinelX — Cybersecurity Monitoring & Threat Detection System

**A Python-based security monitoring application with real-time Windows Security Event collection, behavioural threat detection, IP analysis, and security reporting.**

[![Python](https://img.shields.io/badge/Python-3.13-blue)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask-black)](https://flask.palletsprojects.com/)
[![Database](https://img.shields.io/badge/Database-SQLite-blue)](https://www.sqlite.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)](https://www.microsoft.com/windows)

## Project Overview

SentinelX is a cybersecurity monitoring application developed using Python and Flask. It collects authentication events, monitors Windows Security logs, identifies suspicious login behaviour, and presents security information through an interactive web dashboard.

The project combines local authentication log monitoring with Windows Security Event Viewer integration to support event collection, behavioural threat detection, IP analysis, and security reporting.

## Key Features

### Security Monitoring
- Real-time authentication log monitoring.
- Automatic Windows Security Event collection.
- Windows Event IDs 4624 and 4625 monitoring.
- SQLite-based event storage.
- Incremental Windows event synchronization.

### Threat Detection
SentinelX implements four behavioural detection rules:

1. **Brute Force Detection** — identifies repeated failed login attempts from an IP address.
2. **Password Spraying Detection** — identifies failed login attempts targeting multiple usernames.
3. **Rapid Login Failure Detection** — identifies repeated failures within a short time window.
4. **Possible Account Compromise Detection** — flags a successful login following repeated failures for the same username and IP address.

### IP Analysis
- IP-based activity analysis.
- Successful and failed login statistics.
- Behavioural risk scoring.
- Suspicious activity indicators.
- Last-seen event information.

### Dashboard & Reporting
- Interactive security dashboard.
- Live dashboard updates.
- Threat detection interface.
- Security event management.
- IP analysis interface.
- Security reports.
- CSV report export.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application framework |
| SQLite | Database management |
| Watchdog | Authentication log monitoring |
| pywin32 | Windows Security Event integration |
| HTML | Web page structure |
| CSS | Interface styling |
| JavaScript | Dashboard interactivity |
| CSV | Security report export |

## Project Architecture

```text
SentinelX/
│
├── app/
│   ├── __init__.py
│   │
│   ├── modules/
│   │   ├── database.py
│   │   ├── ip_reputation.py
│   │   ├── live_monitor.py
│   │   ├── log_analyzer.py
│   │   ├── threat_intelligence.py
│   │   ├── windows_event_collector.py
│   │   ├── windows_event_scheduler.py
│   │   └── windows_event_sync.py
│   │
│   ├── static/
│   │   └── css/
│   │       └── effects.css
│   │
│   └── templates/
│       ├── index.html
│       ├── events.html
│       ├── threats.html
│       ├── ip_analysis.html
│       └── reports.html
│
├── data/                   # Local database files
├── logs/                   # Local authentication logs
├── .gitignore
├── requirements.txt
├── run.py
├── SentinelX.bat
├── test_database.py
└── README.md
```

*Local database files and authentication logs are excluded from the public repository.*

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/07syedhassan/SentinelX.git
cd SentinelX
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure the Flask secret key

Generate a secure key in PowerShell:

```powershell
$secret = python -c "import secrets; print(secrets.token_hex(32))"
[Environment]::SetEnvironmentVariable("SENTINELX_SECRET_KEY", $secret, "User")
$env:SENTINELX_SECRET_KEY = $secret
```

For future PowerShell sessions, open a new terminal after setting the variable.

### 6. Run SentinelX

Run PowerShell as Administrator when Windows Security log access is required.

```bash
python run.py
```

Open the application:

```text
http://127.0.0.1:5000
```

**Platform note:** Windows Security Event collection requires Windows and appropriate permissions. Other application features depend on their configured local data sources.

## Application Pages

| Route | Function |
|---|---|
| `/` | Security dashboard |
| `/events` | Security event monitoring |
| `/threats` | Threat detection |
| `/ip-analysis` | IP activity analysis |
| `/reports` | Security reporting |
| `/reports/export` | CSV report export |

## Windows Security Event Integration

SentinelX integrates with the Windows Security Event Log.

Currently monitored event IDs:

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |

The application uses incremental event synchronization to collect newly recorded events and avoid repeatedly importing previously stored records.

Windows audit policies and administrator permissions affect which events are available.

## Security & Detection Limitations

SentinelX uses local behavioural analysis and heuristic risk scoring.

- A detected pattern is an indicator for investigation, not proof of an attack.
- A successful login after repeated failures does not independently establish account compromise.
- Loopback addresses and certain Windows service logons are handled separately.
- IP reputation scores are based on the application's available event data, not a guaranteed external threat-intelligence verdict.

SentinelX is an educational and development project, not a certified enterprise SIEM or a replacement for a production security monitoring platform.

## Project Status

**Core application implemented and tested locally.**

Completed functionality includes:
- Flask web application.
- SQLite database integration.
- Authentication log monitoring.
- Windows Security Event collection.
- Incremental event synchronization.
- Behavioural threat detection.
- IP analysis.
- Interactive dashboard.
- Security reporting and CSV export.

Further improvements may include authentication and access control, production deployment, expanded threat intelligence integration, and additional detection rules.

## Author

**Hassan Mustafa Syed**

GitHub: [@07syedhassan](https://github.com/07syedhassan)

Repository: [SentinelX](https://github.com/07syedhassan/SentinelX)

---

*SentinelX — Turning security events into actionable insights.*
