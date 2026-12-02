
import sqlite3
import ipaddress

from pathlib import Path
from datetime import datetime, timedelta, timezone

from app.modules.ip_reputation import analyze_ip_reputation


# ======================================
# SENTINELX DATABASE CONFIGURATION
# ======================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATABASE_PATH = PROJECT_ROOT / "data" / "sentinelx.db"

FAILED_LOGIN_THRESHOLD = 5

PASSWORD_SPRAY_THRESHOLD = 5
PASSWORD_SPRAY_USER_THRESHOLD = 3

RAPID_FAILURE_THRESHOLD = 5
RAPID_FAILURE_WINDOW_MINUTES = 5

ACCOUNT_COMPROMISE_THRESHOLD = 3
ACCOUNT_COMPROMISE_WINDOW_MINUTES = 15


# ======================================
# TIMESTAMP HELPER
# ======================================

def parse_timestamp(timestamp):
    """Parse supported timestamps and normalize timezone."""

    if not timestamp:
        return None

    try:
        parsed = datetime.fromisoformat(
            str(timestamp).replace("Z", "+00:00")
        )

        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(
                timezone.utc
            ).replace(tzinfo=None)

        return parsed

    except ValueError:
        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%d-%m-%Y %H:%M:%S"
        ]

        for date_format in formats:
            try:
                return datetime.strptime(
                    str(timestamp),
                    date_format
                )

            except ValueError:
                continue

    return None


# ======================================
# DATABASE CONNECTION
# ======================================

def get_connection():

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


# ======================================
# INITIALIZE DATABASE
# ======================================

def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                timestamp TEXT NOT NULL,

                source_ip TEXT NOT NULL,

                username TEXT,

                event_type TEXT NOT NULL,

                created_at TEXT DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(
                    timestamp,
                    source_ip,
                    username,
                    event_type
                )
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                alert_type TEXT NOT NULL,

                severity TEXT NOT NULL,

                source_ip TEXT NOT NULL,

                failed_attempts INTEGER NOT NULL,

                message TEXT NOT NULL,

                created_at TEXT DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(
                    alert_type,
                    source_ip,
                    failed_attempts
                )
            )
        """)


# ======================================
# SAVE SECURITY ALERT
# ======================================

def save_alert(
    connection,
    alert_type,
    severity,
    source_ip,
    failed_attempts,
    message
):
    """Insert a security alert without duplicating it."""

    cursor = connection.execute("""
        INSERT OR IGNORE INTO security_alerts
        (
            alert_type,
            severity,
            source_ip,
            failed_attempts,
            message
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        alert_type,
        severity,
        source_ip,
        failed_attempts,
        message
    ))

    if cursor.rowcount > 0:

        print("\n[SECURITY ALERT]")
        print(f"Threat: {alert_type}")
        print(f"Severity: {severity}")
        print(f"Source IP: {source_ip}")
        print(f"Details: {message}")

        return True

    return False


# ======================================
# SAVE ANALYSIS RESULTS
# ======================================

def save_analysis_results(results):

    initialize_database()

    with get_connection() as connection:

        # Save security events.

        for event in results.get("events", []):

            connection.execute("""
                INSERT OR IGNORE INTO security_events
                (
                    timestamp,
                    source_ip,
                    username,
                    event_type
                )
                VALUES (?, ?, ?, ?)
            """, (
                event["timestamp"],
                event["source_ip"],
                event["username"],
                event["event"]
            ))

        # Save every detected threat type.

        for alert in results.get("alerts", []):

            save_alert(
                connection=connection,
                alert_type=alert["type"],
                severity=alert["severity"],
                source_ip=alert["source_ip"],
                failed_attempts=alert["failed_attempts"],
                message=alert["message"]
            )


# ======================================
# DASHBOARD STATISTICS
# ======================================

def get_dashboard_stats():

    with get_connection() as connection:

        total_events = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

        total_alerts = connection.execute(
            "SELECT COUNT(*) FROM security_alerts"
        ).fetchone()[0]

        critical_alerts = connection.execute("""
            SELECT COUNT(*)
            FROM security_alerts
            WHERE severity = 'CRITICAL'
        """).fetchone()[0]

        unique_ips = connection.execute("""
            SELECT COUNT(DISTINCT source_ip)
            FROM security_events
        """).fetchone()[0]

    return {
        "total_events": total_events,
        "detected_threats": total_alerts,
        "critical_alerts": critical_alerts,
        "monitored_ips": unique_ips
    }


# ======================================
# RECENT SECURITY ALERTS
# ======================================

def get_recent_alerts(limit=10):

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *
            FROM security_alerts
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


# ======================================
# RECENT SECURITY EVENTS
# ======================================

def get_recent_events(limit=200):

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


# ======================================
# ALL DETECTED THREATS
# ======================================

def get_all_threats():

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *
            FROM security_alerts
            ORDER BY id DESC
        """).fetchall()

    return [dict(row) for row in rows]


# ======================================
# THREAT STATISTICS
# ======================================

def get_threat_stats():

    with get_connection() as connection:

        total = connection.execute(
            "SELECT COUNT(*) FROM security_alerts"
        ).fetchone()[0]

        high = connection.execute("""
            SELECT COUNT(*)
            FROM security_alerts
            WHERE severity = 'HIGH'
        """).fetchone()[0]

        critical = connection.execute("""
            SELECT COUNT(*)
            FROM security_alerts
            WHERE severity = 'CRITICAL'
        """).fetchone()[0]

        medium = connection.execute("""
            SELECT COUNT(*)
            FROM security_alerts
            WHERE severity = 'MEDIUM'
        """).fetchone()[0]

    return {
        "total": total,
        "high": high,
        "critical": critical,
        "medium": medium
    }


# ======================================
# IP ANALYSIS + BEHAVIOURAL REPUTATION
# ======================================

def get_ip_analysis():
    """
    Analyze login activity and calculate behavioural
    IP reputation for every monitored IP.
    """

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT
                source_ip,

                COUNT(*) AS total_events,

                SUM(
                    CASE
                        WHEN event_type = 'failed_login'
                        THEN 1 ELSE 0
                    END
                ) AS failed_logins,

                SUM(
                    CASE
                        WHEN event_type = 'successful_login'
                        THEN 1 ELSE 0
                    END
                ) AS successful_logins,

                MAX(timestamp) AS last_seen

            FROM security_events

            GROUP BY source_ip

            ORDER BY failed_logins DESC, total_events DESC
        """).fetchall()

        alerts = connection.execute("""
            SELECT
                source_ip,
                severity,
                alert_type

            FROM security_alerts

            ORDER BY id DESC
        """).fetchall()

    # Latest alert for each IP.

    alert_map = {}

    for alert in alerts:

        ip = alert["source_ip"]

        if ip not in alert_map:
            alert_map[ip] = dict(alert)

    results = []

    for row in rows:

        item = dict(row)

        ip = item["source_ip"]

        alert = alert_map.get(ip)

        item["severity"] = (
            alert["severity"] if alert else "NONE"
        )

        item["alert_type"] = (
            alert["alert_type"] if alert else "No alert"
        )

        # Calculate behavioural IP reputation.

        reputation = analyze_ip_reputation(
            ip=item["source_ip"],
            failed_logins=item["failed_logins"] or 0,
            successful_logins=item["successful_logins"] or 0,
            total_events=item["total_events"] or 0,
            has_alert=bool(alert)
        )

        item["reputation_valid"] = reputation["valid"]

        item["reputation_level"] = reputation["risk_level"]

        item["reputation_score"] = reputation["risk_score"]

        item["reputation_reason"] = reputation["reason"]

        item["is_private"] = reputation.get(
            "is_private", False
        )

        item["is_global"] = reputation.get(
            "is_global", False
        )

        item["ip_version"] = reputation.get("version")

        results.append(item)

    return results


# ======================================
# RECENT FAILED LOGIN EVENTS
# ======================================

def get_recent_failed_events(
    connection,
    source_ip,
    limit=10
):
    """Get the most recent failed login events for an IP."""

    rows = connection.execute("""
        SELECT timestamp, username
        FROM security_events
        WHERE source_ip = ?
        AND event_type = 'failed_login'
        ORDER BY id DESC
        LIMIT ?
    """, (
        source_ip,
        limit
    )).fetchall()

    return [dict(row) for row in rows]


# ======================================
# LIVE BRUTE-FORCE DETECTION
# ======================================

def detect_live_brute_force(
    connection,
    source_ip
):

    attempts = get_recent_failed_events(
        connection,
        source_ip,
        limit=FAILED_LOGIN_THRESHOLD
    )

    failed_count = len(attempts)

    if failed_count >= FAILED_LOGIN_THRESHOLD:

        save_alert(
            connection=connection,
            alert_type="BRUTE_FORCE_ATTEMPT",
            severity="HIGH",
            source_ip=source_ip,
            failed_attempts=failed_count,
            message=(
                f"Possible brute-force activity detected "
                f"from {source_ip}. "
                f"At least {FAILED_LOGIN_THRESHOLD} "
                f"recent failed login attempts."
            )
        )


# ======================================
# LIVE PASSWORD SPRAYING DETECTION
# ======================================

def detect_live_password_spraying(
    connection,
    source_ip
):

    attempts = get_recent_failed_events(
        connection,
        source_ip,
        limit=10
    )

    usernames = {
        item["username"]
        for item in attempts
        if item["username"]
    }

    if (
        len(attempts) >= PASSWORD_SPRAY_THRESHOLD
        and len(usernames) >= PASSWORD_SPRAY_USER_THRESHOLD
    ):

        save_alert(
            connection=connection,
            alert_type="PASSWORD_SPRAYING",
            severity="HIGH",
            source_ip=source_ip,
            failed_attempts=len(attempts),
            message=(
                f"Possible password spraying detected "
                f"from {source_ip}. "
                f"{len(attempts)} recent failed login attempts "
                f"targeted {len(usernames)} different usernames."
            )
        )


# ======================================
# LIVE RAPID FAILURE DETECTION
# ======================================

def detect_live_rapid_failures(
    connection,
    source_ip
):

    attempts = get_recent_failed_events(
        connection,
        source_ip,
        limit=20
    )

    timestamps = []

    for attempt in attempts:

        parsed = parse_timestamp(
            attempt["timestamp"]
        )

        if parsed:
            timestamps.append(parsed)

    if not timestamps:
        return

    latest_time = max(timestamps)

    window_start = latest_time - timedelta(
        minutes=RAPID_FAILURE_WINDOW_MINUTES
    )

    recent_count = sum(
        1
        for timestamp in timestamps
        if window_start <= timestamp <= latest_time
    )

    if recent_count >= RAPID_FAILURE_THRESHOLD:

        save_alert(
            connection=connection,
            alert_type="RAPID_LOGIN_FAILURES",
            severity="HIGH",
            source_ip=source_ip,
            failed_attempts=recent_count,
            message=(
                f"Rapid login failure activity detected "
                f"from {source_ip}. "
                f"{recent_count} failed attempts occurred "
                f"within {RAPID_FAILURE_WINDOW_MINUTES} minutes."
            )
        )


# ======================================
# LIVE POSSIBLE ACCOUNT COMPROMISE
# ======================================

def detect_live_account_compromise(
    connection,
    event
):

    source_ip = event["source_ip"]
    username = event["username"]

    if not username:
        return

    successful_time = parse_timestamp(
        event["timestamp"]
    )

    if not successful_time:
        return

    failed_rows = connection.execute("""
        SELECT timestamp
        FROM security_events

        WHERE source_ip = ?
        AND username = ?
        AND event_type = 'failed_login'

        ORDER BY id DESC
        LIMIT 50
    """, (
        source_ip,
        username
    )).fetchall()

    window_start = successful_time - timedelta(
        minutes=ACCOUNT_COMPROMISE_WINDOW_MINUTES
    )

    recent_failures = []

    for row in failed_rows:

        failed_time = parse_timestamp(
            row["timestamp"]
        )

        if (
            failed_time
            and window_start <= failed_time < successful_time
        ):
            recent_failures.append(failed_time)

    if len(recent_failures) >= ACCOUNT_COMPROMISE_THRESHOLD:

        save_alert(
            connection=connection,
            alert_type="POSSIBLE_ACCOUNT_COMPROMISE",
            severity="HIGH",
            source_ip=source_ip,
            failed_attempts=len(recent_failures),
            message=(
                f"A successful login for username "
                f"'{username}' followed "
                f"{len(recent_failures)} failed login attempts "
                f"from {source_ip} within "
                f"{ACCOUNT_COMPROMISE_WINDOW_MINUTES} minutes. "
                f"Investigate possible account compromise."
            )
        )


# ======================================
# SAVE LIVE SECURITY EVENT
# ======================================

def save_live_event(event):
    """
    Save one new event and run live threat detection.

    Returns:
        1 if a new event was inserted.
        0 if the event was already recorded.
    """

    initialize_database()

    source_ip = event["source_ip"]
    username = event.get("username", "")
    timestamp = event["timestamp"]
    event_type = event["event"].lower()

    if not validate_ip_address(source_ip):
        return 0

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT OR IGNORE INTO security_events
            (
                timestamp,
                source_ip,
                username,
                event_type
            )
            VALUES (?, ?, ?, ?)
        """, (
            timestamp,
            source_ip,
            username,
            event_type
        ))

        if cursor.rowcount == 0:
            return 0

        # Failed login detection.

        if event_type == "failed_login":

            detect_live_brute_force(
                connection,
                source_ip
            )

            detect_live_password_spraying(
                connection,
                source_ip
            )

            detect_live_rapid_failures(
                connection,
                source_ip
            )

        # Successful login detection.

        elif event_type == "successful_login":

            detect_live_account_compromise(
                connection,
                {
                    "timestamp": timestamp,
                    "source_ip": source_ip,
                    "username": username
                }
            )

        return 1


# ======================================
# IP VALIDATION HELPER
# ======================================

def validate_ip_address(ip_address):

    try:
        ipaddress.ip_address(ip_address)
        return True

    except ValueError:
        return False


# ======================================
# INITIAL DATABASE SETUP
# ======================================

if __name__ == "__main__":

    initialize_database()

    print("\n===================================")
    print("     SENTINELX DATABASE SYSTEM")
    print("===================================")

    print(f"Database: {DATABASE_PATH}")

    print("\nDatabase initialized successfully.")

    print("Security events table: READY")
    print("Security alerts table: READY")

    print("\n===================================")
