
import csv
import ipaddress

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


# ==========================================
# SENTINELX CONFIGURATION
# ==========================================

FAILED_LOGIN_THRESHOLD = 5

PASSWORD_SPRAY_THRESHOLD = 5
PASSWORD_SPRAY_USER_THRESHOLD = 3

RAPID_FAILURE_THRESHOLD = 5
RAPID_FAILURE_WINDOW_MINUTES = 5

ACCOUNT_COMPROMISE_THRESHOLD = 3
ACCOUNT_COMPROMISE_WINDOW_MINUTES = 15

REQUIRED_COLUMNS = {
    "timestamp",
    "source_ip",
    "username",
    "event"
}

WINDOWS_FAILED_EVENT_ID = 4625
WINDOWS_SUCCESS_EVENT_ID = 4624


# ==========================================
# IP ADDRESS VALIDATION
# ==========================================

def validate_ip(ip_address):
    if not ip_address:
        return False

    try:
        ipaddress.ip_address(str(ip_address).strip())
        return True

    except ValueError:
        return False


def is_external_ip(ip_address):
    """Identify globally routable IP addresses."""

    if not validate_ip(ip_address):
        return False

    try:
        address = ipaddress.ip_address(ip_address)

        return (
            address.is_global
            and not address.is_loopback
            and not address.is_private
        )

    except ValueError:
        return False


# ==========================================
# TIMESTAMP VALIDATION
# ==========================================

def parse_timestamp(timestamp):

    if not timestamp:
        return None

    try:
        parsed = datetime.fromisoformat(
            str(timestamp).strip().replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)

    except ValueError:

        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%d-%m-%Y %H:%M:%S"
        ]

        for date_format in formats:

            try:
                parsed = datetime.strptime(
                    str(timestamp).strip(),
                    date_format
                )

                return parsed.replace(tzinfo=timezone.utc)

            except ValueError:
                continue

    return None


# ==========================================
# ALERT GENERATOR
# ==========================================

def create_alert(
    alert_type,
    severity,
    source_ip,
    failed_attempts,
    message
):

    return {
        "type": alert_type,
        "severity": severity,
        "source_ip": source_ip or "UNKNOWN",
        "failed_attempts": failed_attempts,
        "message": message
    }


# ==========================================
# EVENT NORMALIZATION
# ==========================================

def normalize_event(event):

    timestamp = parse_timestamp(
        event.get("timestamp")
    )

    source_ip = str(
        event.get("source_ip") or ""
    ).strip()

    username = str(
        event.get("username") or ""
    ).strip()

    event_type = str(
        event.get("event")
        or event.get("event_type")
        or ""
    ).strip().lower()

    windows_event_id = event.get("windows_event_id")

    try:
        windows_event_id = int(windows_event_id)

    except (TypeError, ValueError):
        windows_event_id = None

    if windows_event_id == WINDOWS_FAILED_EVENT_ID:
        event_type = "failed_login"

    elif windows_event_id == WINDOWS_SUCCESS_EVENT_ID:
        event_type = "successful_login"

    return {
        "timestamp": timestamp,
        "source_ip": source_ip,
        "username": username,
        "event": event_type,
        "windows_event_id": windows_event_id,
        "logon_type": event.get("logon_type"),
        "source": event.get("source", "AUTH LOG")
    }


# ==========================================
# THREAT DETECTION ENGINE
# ==========================================

def analyze_events(events):

    normalized_events = []

    for event in events:

        normalized = normalize_event(event)

        if normalized["timestamp"] is None:
            continue

        if normalized["event"] not in (
            "failed_login",
            "successful_login"
        ):
            continue

        normalized_events.append(normalized)

    normalized_events.sort(
        key=lambda event: event["timestamp"]
    )

    alerts = []
    detected_alerts = set()

    failed_by_ip = defaultdict(list)
    failed_by_user = defaultdict(list)

    # ======================================
    # COLLECT FAILED LOGIN EVENTS
    # ======================================

    for event in normalized_events:

        if event["event"] != "failed_login":
            continue

        source_ip = event["source_ip"]
        username = event["username"]

        failed_by_ip[source_ip].append(event)

        if username:
            failed_by_user[
                (source_ip, username)
            ].append(event)

    # ======================================
    # RULE 1: BRUTE FORCE DETECTION
    # ======================================

    for source_ip, attempts in failed_by_ip.items():

        timestamps = [
            event["timestamp"]
            for event in attempts
        ]

        maximum_attempts = 0

        window = timedelta(minutes=5)

        for current_time in timestamps:

            window_start = current_time - window

            count = sum(
                1
                for previous_time in timestamps
                if window_start <= previous_time <= current_time
            )

            maximum_attempts = max(
                maximum_attempts,
                count
            )

        if maximum_attempts >= FAILED_LOGIN_THRESHOLD:

            key = ("BRUTE_FORCE_ATTEMPT", source_ip)

            if key not in detected_alerts:

                alerts.append(create_alert(
                    alert_type="BRUTE_FORCE_ATTEMPT",
                    severity="HIGH",
                    source_ip=source_ip,
                    failed_attempts=maximum_attempts,
                    message=(
                        f"Possible brute-force activity detected "
                        f"from {source_ip}. "
                        f"{maximum_attempts} failed login attempts "
                        f"occurred within five minutes."
                    )
                ))

                detected_alerts.add(key)

    # ======================================
    # RULE 2: PASSWORD SPRAYING
    # ======================================

    for source_ip, attempts in failed_by_ip.items():

        usernames = {
            event["username"]
            for event in attempts
            if event["username"]
        }

        maximum_spray_attempts = 0
        maximum_spray_users = 0

        window = timedelta(minutes=5)

        timestamps = [
            event["timestamp"]
            for event in attempts
        ]

        for current_time in timestamps:

            window_start = current_time - window

            recent_events = [
                event
                for event in attempts
                if window_start <= event["timestamp"] <= current_time
            ]

            recent_users = {
                event["username"]
                for event in recent_events
                if event["username"]
            }

            if (
                len(recent_events) > maximum_spray_attempts
                and len(recent_users) >= PASSWORD_SPRAY_USER_THRESHOLD
            ):
                maximum_spray_attempts = len(recent_events)
                maximum_spray_users = len(recent_users)

        if (
            maximum_spray_attempts >= PASSWORD_SPRAY_THRESHOLD
            and maximum_spray_users >= PASSWORD_SPRAY_USER_THRESHOLD
        ):

            key = ("PASSWORD_SPRAYING", source_ip)

            if key not in detected_alerts:

                alerts.append(create_alert(
                    alert_type="PASSWORD_SPRAYING",
                    severity="HIGH",
                    source_ip=source_ip,
                    failed_attempts=maximum_spray_attempts,
                    message=(
                        f"Possible password spraying detected "
                        f"from {source_ip}. "
                        f"{maximum_spray_attempts} failed attempts "
                        f"targeted {maximum_spray_users} usernames "
                        f"within five minutes."
                    )
                ))

                detected_alerts.add(key)

    # ======================================
    # RULE 3: RAPID LOGIN FAILURES
    # ======================================

    rapid_window = timedelta(
        minutes=RAPID_FAILURE_WINDOW_MINUTES
    )

    for source_ip, attempts in failed_by_ip.items():

        timestamps = [
            event["timestamp"]
            for event in attempts
        ]

        maximum_attempts = 0

        for current_time in timestamps:

            window_start = current_time - rapid_window

            count = sum(
                1
                for previous_time in timestamps
                if window_start <= previous_time <= current_time
            )

            maximum_attempts = max(
                maximum_attempts,
                count
            )

        if maximum_attempts >= RAPID_FAILURE_THRESHOLD:

            key = ("RAPID_LOGIN_FAILURES", source_ip)

            if key not in detected_alerts:

                alerts.append(create_alert(
                    alert_type="RAPID_LOGIN_FAILURES",
                    severity="HIGH",
                    source_ip=source_ip,
                    failed_attempts=maximum_attempts,
                    message=(
                        f"Rapid login failures detected from "
                        f"{source_ip}. {maximum_attempts} attempts "
                        f"occurred within "
                        f"{RAPID_FAILURE_WINDOW_MINUTES} minutes."
                    )
                ))

                detected_alerts.add(key)

    # ======================================
    # RULE 4: POSSIBLE ACCOUNT COMPROMISE
    # ======================================

    compromise_window = timedelta(
        minutes=ACCOUNT_COMPROMISE_WINDOW_MINUTES
    )

    recent_failures = defaultdict(list)

    for event in normalized_events:

        source_ip = event["source_ip"]
        username = event["username"]
        event_time = event["timestamp"]

        if not username:
            continue

        user_key = (source_ip, username)

        # Record failed attempts.

        if event["event"] == "failed_login":

            recent_failures[user_key].append(event_time)

        # Check successful login.

        elif event["event"] == "successful_login":

            previous_failures = [
                failure_time
                for failure_time in recent_failures[user_key]
                if (
                    event_time - compromise_window
                    <= failure_time
                    < event_time
                )
            ]

            if len(previous_failures) >= ACCOUNT_COMPROMISE_THRESHOLD:

                key = (
                    "POSSIBLE_ACCOUNT_COMPROMISE",
                    source_ip,
                    username
                )

                if key not in detected_alerts:

                    alerts.append(create_alert(
                        alert_type="POSSIBLE_ACCOUNT_COMPROMISE",
                        severity="HIGH",
                        source_ip=source_ip,
                        failed_attempts=len(previous_failures),
                        message=(
                            f"Successful login for '{username}' "
                            f"followed {len(previous_failures)} "
                            f"failed login attempts within "
                            f"{ACCOUNT_COMPROMISE_WINDOW_MINUTES} "
                            f"minutes. Investigate this activity."
                        )
                    ))

                    detected_alerts.add(key)

    # ======================================
    # ANALYSIS SUMMARY
    # ======================================

    failed_count = sum(
        1
        for event in normalized_events
        if event["event"] == "failed_login"
    )

    unique_ips = {
        event["source_ip"]
        for event in normalized_events
        if validate_ip(event["source_ip"])
    }

    return {
        "total_events": len(events),
        "valid_events": len(normalized_events),
        "failed_login_attempts": failed_count,
        "unique_ips": len(unique_ips),
        "detected_threats": len(alerts),
        "alerts": alerts,
        "events": normalized_events
    }


# ==========================================
# CSV LOG ANALYSIS
# ==========================================

def analyze_log_file(file_path):

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(
            f"Log file not found: {file_path}"
        )

    with file_path.open(
        mode="r",
        encoding="utf-8-sig",
        newline=""
    ) as log_file:

        sample = log_file.read(4096)
        log_file.seek(0)

        try:
            dialect = csv.Sniffer().sniff(
                sample,
                delimiters=",;\t|"
            )

        except csv.Error:
            dialect = csv.excel

        reader = csv.DictReader(
            log_file,
            dialect=dialect
        )

        if not reader.fieldnames:
            raise ValueError(
                "The log file is empty or has no header."
            )

        headers = {
            header.strip().lower(): header
            for header in reader.fieldnames
            if header
        }

        missing = REQUIRED_COLUMNS - set(headers)

        if missing:
            raise ValueError(
                f"Missing required columns: {missing}"
            )

        events = []

        for row in reader:

            events.append({
                "timestamp": row.get(headers["timestamp"], ""),
                "source_ip": row.get(headers["source_ip"], ""),
                "username": row.get(headers["username"], ""),
                "event": row.get(headers["event"], "")
            })

    results = analyze_events(events)

    results["total_events"] = len(events)

    return results


# ==========================================
# WINDOWS EVENT ANALYSIS
# ==========================================

def analyze_windows_events(limit=1000):

    from app.modules.windows_event_sync import (
        get_combined_recent_events
    )

    events = get_combined_recent_events(limit=limit)

    windows_events = [
        event
        for event in events
        if event.get("source") == "WINDOWS SECURITY"
    ]

    return analyze_events(windows_events)


# ==========================================
# RUN ANALYSIS DIRECTLY
# ==========================================

if __name__ == "__main__":

    project_root = Path(__file__).resolve().parents[2]

    sample_file = project_root / "logs" / "auth.log"

    print("\n===================================")
    print("       SENTINELX SECURITY ENGINE")
    print("===================================")

    results = analyze_log_file(sample_file)

    print("\n========== ANALYSIS RESULTS ==========")

    print(f"Total events: {results['total_events']}")
    print(f"Valid events: {results['valid_events']}")
    print(f"Failed logins: {results['failed_login_attempts']}")
    print(f"Unique IP addresses: {results['unique_ips']}")
    print(f"Detected threats: {results['detected_threats']}")

    print("\n========== SECURITY ALERTS ==========")

    if results["alerts"]:

        for alert in results["alerts"]:

            print("\n----------------------------")
            print(f"Severity: {alert['severity']}")
            print(f"Threat: {alert['type']}")
            print(f"Source IP: {alert['source_ip']}")
            print(f"Failed attempts: {alert['failed_attempts']}")
            print(f"Message: {alert['message']}")

    else:
        print("No suspicious login patterns detected.")

    print("\n===================================")
    print("       ANALYSIS COMPLETED")
    print("===================================")
