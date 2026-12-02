
import ipaddress

from app.modules.database import (
    get_connection,
    initialize_database,
    save_live_event,
    validate_ip_address
)

from app.modules.windows_event_collector import (
    collect_windows_events
)


# ======================================
# SENTINELX WINDOWS EVENT SYNCHRONIZATION
# ======================================

def initialize_windows_table():

    initialize_database()

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS windows_event_records (
                record_id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                username TEXT,
                event_type TEXT NOT NULL,
                windows_event_id INTEGER NOT NULL,
                logon_type TEXT,
                imported_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


# ======================================
# PROCESS NEW WINDOWS EVENTS
# ======================================

def process_windows_event(event):

    source_ip = str(
        event.get("source_ip") or ""
    ).strip()

    event_type = str(
        event.get("event") or ""
    ).lower()

    logon_type = str(
        event.get("logon_type") or ""
    ).strip()

    if event_type not in (
        "failed_login",
        "successful_login"
    ):
        return

    # Exclude service logons from behaviour detection.
    if logon_type == "5":
        return

    if not validate_ip_address(source_ip):
        return

    ip_object = ipaddress.ip_address(source_ip)

    # Record loopback activity without external attack alerts.
    if ip_object.is_loopback:

        with get_connection() as connection:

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
                source_ip,
                event.get("username") or "",
                event_type
            ))

        return

    # Use existing live detection engine for other valid IPs.
    save_live_event({
        "timestamp": event["timestamp"],
        "source_ip": source_ip,
        "username": event.get("username") or "",
        "event": event_type
    })


# ======================================
# GET LAST IMPORTED WINDOWS RECORD ID
# ======================================

def get_last_windows_record_id():

    initialize_windows_table()

    with get_connection() as connection:

        result = connection.execute("""
            SELECT MAX(record_id)
            FROM windows_event_records
        """).fetchone()

    return result[0] if result and result[0] is not None else None


# ======================================
# IMPORT WINDOWS EVENTS INCREMENTALLY
# ======================================

def sync_windows_events(limit=100):

    initialize_windows_table()

    # Read the last successfully imported Windows record.
    last_record_id = get_last_windows_record_id()

    # First run imports the latest batch.
    # Later runs retrieve only newer records.
    events = collect_windows_events(
        limit=limit,
        after_record_id=last_record_id
    )

    imported = 0
    duplicates = 0
    newly_imported_events = []

    # Save new Windows records first.
    with get_connection() as connection:

        for event in events:

            cursor = connection.execute("""
                INSERT OR IGNORE INTO windows_event_records
                (
                    record_id,
                    timestamp,
                    source_ip,
                    username,
                    event_type,
                    windows_event_id,
                    logon_type
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                event["record_id"],
                event["timestamp"],
                event.get("source_ip"),
                event.get("username"),
                event["event"],
                event["windows_event_id"],
                event.get("logon_type")
            ))

            if cursor.rowcount == 1:

                imported += 1
                newly_imported_events.append(event)

            else:
                duplicates += 1

    # Process only newly imported events.
    processed = 0

    for event in newly_imported_events:

        try:

            process_windows_event(event)
            processed += 1

        except Exception as error:

            print(
                f"[WINDOWS EVENT PROCESSING ERROR] "
                f"Record {event.get('record_id')}: {error}"
            )

    return {
        "collected": len(events),
        "imported": imported,
        "duplicates": duplicates,
        "processed": processed,
        "last_record_id": (
            events[-1]["record_id"]
            if events
            else last_record_id
        )
    }


# ======================================
# WINDOWS EVENT COUNT
# ======================================

def get_windows_event_count():

    initialize_windows_table()

    with get_connection() as connection:

        count = connection.execute("""
            SELECT COUNT(*)
            FROM windows_event_records
        """).fetchone()[0]

    return count


# ======================================
# COMBINED SECURITY EVENTS
# ======================================

def get_combined_recent_events(limit=200):

    initialize_windows_table()

    with get_connection() as connection:

        normal_events = connection.execute("""
            SELECT *
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        windows_events = connection.execute("""
            SELECT *
            FROM windows_event_records
            ORDER BY record_id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    combined = []

    for event in normal_events:

        item = dict(event)

        item.update({
            "source": "AUTH LOG",
            "record_id": None,
            "windows_event_id": None,
            "logon_type": None
        })

        combined.append(item)

    for event in windows_events:

        item = dict(event)

        item.update({
            "id": f"WIN-{item['record_id']}",
            "source": "WINDOWS SECURITY"
        })

        combined.append(item)

    combined.sort(
        key=lambda item: item.get("timestamp") or "",
        reverse=True
    )

    return combined[:limit]


# ======================================
# RUN SYNCHRONIZATION
# ======================================

if __name__ == "__main__":

    print("\n===================================")
    print(" SENTINELX WINDOWS EVENT SYNC")
    print("===================================\n")

    try:

        result = sync_windows_events(limit=100)

        print(f"Events collected: {result['collected']}")
        print(f"New events imported: {result['imported']}")
        print(f"Duplicates skipped: {result['duplicates']}")
        print(f"Events processed: {result['processed']}")
        print(f"Last Record ID: {result['last_record_id']}")

        print("\nWindows events synchronized successfully.")

    except Exception as error:

        print(f"\nSynchronization failed: {error}")

    print("\n===================================")
