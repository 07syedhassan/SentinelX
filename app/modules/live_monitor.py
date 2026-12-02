
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from pathlib import Path
import csv
import time

from app.modules.database import save_live_event


PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOG_FILE = PROJECT_ROOT / "logs" / "auth.log"


class AuthLogHandler(FileSystemEventHandler):

    def __init__(self, log_file):
        self.log_file = Path(log_file).resolve()
        self.last_position = self.log_file.stat().st_size

    def on_modified(self, event):

        if event.is_directory:
            return

        if Path(event.src_path).resolve() != self.log_file:
            return

        try:
            with self.log_file.open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as file:

                file.seek(self.last_position)

                new_lines = file.readlines()

                self.last_position = file.tell()

            for line in new_lines:

                line = line.strip()

                if not line:
                    continue

                try:
                    row = next(csv.reader([line]))

                    if len(row) != 4:
                        print(f"[INVALID LOG ENTRY] {line}")
                        continue

                    event_data = {
                        "timestamp": row[0].strip(),
                        "source_ip": row[1].strip(),
                        "username": row[2].strip(),
                        "event": row[3].strip().lower()
                    }

                    if event_data["event"] not in (
                        "failed_login",
                        "successful_login"
                    ):
                        print(f"[UNKNOWN EVENT] {line}")
                        continue

                    inserted = save_live_event(event_data)

                    if inserted:
                        print("\n[NEW EVENT SAVED]")
                        print(f"IP: {event_data['source_ip']}")
                        print(f"Username: {event_data['username']}")
                        print(f"Event: {event_data['event']}")
                        print("[DATABASE] Event stored successfully.")

                    else:
                        print("[DUPLICATE] Event already exists.")

                except (ValueError, csv.Error) as error:
                    print(f"[PARSING ERROR] {error}")

        except (OSError, UnicodeDecodeError) as error:
            print(f"[MONITOR ERROR] {error}")


def start_monitoring():

    if not LOG_FILE.is_file():
        print(f"[ERROR] Log file not found: {LOG_FILE}")
        return

    from app.modules.database import initialize_database

    initialize_database()

    handler = AuthLogHandler(LOG_FILE)

    observer = Observer()

    observer.schedule(
        handler,
        path=str(LOG_FILE.parent),
        recursive=False
    )

    observer.start()

    print("=" * 55)
    print("          SENTINELX LIVE SECURITY MONITOR")
    print("=" * 55)
    print(f"Monitoring: {LOG_FILE}")
    print("Database connection: ACTIVE")
    print("Threat detection: ACTIVE")
    print("Waiting for new security events...")
    print("Press CTRL+C to stop.")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\n[STOPPING] Shutting down monitor...")

    finally:
        observer.stop()
        observer.join()
        print("[STOPPED] Monitoring terminated.")


if __name__ == "__main__":
    start_monitoring()
