
import threading

from app.modules.windows_event_sync import sync_windows_events


# ======================================
# SENTINELX BACKGROUND MONITOR
# ======================================

SYNC_INTERVAL = 10

_monitor_thread = None
_monitor_lock = threading.Lock()
_stop_event = threading.Event()


def windows_monitor():
    print("\n===================================")
    print(" SENTINELX BACKGROUND MONITOR")
    print("===================================")

    while not _stop_event.is_set():
        try:
            result = sync_windows_events(limit=100)

            if result["imported"] > 0:
                print(
                    f"[WINDOWS] {result['imported']} new events imported"
                )

            if result["processed"] > 0:
                print(
                    f"[SENTINELX] {result['processed']} new events processed"
                )

        except Exception as error:
            print(f"[WINDOWS MONITOR ERROR] {error}")

        _stop_event.wait(SYNC_INTERVAL)


def start_windows_monitor():
    global _monitor_thread

    with _monitor_lock:
        if (
            _monitor_thread is not None
            and _monitor_thread.is_alive()
        ):
            return

        _stop_event.clear()

        _monitor_thread = threading.Thread(
            target=windows_monitor,
            name="SentinelX-Windows-Monitor",
            daemon=True
        )

        _monitor_thread.start()

        print("[SENTINELX] Automatic Windows monitoring started.")


def stop_windows_monitor():
    _stop_event.set()

    print("[SENTINELX] Windows monitoring stop requested.")
