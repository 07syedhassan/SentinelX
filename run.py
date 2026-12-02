
from app import create_app
from app.modules.windows_event_scheduler import start_windows_monitor


app = create_app()


if __name__ == "__main__":

    print("Starting SentinelX...")

    # Start automatic Windows Security Event monitoring
    start_windows_monitor()

    # Start Flask application securely for local use
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False
    )
