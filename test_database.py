
from pathlib import Path

from app.modules.log_analyzer import analyze_log_file
from app.modules.database import (
    initialize_database,
    save_analysis_results,
    get_dashboard_stats,
    get_recent_alerts
)

PROJECT_ROOT = Path(__file__).resolve().parent
LOG_FILE = PROJECT_ROOT / "logs" / "auth.log"


def main():

    print("\n========== SENTINELX DATABASE TEST ==========")

    initialize_database()

    print("\nAnalysing security logs...")

    results = analyze_log_file(LOG_FILE)

    print("\nSaving results to SQLite...")

    save_analysis_results(results)

    print("\n========== DASHBOARD STATISTICS ==========")

    stats = get_dashboard_stats()

    for name, value in stats.items():
        print(f"{name}: {value}")

    print("\n========== STORED SECURITY ALERTS ==========")

    alerts = get_recent_alerts()

    for alert in alerts:
        print(alert)

    print("\nDatabase test completed successfully.")


if __name__ == "__main__":
    main()
