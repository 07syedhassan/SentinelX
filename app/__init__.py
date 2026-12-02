
import csv
import os
import secrets
from io import StringIO

from flask import Flask, render_template, Response, jsonify

from app.modules.database import (
    initialize_database,
    get_dashboard_stats,
    get_recent_alerts,
    get_all_threats,
    get_threat_stats,
    get_ip_analysis
)

from app.modules.windows_event_sync import (
    initialize_windows_table,
    get_windows_event_count,
    get_combined_recent_events
)


# ======================================
# SENTINELX APPLICATION
# ======================================

def create_app():

    app = Flask(__name__)

    # Security configuration
    app.config["SECRET_KEY"] = (
        os.environ.get("SENTINELX_SECRET_KEY")
        or secrets.token_hex(32)
    )

    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = False  # Local HTTP development

    initialize_database()
    initialize_windows_table()

    # ======================================
    # COMBINED DASHBOARD STATISTICS
    # ======================================

    def combined_dashboard_stats():

        stats = get_dashboard_stats()
        windows_count = get_windows_event_count()

        stats["total_events"] += windows_count
        stats["windows_events"] = windows_count

        return stats

    # ======================================
    # THREAT DATA ENRICHMENT
    # ======================================

    def get_enriched_threats():

        threats = get_all_threats()
        ip_data = get_ip_analysis()

        reputation_lookup = {
            item["source_ip"]: item
            for item in ip_data
        }

        enriched_threats = []

        for threat in threats:

            threat_data = dict(threat)

            reputation = reputation_lookup.get(
                threat_data["source_ip"],
                {}
            )

            threat_data["risk_score"] = reputation.get(
                "reputation_score", 0
            )

            threat_data["risk_level"] = reputation.get(
                "reputation_level", "UNKNOWN"
            )

            threat_data["risk_reason"] = reputation.get(
                "reputation_reason",
                "No reputation data available"
            )

            enriched_threats.append(threat_data)

        return enriched_threats

    # ======================================
    # DASHBOARD
    # ======================================

    @app.route("/", methods=["GET"])
    def dashboard():

        stats = combined_dashboard_stats()
        alerts = get_recent_alerts(limit=10)

        return render_template(
            "index.html",
            stats=stats,
            alerts=alerts
        )

    # ======================================
    # REAL-TIME DASHBOARD API
    # ======================================

    @app.route("/api/dashboard-data", methods=["GET"])
    def dashboard_data():

        return jsonify({
            "stats": combined_dashboard_stats(),
            "alerts": get_recent_alerts(limit=10),
            "events": get_combined_recent_events(limit=200)
        })

    # ======================================
    # SECURITY EVENTS
    # ======================================

    @app.route("/events", methods=["GET"])
    def security_events():

        events = get_combined_recent_events(limit=200)

        return render_template(
            "events.html",
            events=events
        )

    # ======================================
    # THREAT DETECTION
    # ======================================

    @app.route("/threats", methods=["GET"])
    def threat_detection():

        threats = get_enriched_threats()
        stats = get_threat_stats()

        return render_template(
            "threats.html",
            threats=threats,
            stats=stats
        )

    # ======================================
    # REAL-TIME THREAT DETECTION API
    # ======================================

    @app.route("/api/threats-data", methods=["GET"])
    def threats_data():

        return jsonify({
            "threats": get_enriched_threats(),
            "stats": get_threat_stats()
        })

    # ======================================
    # IP ANALYSIS
    # ======================================

    @app.route("/ip-analysis", methods=["GET"])
    def ip_analysis():

        ip_data = get_ip_analysis()

        return render_template(
            "ip_analysis.html",
            ip_data=ip_data
        )

    # ======================================
    # REPORTS
    # ======================================

    @app.route("/reports", methods=["GET"])
    def reports():

        stats = combined_dashboard_stats()
        threats = get_all_threats()
        threat_stats = get_threat_stats()
        ip_data = get_ip_analysis()
        events = get_combined_recent_events(limit=200)

        return render_template(
            "reports.html",
            stats=stats,
            threats=threats,
            threat_stats=threat_stats,
            ip_data=ip_data,
            events=events
        )

    # ======================================
    # CSV EXPORT
    # ======================================

    @app.route("/reports/export", methods=["GET"])
    def export_report():

        output = StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "Record Type",
            "Timestamp",
            "Source",
            "Record ID",
            "Windows Event ID",
            "Logon Type",
            "Source IP",
            "Username",
            "Event Type",
            "Severity",
            "Details"
        ])

        events = get_combined_recent_events(limit=10000)

        for event in events:

            writer.writerow([
                "SECURITY EVENT",
                event["timestamp"],
                event.get("source", ""),
                event.get("record_id") or "",
                event.get("windows_event_id") or "",
                event.get("logon_type") or "",
                event.get("source_ip", ""),
                event.get("username", ""),
                event.get("event_type", ""),
                "",
                ""
            ])

        threats = get_all_threats()

        for threat in threats:

            writer.writerow([
                "SECURITY THREAT",
                threat["created_at"],
                "SENTINELX DETECTION",
                "",
                "",
                "",
                threat["source_ip"],
                "",
                threat["alert_type"],
                threat["severity"],
                threat["message"]
            ])

        csv_content = "\ufeff" + output.getvalue()

        return Response(
            csv_content,
            mimetype="text/csv",
            headers={
                "Content-Disposition":
                "attachment; filename=sentinelx_security_report.csv"
            }
        )

    return app
