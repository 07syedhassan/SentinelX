
import ipaddress


def analyze_ip_reputation(
    ip,
    failed_logins=0,
    successful_logins=0,
    total_events=0,
    has_alert=False
):
    """
    Assess IP reputation using address classification
    and locally observed login behaviour.

    This is a heuristic risk assessment, not proof
    that an IP address is malicious.
    """

    try:
        address = ipaddress.ip_address(ip.strip())

    except (ValueError, AttributeError):
        return {
            "ip": str(ip),
            "valid": False,
            "risk_level": "UNKNOWN",
            "risk_score": 0,
            "reason": "Invalid IP address"
        }

    risk_score = 0
    reasons = []

    # IP address classification
    if address.is_private:
        reasons.append("Private network address")

    elif address.is_global:
        reasons.append("Public IP address")

    elif address.is_loopback:
        reasons.append("Loopback address")

    else:
        reasons.append("Non-global IP address")

    # Failed login behaviour
    if failed_logins >= 5:
        risk_score += 50
        reasons.append("High number of failed logins")

    elif failed_logins >= 3:
        risk_score += 30
        reasons.append("Multiple failed login attempts")

    elif failed_logins >= 1:
        risk_score += 10
        reasons.append("Failed login activity")

    # Repeated activity
    if total_events >= 10:
        risk_score += 10
        reasons.append("High event volume")

    # Failed and successful logins from same IP
    if failed_logins > 0 and successful_logins > 0:
        risk_score += 10
        reasons.append("Mixed authentication activity")

    # Existing security alert
    if has_alert:
        risk_score += 20
        reasons.append("Existing security alert")

    risk_score = min(risk_score, 100)

    # Risk classification
    if risk_score >= 70:
        risk_level = "HIGH"

    elif risk_score >= 40:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    return {
        "ip": str(address),
        "valid": True,
        "version": address.version,
        "is_private": address.is_private,
        "is_global": address.is_global,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "reason": ", ".join(reasons)
    }


if __name__ == "__main__":

    test_cases = [
        {
            "ip": "192.168.1.88",
            "failed_logins": 5,
            "successful_logins": 0,
            "total_events": 5,
            "has_alert": True
        },
        {
            "ip": "192.168.1.40",
            "failed_logins": 2,
            "successful_logins": 0,
            "total_events": 2,
            "has_alert": False
        },
        {
            "ip": "8.8.8.8",
            "failed_logins": 0,
            "successful_logins": 1,
            "total_events": 1,
            "has_alert": False
        }
    ]

    for test in test_cases:

        result = analyze_ip_reputation(**test)

        print("\nIP REPUTATION REPORT")
        print("--------------------")
        print("IP:", result["ip"])
        print("Risk Level:", result["risk_level"])
        print("Risk Score:", result["risk_score"])
        print("Reason:", result["reason"])
