
import json
import os
import urllib.error
import urllib.request
import ipaddress


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/"


def check_ip_threat_intelligence(ip):
    """
    Check a public IP address using VirusTotal API.
    Requires VIRUSTOTAL_API_KEY environment variable.
    """

    try:
        address = ipaddress.ip_address(ip.strip())

    except ValueError:
        return {
            "ip": ip,
            "status": "INVALID",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "threat_score": 0,
            "message": "Invalid IP address"
        }

    if not address.is_global:
        return {
            "ip": str(address),
            "status": "SKIPPED",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "threat_score": 0,
            "message": "Not a globally routable public IP"
        }

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        return {
            "ip": str(address),
            "status": "API_KEY_MISSING",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "threat_score": 0,
            "message": "Configure VIRUSTOTAL_API_KEY"
        }

    request = urllib.request.Request(
        VIRUSTOTAL_API_URL + str(address),
        headers={
            "x-apikey": api_key,
            "Accept": "application/json"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))

        stats = data.get("data", {}).get(
            "attributes", {}
        ).get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)

        threat_score = min(
            100,
            malicious * 10 + suspicious * 5
        )

        return {
            "ip": str(address),
            "status": "SUCCESS",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "threat_score": threat_score,
            "message": "VirusTotal analysis retrieved successfully"
        }

    except urllib.error.HTTPError as error:

        if error.code == 429:
            message = "API rate limit reached"
            status = "RATE_LIMITED"

        elif error.code == 401:
            message = "Invalid API key"
            status = "AUTH_ERROR"

        else:
            message = f"VirusTotal HTTP error: {error.code}"
            status = "API_ERROR"

        return {
            "ip": str(address),
            "status": status,
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "threat_score": 0,
            "message": message
        }

    except (urllib.error.URLError, TimeoutError):
        return {
            "ip": str(address),
            "status": "CONNECTION_ERROR",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "threat_score": 0,
            "message": "Unable to connect to VirusTotal"
        }

    except (ValueError, KeyError, TypeError):
        return {
            "ip": str(address),
            "status": "DATA_ERROR",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "threat_score": 0,
            "message": "Unexpected VirusTotal response"
        }
