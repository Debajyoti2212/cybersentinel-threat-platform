import ipaddress
import os
from pathlib import Path

import httpx
from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parents[1]
load_dotenv(BASE_DIR / ".env")

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def check_ip_reputation(ip_address: str):
    """Check an IP address against AbuseIPDB."""

    if not ABUSEIPDB_API_KEY:
        return {
            "success": False,
            "error": "AbuseIPDB API key is not configured.",
        }

    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY,
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90,
    }

    try:
        response = httpx.get(
            ABUSEIPDB_URL,
            headers=headers,
            params=params,
            timeout=10,
        )
        response.raise_for_status()
        data = response.json()["data"]

        return {
            "success": True,
            "ip_address": data.get("ipAddress"),
            "is_public": data.get("isPublic"),
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "is_tor": data.get("isTor"),
            "last_reported_at": data.get("lastReportedAt"),
        }

    except httpx.HTTPStatusError as error:
        return {
            "success": False,
            "error": f"AbuseIPDB returned HTTP {error.response.status_code}",
        }
    except httpx.RequestError:
        return {
            "success": False,
            "error": "Could not connect to AbuseIPDB.",
        }
    except (KeyError, ValueError):
        return {
            "success": False,
            "error": "AbuseIPDB returned an unreadable response.",
        }


def check_ip_location(ip_address: str):
    """Get an approximate location for a public IP address."""

    try:
        parsed_ip = ipaddress.ip_address(ip_address)

        if not parsed_ip.is_global:
            return {
                "success": False,
                "error": "Location lookup requires a public IP address.",
            }

        response = httpx.get(
            f"https://ipwho.is/{parsed_ip.compressed}",
            timeout=8,
        )
        response.raise_for_status()
        data = response.json()

        if not data.get("success"):
            return {
                "success": False,
                "error": data.get("message", "Location lookup failed."),
            }

        latitude = float(data["latitude"])
        longitude = float(data["longitude"])

        if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
            return {
                "success": False,
                "error": "The location service returned invalid coordinates.",
            }

        return {
            "success": True,
            "source": "ipwho.is",
            "latitude": latitude,
            "longitude": longitude,
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country"),
        }

    except ValueError:
        return {
            "success": False,
            "error": "Invalid IP address or coordinates.",
        }
    except httpx.HTTPStatusError as error:
        return {
            "success": False,
            "error": f"Location service returned HTTP {error.response.status_code}",
        }
    except httpx.RequestError:
        return {
            "success": False,
            "error": "Could not connect to the location service.",
        }