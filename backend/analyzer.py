import ipaddress


def analyze_ip(ip: str):
    """
    Analyze an IP address and return a basic threat assessment.
    This is our first local analysis engine.
    """

    # Check whether the input is a valid IP address
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return {
            "indicator": ip,
            "indicator_type": "IP",
            "classification": "INVALID",
            "risk_score": 0,
            "severity": "Unknown",
            "confidence": 100,
            "reasons": [
                "The provided value is not a valid IP address."
            ]
        }

    risk_score = 0
    reasons = []

    # Private IP addresses
    if ip_obj.is_private:
        reasons.append("Private IP address detected.")
    else:
        reasons.append("Public IP address detected.")

    # Loopback address
    if ip_obj.is_loopback:
        risk_score += 10
        reasons.append("Loopback address detected.")

    # Reserved address
    if ip_obj.is_reserved:
        risk_score += 10
        reasons.append("Reserved IP address detected.")

    # Documentation/example addresses
    if ip_obj.is_unspecified:
        risk_score += 5
        reasons.append("Unspecified IP address detected.")

    # Keep score within 0–100
    risk_score = min(risk_score, 100)

    # Determine severity
    if risk_score >= 80:
        severity = "Critical"
    elif risk_score >= 60:
        severity = "High"
    elif risk_score >= 30:
        severity = "Medium"
    else:
        severity = "Low"

    # Basic classification
    if risk_score >= 60:
        classification = "SUSPICIOUS"
    else:
        classification = "LOW_RISK"

    return {
        "indicator": ip,
        "indicator_type": "IP",
        "classification": classification,
        "risk_score": risk_score,
        "severity": severity,
        "confidence": 85,
        "reasons": reasons
    }