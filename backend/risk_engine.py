def calculate_risk_score(local_result, reputation):
    """
    Combine local analysis and AbuseIPDB intelligence
    into a final cybersecurity risk score.
    """

    score = 0
    reasons = []

    # -------------------------------------------------
    # 1. AbuseIPDB reputation - maximum 70 points
    # -------------------------------------------------
    if reputation.get("success"):
        abuse_score = reputation.get("abuse_confidence_score") or 0

        abuse_points = round(abuse_score * 0.70)
        score += abuse_points

        if abuse_score >= 80:
            reasons.append(
                f"Very high AbuseIPDB confidence score ({abuse_score}/100)."
            )
        elif abuse_score >= 50:
            reasons.append(
                f"High AbuseIPDB confidence score ({abuse_score}/100)."
            )
        elif abuse_score > 0:
            reasons.append(
                f"AbuseIPDB reports some suspicious activity ({abuse_score}/100)."
            )
        else:
            reasons.append(
                "AbuseIPDB reports no current abuse confidence."
            )

        # -------------------------------------------------
        # 2. Tor detection - maximum 15 points
        # -------------------------------------------------
        if reputation.get("is_tor"):
            score += 15
            reasons.append("IP address is associated with Tor.")

        # -------------------------------------------------
        # 3. Report volume - maximum 10 points
        # -------------------------------------------------
        total_reports = reputation.get("total_reports") or 0

        if total_reports >= 100:
            score += 10
            reasons.append(
                f"High number of abuse reports ({total_reports})."
            )
        elif total_reports >= 20:
            score += 5
            reasons.append(
                f"Multiple abuse reports found ({total_reports})."
            )
        elif total_reports > 0:
            score += 2
            reasons.append(
                f"Some abuse reports found ({total_reports})."
            )

    else:
        reasons.append(
            "AbuseIPDB intelligence was unavailable."
        )

    # -------------------------------------------------
    # 4. Local analysis - maximum 5 points
    # -------------------------------------------------
    local_score = local_result.get("risk_score", 0) or 0

    local_points = round(local_score * 0.05)
    score += local_points

    if local_score > 0:
        reasons.append(
            f"Local analyzer assigned a risk score of {local_score}/100."
        )

    # -------------------------------------------------
    # Keep score between 0 and 100
    # -------------------------------------------------
    score = min(max(score, 0), 100)

    # -------------------------------------------------
    # Severity
    # -------------------------------------------------
    if score >= 80:
        severity = "Critical"
    elif score >= 60:
        severity = "High"
    elif score >= 30:
        severity = "Medium"
    else:
        severity = "Low"

    # -------------------------------------------------
    # Classification
    # -------------------------------------------------
    if score >= 60:
        classification = "SUSPICIOUS"
    else:
        classification = "LOW_RISK"

    # -------------------------------------------------
    # Confidence
    # -------------------------------------------------
    if reputation.get("success"):
        confidence = 90
    else:
        confidence = 60

    return {
        "risk_score": score,
        "severity": severity,
        "classification": classification,
        "confidence": confidence,
        "reasons": reasons
    }