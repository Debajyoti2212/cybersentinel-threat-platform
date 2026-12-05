import json
from datetime import datetime

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from analyzer import analyze_ip
from database import Base, SessionLocal, engine, migrate_threat_table
from elasticsearch_client import index_threat
from ml_model import predict_threat, training_data
from models import Threat
from risk_engine import calculate_risk_score
from threat_intelligence import check_ip_location, check_ip_reputation


# Create a new table if needed, then add any new columns to an existing table.
Base.metadata.create_all(bind=engine)
migrate_threat_table()


app = FastAPI(
    title="Cyber Threat Intelligence Platform",
    description="CyberSentinel IP threat intelligence and risk assessment API",
    version="1.1.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class ThreatCreate(BaseModel):
    indicator: str
    indicator_type: str
    threat_type: str | None = None
    risk_score: float = 0
    severity: str = "Low"
    source: str | None = None


class IPAnalyzeRequest(BaseModel):
    indicator: str = Field(min_length=1, max_length=64)


class ThreatCaseUpdate(BaseModel):
    analyst_notes: str | None = Field(default=None, max_length=5000)
    tags: list[str] | None = Field(default=None, max_length=12)


def to_optional_float(value):
    """Convert a returned coordinate to a number, or leave it empty."""
    if value is None:
        return None

    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def build_risk_breakdown(local_result, reputation):
    """Explain the factors used by the existing risk engine."""
    provider_available = bool(reputation.get("success"))

    abuse_score = reputation.get("abuse_confidence_score") or 0
    total_reports = reputation.get("total_reports") or 0
    local_score = local_result.get("risk_score") or 0

    if provider_available:
        abuse_points = round(abuse_score * 0.70)

        if total_reports >= 100:
            report_points = 10
        elif total_reports >= 20:
            report_points = 5
        elif total_reports > 0:
            report_points = 2
        else:
            report_points = 0

        tor_points = 15 if reputation.get("is_tor") else 0
    else:
        abuse_points = None
        report_points = None
        tor_points = None

    local_points = round(local_score * 0.05)

    return [
        {
            "key": "abuse_confidence",
            "label": "AbuseIPDB confidence",
            "points": abuse_points,
            "maximum": 70,
            "available": provider_available,
            "detail": (
                f"Source score: {abuse_score}/100"
                if provider_available
                else "Provider evidence is unavailable."
            ),
        },
        {
            "key": "report_volume",
            "label": "Abuse report volume",
            "points": report_points,
            "maximum": 10,
            "available": provider_available,
            "detail": (
                f"{total_reports} reports in the provider response."
                if provider_available
                else "Provider evidence is unavailable."
            ),
        },
        {
            "key": "tor_status",
            "label": "Tor status",
            "points": tor_points,
            "maximum": 15,
            "available": provider_available,
            "detail": (
                "The provider identifies this address as Tor."
                if provider_available and reputation.get("is_tor")
                else (
                    "The provider does not identify this address as Tor."
                    if provider_available
                    else "Provider evidence is unavailable."
                )
            ),
        },
        {
            "key": "local_analysis",
            "label": "Local IP analysis",
            "points": local_points,
            "maximum": 5,
            "available": True,
            "detail": f"Local analysis score: {local_score}/100",
        },
    ]


@app.get("/")
def home():
    return {
        "message": "CyberSentinel is running.",
        "status": "online",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "database": "connected",
    }


@app.post("/analyze")
def analyze_indicator(
    request: IPAnalyzeRequest,
    db: Session = Depends(get_db),
):
    indicator = request.indicator.strip()

    local_result = analyze_ip(indicator)

    if local_result["classification"] == "INVALID":
        return local_result

    # Retrieve AbuseIPDB reputation.
    reputation = check_ip_reputation(indicator)

    # Retrieve approximate location separately.
    location = check_ip_location(indicator)
    reputation["geolocation"] = location

    if location.get("success"):
        reputation["latitude"] = location["latitude"]
        reputation["longitude"] = location["longitude"]

    risk_result = calculate_risk_score(local_result, reputation)
    ml_result = predict_threat(reputation, local_result)

    checked_at = datetime.utcnow()
    risk_breakdown = build_risk_breakdown(local_result, reputation)

    local_evidence = {
        "local_analysis": local_result,
        "risk_breakdown": risk_breakdown,
    }

    new_threat = Threat(
        indicator=indicator,
        indicator_type="IP",
        threat_type="Automated Threat Intelligence",
        risk_score=risk_result["risk_score"],
        severity=risk_result["severity"],
        ml_prediction=ml_result["prediction"],
        ml_confidence=ml_result["confidence"],
        source="Local Analyzer + AbuseIPDB + ML",
        status="Analyzed",
        provider_checked_at=checked_at,
        provider_window_days=90 if reputation.get("success") else None,
        provider_evidence_json=json.dumps(reputation),
        local_evidence_json=json.dumps(local_evidence),
        latitude=to_optional_float(reputation.get("latitude")),
        longitude=to_optional_float(reputation.get("longitude")),
    )

    db.add(new_threat)
    db.commit()
    db.refresh(new_threat)

    elasticsearch_result = index_threat(
        {
            "threat_id": new_threat.id,
            "indicator": indicator,
            "indicator_type": "IP",
            "threat_type": "Automated Threat Intelligence",
            "risk_score": risk_result["risk_score"],
            "severity": risk_result["severity"],
            "classification": risk_result["classification"],
            "confidence": risk_result["confidence"],
            "ml_prediction": ml_result["prediction"],
            "ml_confidence": ml_result["confidence"],
            "source": "Local Analyzer + AbuseIPDB + ML",
            "status": "Analyzed",
        }
    )

    return {
        "indicator": indicator,
        "indicator_type": "IP",
        "classification": risk_result["classification"],
        "risk_score": risk_result["risk_score"],
        "severity": risk_result["severity"],
        "confidence": risk_result["confidence"],
        "reasons": risk_result["reasons"],
        "risk_breakdown": risk_breakdown,
        "local_analysis": local_result,
        "abuseipdb": reputation,
        "provider_checked_at": checked_at.isoformat(),
        "provider_window_days": 90 if reputation.get("success") else None,
        "machine_learning": ml_result,
        "threat_id": new_threat.id,
        "elasticsearch": elasticsearch_result,
    }


@app.get("/threats")
def get_threats(db: Session = Depends(get_db)):
    return (
        db.query(Threat)
        .order_by(Threat.created_at.desc())
        .all()
    )


@app.patch("/threats/{threat_id}/case")
def update_threat_case(
    threat_id: int,
    request: ThreatCaseUpdate,
    db: Session = Depends(get_db),
):
    threat = db.query(Threat).filter(Threat.id == threat_id).first()

    if threat is None:
        raise HTTPException(
            status_code=404,
            detail="Threat record not found.",
        )

    if request.analyst_notes is not None:
        threat.analyst_notes = request.analyst_notes.strip()

    if request.tags is not None:
        cleaned_tags = []
        seen_tags = set()

        for tag in request.tags:
            cleaned_tag = " ".join(tag.split())[:32]

            if cleaned_tag and cleaned_tag.casefold() not in seen_tags:
                cleaned_tags.append(cleaned_tag)
                seen_tags.add(cleaned_tag.casefold())

        threat.tags_json = json.dumps(cleaned_tags[:12])

    db.commit()
    db.refresh(threat)

    return {
        "id": threat.id,
        "analyst_notes": threat.analyst_notes,
        "tags": json.loads(threat.tags_json or "[]"),
    }


@app.get("/ml-metrics")
def get_ml_metrics():
    features = training_data[
        [
            "abuse_score",
            "total_reports",
            "is_tor",
            "local_risk",
        ]
    ]

    target = training_data["severity"]

    x_train, x_test, y_train, y_test = train_test_split(
        features,
        target,
        test_size=0.20,
        random_state=42,
        stratify=target,
    )

    evaluation_model = RandomForestClassifier(
        n_estimators=150,
        max_depth=10,
        min_samples_leaf=3,
        random_state=42,
    )

    evaluation_model.fit(x_train, y_train)
    predictions = evaluation_model.predict(x_test)

    class_labels = ["Low", "Medium", "High", "Critical"]

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=class_labels,
    )

    return {
        "total_samples": len(training_data),
        "training_samples": len(x_train),
        "testing_samples": len(x_test),
        "accuracy": round(accuracy_score(y_test, predictions) * 100, 2),
        "precision": round(
            precision_score(
                y_test,
                predictions,
                average="weighted",
                zero_division=0,
            ) * 100,
            2,
        ),
        "recall": round(
            recall_score(
                y_test,
                predictions,
                average="weighted",
                zero_division=0,
            ) * 100,
            2,
        ),
        "f1_score": round(
            f1_score(
                y_test,
                predictions,
                average="weighted",
                zero_division=0,
            ) * 100,
            2,
        ),
        "confusion_matrix": matrix.tolist(),
        "class_labels": class_labels,
    }


@app.get("/analytics")
def get_analytics(db: Session = Depends(get_db)):
    threats = db.query(Threat).all()

    severity_distribution = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0,
    }

    ml_predictions = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0,
    }

    risk_scores = []

    for threat in threats:
        if threat.severity in severity_distribution:
            severity_distribution[threat.severity] += 1

        if threat.ml_prediction in ml_predictions:
            ml_predictions[threat.ml_prediction] += 1

        risk_scores.append(threat.risk_score or 0)

    if risk_scores:
        average_risk = round(sum(risk_scores) / len(risk_scores), 2)
        maximum_risk = max(risk_scores)
        minimum_risk = min(risk_scores)
    else:
        average_risk = 0
        maximum_risk = 0
        minimum_risk = 0

    high_risk_count = (
        severity_distribution["High"]
        + severity_distribution["Critical"]
    )

    return {
        "total_analyses": len(threats),
        "severity_distribution": severity_distribution,
        "high_risk_count": high_risk_count,
        "average_risk_score": average_risk,
        "maximum_risk_score": maximum_risk,
        "minimum_risk_score": minimum_risk,
        "ml_predictions": ml_predictions,
    }