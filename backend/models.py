from datetime import datetime

from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from database import Base


class Threat(Base):
    __tablename__ = "threats"

    id = Column(Integer, primary_key=True, index=True)

    indicator = Column(String, index=True, nullable=False)
    indicator_type = Column(String, nullable=False)
    threat_type = Column(String, nullable=True)

    risk_score = Column(Float, default=0)
    severity = Column(String, default="Low")

    ml_prediction = Column(String, nullable=True)
    ml_confidence = Column(Float, nullable=True)

    source = Column(String, nullable=True)
    status = Column(String, default="Detected")
    created_at = Column(DateTime, default=datetime.utcnow)

    # Saves provider evidence for the evidence drawer and timeline.
    provider_checked_at = Column(DateTime, nullable=True)
    provider_window_days = Column(Integer, nullable=True)
    provider_evidence_json = Column(Text, nullable=True)
    local_evidence_json = Column(Text, nullable=True)

    # Saves analyst notes and tags with each threat record.
    analyst_notes = Column(Text, nullable=False, default="")
    tags_json = Column(Text, nullable=False, default="[]")

    # These stay empty unless a data source supplies coordinates.
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)