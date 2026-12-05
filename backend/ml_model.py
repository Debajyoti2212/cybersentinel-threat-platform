import pandas as pd
import numpy as np

from sklearn.ensemble import RandomForestClassifier


# ============================================================
# CYBERSENTINEL MACHINE LEARNING MODEL
# ============================================================
#
# Prototype CTI training data.
# The data intentionally contains overlapping threat patterns
# to simulate the uncertainty found in real-world data.
#
# Features:
# - abuse_score
# - total_reports
# - is_tor
# - local_risk
#
# Target:
# - Low
# - Medium
# - High
# - Critical
# ============================================================


np.random.seed(42)


def generate_training_data(samples_per_class=300):

    data = []

    # --------------------------------------------------------
    # LOW RISK
    # --------------------------------------------------------

    for _ in range(samples_per_class):

        abuse_score = np.clip(
            np.random.normal(15, 12),
            0,
            100
        )

        total_reports = np.clip(
            np.random.normal(8, 8),
            0,
            200
        )

        is_tor = np.random.choice(
            [0, 1],
            p=[0.96, 0.04]
        )

        local_risk = np.clip(
            np.random.normal(15, 12),
            0,
            100
        )

        data.append([
            round(abuse_score),
            round(total_reports),
            is_tor,
            round(local_risk),
            "Low"
        ])


    # --------------------------------------------------------
    # MEDIUM RISK
    # --------------------------------------------------------

    for _ in range(samples_per_class):

        abuse_score = np.clip(
            np.random.normal(38, 16),
            0,
            100
        )

        total_reports = np.clip(
            np.random.normal(25, 18),
            0,
            200
        )

        is_tor = np.random.choice(
            [0, 1],
            p=[0.88, 0.12]
        )

        local_risk = np.clip(
            np.random.normal(35, 15),
            0,
            100
        )

        data.append([
            round(abuse_score),
            round(total_reports),
            is_tor,
            round(local_risk),
            "Medium"
        ])


    # --------------------------------------------------------
    # HIGH RISK
    # --------------------------------------------------------

    for _ in range(samples_per_class):

        abuse_score = np.clip(
            np.random.normal(62, 16),
            0,
            100
        )

        total_reports = np.clip(
            np.random.normal(55, 30),
            0,
            200
        )

        is_tor = np.random.choice(
            [0, 1],
            p=[0.70, 0.30]
        )

        local_risk = np.clip(
            np.random.normal(58, 16),
            0,
            100
        )

        data.append([
            round(abuse_score),
            round(total_reports),
            is_tor,
            round(local_risk),
            "High"
        ])


    # --------------------------------------------------------
    # CRITICAL RISK
    # --------------------------------------------------------

    for _ in range(samples_per_class):

        abuse_score = np.clip(
            np.random.normal(80, 14),
            0,
            100
        )

        total_reports = np.clip(
            np.random.normal(90, 45),
            0,
            200
        )

        is_tor = np.random.choice(
            [0, 1],
            p=[0.45, 0.55]
        )

        local_risk = np.clip(
            np.random.normal(75, 15),
            0,
            100
        )

        data.append([
            round(abuse_score),
            round(total_reports),
            is_tor,
            round(local_risk),
            "Critical"
        ])


    return pd.DataFrame(
        data,
        columns=[
            "abuse_score",
            "total_reports",
            "is_tor",
            "local_risk",
            "severity"
        ]
    )


# ============================================================
# GENERATE TRAINING DATA
# ============================================================

training_data = generate_training_data()


# ============================================================
# MODEL FEATURES
# ============================================================

X = training_data[
    [
        "abuse_score",
        "total_reports",
        "is_tor",
        "local_risk"
    ]
]

y = training_data["severity"]


# ============================================================
# RANDOM FOREST
# ============================================================

model = RandomForestClassifier(
    n_estimators=150,
    max_depth=10,
    min_samples_leaf=3,
    random_state=42
)

model.fit(X, y)


# ============================================================
# THREAT PREDICTION
# ============================================================

def predict_threat(reputation, local_result):
    """
    Predict threat severity using the Random Forest model.
    """

    abuse_score = reputation.get(
        "abuse_confidence_score"
    ) or 0

    total_reports = reputation.get(
        "total_reports"
    ) or 0

    is_tor = 1 if reputation.get("is_tor") else 0

    local_risk = local_result.get(
        "risk_score"
    ) or 0


    features = pd.DataFrame(
        [[
            abuse_score,
            total_reports,
            is_tor,
            local_risk
        ]],
        columns=[
            "abuse_score",
            "total_reports",
            "is_tor",
            "local_risk"
        ]
    )


    prediction = model.predict(features)[0]

    probabilities = model.predict_proba(features)[0]

    confidence = round(
        max(probabilities) * 100,
        2
    )


    return {
        "prediction": prediction,
        "confidence": confidence
    }