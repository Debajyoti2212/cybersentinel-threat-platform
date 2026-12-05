from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from ml_model import training_data


# ============================================================
# CYBERSENTINEL ML MODEL EVALUATION
# ============================================================

# Features
X = training_data[
    [
        "abuse_score",
        "total_reports",
        "is_tor",
        "local_risk"
    ]
]

# Target
y = training_data["severity"]


# ============================================================
# TRAIN / TEST SPLIT
# ============================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# ============================================================
# TRAIN A SEPARATE EVALUATION MODEL
# ============================================================

evaluation_model = RandomForestClassifier(
    n_estimators=150,
    max_depth=10,
    random_state=42
)

evaluation_model.fit(
    X_train,
    y_train
)


# ============================================================
# MAKE PREDICTIONS
# ============================================================

predictions = evaluation_model.predict(X_test)


# ============================================================
# CALCULATE METRICS
# ============================================================

accuracy = accuracy_score(
    y_test,
    predictions
)

precision = precision_score(
    y_test,
    predictions,
    average="weighted",
    zero_division=0
)

recall = recall_score(
    y_test,
    predictions,
    average="weighted",
    zero_division=0
)

f1 = f1_score(
    y_test,
    predictions,
    average="weighted",
    zero_division=0
)


# ============================================================
# CONFUSION MATRIX
# ============================================================

class_labels = [
    "Low",
    "Medium",
    "High",
    "Critical"
]

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=class_labels
)


# ============================================================
# DISPLAY RESULTS
# ============================================================

print("=" * 55)
print("       CYBERSENTINEL ML MODEL EVALUATION")
print("=" * 55)

print(f"Total Samples    : {len(training_data)}")
print(f"Training Samples : {len(X_train)}")
print(f"Testing Samples  : {len(X_test)}")

print()
print(f"Accuracy         : {accuracy * 100:.2f}%")
print(f"Precision        : {precision * 100:.2f}%")
print(f"Recall           : {recall * 100:.2f}%")
print(f"F1 Score         : {f1 * 100:.2f}%")

print()
print("Confusion Matrix:")
print(matrix)

print()
print("Class Order:")
print("Low → Medium → High → Critical")

print()
print("Evaluation completed successfully.")