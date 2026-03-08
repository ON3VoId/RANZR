import os
import pandas as pd
import numpy as np
import joblib
import json
from datetime import datetime, timezone
from reporting.audit_logger import audit_log
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report

# Directory to store the trained model
MODEL_DIR = os.path.join(os.path.dirname(__file__), "data")
MODEL_PATH = os.path.join(MODEL_DIR, "supervised_model.pkl")
METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")

def _ensure_model_dir():
    """Create the model directory if it does not exist."""
    if not os.path.isdir(MODEL_DIR):
        os.makedirs(MODEL_DIR, exist_ok=True)

def train_supervised_model(csv_path: str) -> float:
    """Train a RandomForest classifier on the provided CSV.

    The CSV must contain the feature columns:
        - file_modification_rate
        - rename_count
        - cpu_usage_percent
    and a binary label column named ``is_ransomware`` (1 = ransomware).

    Returns the accuracy on a held‑out validation split.
    """
    df = pd.read_csv(csv_path)
    X = df[["file_modification_rate", "rename_count", "cpu_usage_percent"]].values
    y = df["is_ransomware"].values

    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)
    preds = clf.predict(X_val)
    acc = accuracy_score(y_val, preds)

    _ensure_model_dir()
    joblib.dump(clf, MODEL_PATH)

    # --- Model Versioning & Metadata ---
    metadata = {
        "model_version": "1.0.0",
        "training_timestamp": datetime.now(timezone.utc).isoformat(),
        "dataset_source": os.path.abspath(csv_path),
        "dataset_size": len(df),
        "validation_accuracy": float(acc),
        "features": ["file_modification_rate", "rename_count", "cpu_usage_percent"],
        "parameters": clf.get_params()
    }
    
    with open(METADATA_PATH, "w") as f:
        json.dump(metadata, f, indent=4)
        
    print(f" -> Model metadata saved to {METADATA_PATH}")
    
    # Audit training event
    audit_log("MODEL_TRAINED", {
        "model_type": "RandomForestClassifier",
        "dataset": os.path.basename(csv_path),
        "accuracy": float(acc)
    })
    
    return acc

def supervised_predict_proba(feature_input: any, model=None) -> float:
    """Return the probability that the given input belongs to ransomware.

    ``feature_input`` can be either:
    * a ``dict`` with keys matching the training feature names, or
    * a ``numpy.ndarray`` (or list) containing the feature values in the same order
      as used during training.
    """
    # Load model if not provided
    if model is None:
        if not os.path.exists(MODEL_PATH):
            raise RuntimeError("Supervised model not found. Run train_supervised_model first.")
        clf = joblib.load(MODEL_PATH)
    else:
        clf = model
    # Normalize input to ordered list
    if isinstance(feature_input, dict):
        ordered = [
            feature_input.get("file_modification_rate", 0),
            feature_input.get("rename_count", 0),
            feature_input.get("cpu_usage_percent", 0),
        ]
    else:
        # Assume array‑like
        ordered = list(feature_input)
        # If longer than 3, truncate; if shorter, pad with zeros
        if len(ordered) > 3:
            ordered = ordered[:3]
        elif len(ordered) < 3:
            ordered = ordered + [0] * (3 - len(ordered))
    prob = clf.predict_proba([ordered])[0][1]
    return float(prob)

def get_model_metadata():
    """Return the metadata for the currently loaded supervised model."""
    if os.path.exists(METADATA_PATH):
        with open(METADATA_PATH, "r") as f:
            return json.load(f)
    return {"error": "Metadata not found."}


def load_supervised_model():
    """Load and return the trained supervised model from disk.

    Returns:
        RandomForestClassifier: The trained model.
    """
    if not os.path.exists(MODEL_PATH):
        raise RuntimeError("Supervised model not found. Run train_supervised_model first.")
    return joblib.load(MODEL_PATH)
