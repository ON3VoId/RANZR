# detection/threat_score.py
"""Threat score calculation utilities for RANZR.

Combines anomaly score, entropy score, CPU usage, file activity rate, and process spike
into a weighted threat score (0‑100).
"""

from typing import Dict

# Default weights (can be overridden via config)
DEFAULT_WEIGHTS = {
    "anomaly": 0.35,
    "supervised": 0.35,
    "entropy": 0.30,
}

def compute_threat_score(scores: Dict[str, float], weights: Dict[str, float] = None) -> float:
    """Calculate the overall threat score using dynamic weighting.

    Parameters
    ----------
    scores: dict
        Mapping with keys ``anomaly``, ``supervised``, ``entropy``.
        Each value should be in the 0‑1 range (probability or normalized metric).
    weights: dict, optional
        Custom weighting factors that sum to 1.0. If omitted, ``DEFAULT_WEIGHTS`` are used.

    Returns
    -------
    float
        Threat score scaled to 0‑100.
    """
    if weights is None:
        w = DEFAULT_WEIGHTS.copy()
    else:
        # Filter weights to only include our core 3
        w = {k: weights[k] for k in DEFAULT_WEIGHTS.keys() if k in weights}
        # Re-normalize if needed
        total_w = sum(w.values())
        if total_w > 0:
            w = {k: v / total_w for k, v in w.items()}
        else:
            w = DEFAULT_WEIGHTS.copy()
        
    required = set(DEFAULT_WEIGHTS.keys())
    missing = required - scores.keys()
    if missing:
        raise ValueError(f"Missing score components: {missing}")
        
    # --- Dynamic Weighting Logic ---
    # Ransomware drastically spikes file entropy. 
    # If entropy suggests high likeliness of encryption, adjust weights dynamically.
    if scores.get("entropy", 0.0) >= 0.82:
        # Increase the significance of entropy
        w["entropy"] = min(w["entropy"] + 0.20, 0.60)
        
        # Normalize weights so they sum to 1.0 again
        total_weight = sum(w.values())
        for k in w:
            w[k] /= total_weight
            
    # Weighted sum
    weighted_sum = sum(scores[key] * w.get(key, 0) for key in required)
    # Scale to 0‑100
    return round(weighted_sum * 100, 2)

def severity_level(threat_score: float, thresholds: Dict[str, float] = None) -> str:
    """Return textual severity based on the threat score.
    Uses thresholds from config if available, else defaults.
    """
    if thresholds is None:
        thresholds = {
            "safe_max": 40,
            "suspicious_max": 70,
            "high_risk_max": 85,
        }
        
    if threat_score < thresholds.get("safe_max", 40):
        return "Safe"
    if threat_score < thresholds.get("suspicious_max", 70):
        return "Suspicious"
    if threat_score < thresholds.get("high_risk_max", 85):
        return "High Risk"
    return "Critical"
