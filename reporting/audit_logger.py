import os
import json
import pandas as pd
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(PROJECT_ROOT, "logs")
AUDIT_LOG_PATH = os.path.join(LOG_DIR, "system_audit.log")

def _ensure_log_dir():
    if not os.path.exists(LOG_DIR):
        os.makedirs(LOG_DIR, exist_ok=True)

def audit_log(event_type: str, details: dict):
    """Log a system event for auditing purposes.
    
    event_type: e.g., "MODEL_TRAINED", "THREAT_DETECTED", "SYSTEM_STARTUP"
    details: dictionary with event-specific info
    """
    _ensure_log_dir()
    
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "details": details
    }
    
    with open(AUDIT_LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")

def get_audit_history(event_filter: str = None):
    """Retrieve audit trail, optionally filtering by event type."""
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
    
    history = []
    with open(AUDIT_LOG_PATH, "r") as f:
        for line in f:
            try:
                entry = json.loads(line)
                if not event_filter or entry["event_type"] == event_filter:
                    history.append(entry)
            except:
                continue
    return history

if __name__ == "__main__":
    # Example usage
    _ensure_log_dir()
    audit_log("AUDIT_TEST", {"status": "success", "message": "Audit system initialized."})
    print(f"Audit entry written to {AUDIT_LOG_PATH}")
