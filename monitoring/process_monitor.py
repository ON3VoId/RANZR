import time
import json
from pathlib import Path
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from monitoring.feature_extractor import FeatureExtractor
from monitoring.metrics_logger import write_latest_json
from datetime import datetime, timezone

def get_process_count() -> int:
    return len(psutil.pids())

def get_cpu_usage(interval: float = 1.0) -> float:
    return psutil.cpu_percent(interval=interval)

def get_memory_usage() -> float:
    return psutil.virtual_memory().percent   

# Resolved Watchdog imports (moved up)

# Resolve path relative to the project (RANZR) folder
PROJECT_ROOT = Path(__file__).resolve().parent.parent  # ...\RANZR
MONITOR_PATH = PROJECT_ROOT

class FileMonitorHandler(FileSystemEventHandler):
    def __init__(self, extractor):
        self.extractor = extractor
        # Essential exclusions to prevent infinite feedback loops and noise
        self.excluded_dirs = ["logs", "data", "reporting", "storage", ".git", "__pycache__", ".ipynb_checkpoints"]

    def is_excluded(self, path):
        parts = Path(path).parts
        return any(ex in parts for ex in self.excluded_dirs)

    def on_modified(self, event):
        if not event.is_directory and not self.is_excluded(event.src_path):
            print(f"[Event] Modified: {event.src_path}")
            self.extractor.increment_modifications(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            if not self.is_excluded(event.src_path):
                print(f"[Event] Moved (src): {event.src_path}")
                self.extractor.increment_renames()
            if not self.is_excluded(event.dest_path):
                print(f"[Event] Moved (dest): {event.dest_path}")
                self.extractor.increment_modifications(event.dest_path)

    def on_created(self, event):
        if not event.is_directory and not self.is_excluded(event.src_path):
            print(f"[Event] Created: {event.src_path}")
            self.extractor.increment_modifications(event.src_path)

def start_monitoring():
    # Ensure folder exists (PROJECT_ROOT usually does, but safety first)
    MONITOR_PATH.mkdir(parents=True, exist_ok=True)

    extractor = FeatureExtractor()
    event_handler = FileMonitorHandler(extractor)

    observer = Observer()
    observer.schedule(event_handler, str(MONITOR_PATH), recursive=True)
    observer.start()

    try:
        metrics_log_path = PROJECT_ROOT / "logs" / "system_metrics.json"
        metrics_log_path.parent.mkdir(parents=True, exist_ok=True)
        
        print(f"[Monitor] Starting live capture. Watch path: {MONITOR_PATH}")
        print(f"[Monitor] Log output: {metrics_log_path}")
        
        while True:
            try:
                extractor.update_system_metrics()
                features = extractor.generate_feature_snapshot()
                
                # Enrich snapshot with timestamp
                features["ts_iso_utc"] = datetime.now(timezone.utc).isoformat()
                
                # Write for the live pipeline to read
                write_latest_json(metrics_log_path, features)
                
                # Print to stdout for debug
                print(f"[Monitor] Snapshot: {features}")
            except Exception as e:
                print(f"[Monitor Error] {e}")
            time.sleep(1) # Faster heartbeat for real-time response
    except KeyboardInterrupt:
        observer.stop()

    observer.join()

if __name__ == "__main__":
    start_monitoring()