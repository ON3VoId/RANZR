from threading import Lock
import psutil
from detection.entropy_analysis import normalized_entropy


class FeatureExtractor:
    def __init__(self):
        self._lock = Lock()
        self.file_modifications = 0
        self.renames = 0
        self.cpu_usage = 0.0
        self.memory_usage = 0.0
        self.last_modified_file_path = None
        self.last_file_entropy = 0.0

        # warm-up for cpu_percent. Using a small interval ensures we don't get 0.0 on the first read.
        psutil.cpu_percent(interval=0.1)

    def increment_modifications(self, file_path=None):
        with self._lock:
            self.file_modifications += 1
            if file_path:
                self.last_modified_file_path = file_path
                try:
                    self.last_file_entropy = normalized_entropy(file_path)
                except Exception as e:
                    pass

    def increment_renames(self):
        with self._lock:
            self.renames += 1

    def update_system_metrics(self):
        self.cpu_usage = psutil.cpu_percent(interval=None)
        self.memory_usage = psutil.virtual_memory().percent

    def generate_feature_snapshot(self):
        with self._lock:
            snapshot = {
                "file_modification_rate": self.file_modifications,
                "rename_count": self.renames,
                "cpu_usage_percent": self.cpu_usage,
                "memory_usage_percent": self.memory_usage,
                "entropy": self.last_file_entropy,
                "last_file": str(self.last_modified_file_path) if self.last_modified_file_path else None,
            }

            # window reset
            self.file_modifications = 0
            self.renames = 0
            self.last_file_entropy = 0.0
            self.last_modified_file_path = None

        return snapshot