"""
detector.py
-----------
Orchestrates the live monitoring loop:

  1. Sample all running processes (process_monitor).
  2. Build feature vectors with keystroke/IO correlation (feature_extractor).
  3. Score each process with the trained IsolationForest + RandomForest.
  4. Raise an alert (log + SQLite) once a process is flagged on
     CONSECUTIVE_HITS_TO_ALERT consecutive samples, to cut down on
     one-off false positives from normal bursty I/O.

Run:  python -m src.detector
"""

import logging
import time
from collections import defaultdict

import joblib
import numpy as np

from . import config
from .database import AlertDatabase
from .feature_extractor import FeatureExtractor, FEATURE_NAMES
from .keystroke_monitor import KeystrokeMonitor
from .process_monitor import ProcessMonitor

logging.basicConfig(
    filename=config.ALERT_LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
console = logging.StreamHandler()
console.setLevel(logging.INFO)
logging.getLogger().addHandler(console)
log = logging.getLogger("detector")


class KeyloggerDetector:
    def __init__(self):
        bundle = joblib.load(config.MODEL_PATH)
        self.isolation_forest = bundle["isolation_forest"]
        self.classifier = bundle["classifier"]
        self.scaler = joblib.load(config.SCALER_PATH)

        self.keystroke_monitor = KeystrokeMonitor()
        self.process_monitor = ProcessMonitor()
        self.feature_extractor = FeatureExtractor(self.keystroke_monitor)
        self.db = AlertDatabase()

        self._consecutive_hits = defaultdict(int)
        self._already_alerted = set()

    def start(self):
        self.keystroke_monitor.start()
        log.info("Keylogger Detection System started. Monitoring every %ss.",
                  config.SAMPLE_INTERVAL_SECONDS)

    def stop(self):
        self.keystroke_monitor.stop()
        self.db.close()
        log.info("Detector stopped.")

    def _score(self, vector: np.ndarray):
        X = self.scaler.transform(vector.reshape(1, -1))
        anomaly_score = float(self.isolation_forest.decision_function(X)[0])
        proba = float(self.classifier.predict_proba(X)[0, 1])
        return anomaly_score, proba

    def _evaluate(self, item):
        anomaly_score, proba = self._score(item["vector"])
        is_suspicious = (
            anomaly_score < config.ANOMALY_SCORE_ALERT_THRESHOLD
            or proba >= config.CLASSIFIER_PROB_ALERT_THRESHOLD
        )

        pid = item["pid"]
        if is_suspicious:
            self._consecutive_hits[pid] += 1
        else:
            self._consecutive_hits[pid] = 0
            self._already_alerted.discard(pid)

        if (self._consecutive_hits[pid] >= config.CONSECUTIVE_HITS_TO_ALERT
                and pid not in self._already_alerted):
            reason = self._explain(item, anomaly_score, proba)
            log.warning(
                "ALERT pid=%s name=%s anomaly=%.4f proba=%.4f reason=%s",
                pid, item["name"], anomaly_score, proba, reason,
            )
            self.db.record_alert(
                pid, item["name"], item["exe"], anomaly_score, proba, reason
            )
            self._already_alerted.add(pid)

    @staticmethod
    def _explain(item, anomaly_score, proba):
        """Human-readable reason string built from the raw feature vector."""
        vec = dict(zip(FEATURE_NAMES, item["vector"]))
        reasons = []
        if vec["keystroke_io_correlation"] > 0.5:
            reasons.append("disk writes correlate with keystroke timing")
        if vec["has_visible_window"] < 0.5:
            reasons.append("no visible window")
        if vec["is_suspicious_path"] > 0.5:
            reasons.append("running from a commonly-abused path")
        if vec["is_autostart"] > 0.5:
            reasons.append("registered for autostart persistence")
        if vec["is_signed"] < 0.5:
            reasons.append("binary is not code-signed")
        if not reasons:
            reasons.append(f"anomaly_score={anomaly_score:.3f}, proba={proba:.3f}")
        return "; ".join(reasons)

    def run_forever(self):
        self.start()
        try:
            while True:
                samples = self.process_monitor.sample()
                items = self.feature_extractor.extract(samples)
                self.feature_extractor.prune({s["pid"] for s in samples})
                for item in items:
                    self._evaluate(item)
                time.sleep(config.SAMPLE_INTERVAL_SECONDS)
        except KeyboardInterrupt:
            log.info("Interrupted by user.")
        finally:
            self.stop()


if __name__ == "__main__":
    KeyloggerDetector().run_forever()
