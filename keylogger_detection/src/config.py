"""
Central configuration for the Keylogger Detection System.
Adjust thresholds and paths here rather than scattering magic numbers
through the codebase.
"""

import os

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, "models")
DATA_DIR = os.path.join(BASE_DIR, "data")
LOG_DIR = os.path.join(BASE_DIR, "logs")

MODEL_PATH = os.path.join(MODEL_DIR, "keylogger_detector.joblib")
SCALER_PATH = os.path.join(MODEL_DIR, "feature_scaler.joblib")
TRAINING_DATA_PATH = os.path.join(DATA_DIR, "synthetic_training_data.csv")
ALERT_DB_PATH = os.path.join(LOG_DIR, "alerts.db")
ALERT_LOG_PATH = os.path.join(LOG_DIR, "detection.log")

for _d in (MODEL_DIR, DATA_DIR, LOG_DIR):
    os.makedirs(_d, exist_ok=True)

# ---------------------------------------------------------------------------
# Monitoring
# ---------------------------------------------------------------------------
# How often (seconds) the monitoring loop samples process + keystroke state.
SAMPLE_INTERVAL_SECONDS = 5

# Size (in samples) of the sliding window used to compute keystroke/IO
# correlation features. 12 samples * 5s = 60s rolling window.
WINDOW_SIZE = 12

# Processes below this CPU% floor are skipped during feature extraction
# purely to reduce noise/overhead — a real keylogger's activity is small
# but not literally zero when actively logging.
MIN_CPU_PERCENT_FOR_SCAN = 0.0

# Paths commonly abused for persistence / covert drops. Used as a
# "suspicious location" binary feature, not a standalone verdict.
SUSPICIOUS_PATH_FRAGMENTS = [
    r"\appdata\local\temp",
    r"\appdata\roaming",
    r"\programdata",
    r"\users\public",
    r"\windows\temp",
]

# Registry Run keys checked for persistence (HKCU + HKLM, both views).
AUTOSTART_REGISTRY_KEYS = [
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
]

# ---------------------------------------------------------------------------
# Model / detection thresholds
# ---------------------------------------------------------------------------
# IsolationForest contamination estimate: expected proportion of
# "abnormal" processes in a typical baseline snapshot.
ISOLATION_FOREST_CONTAMINATION = 0.05

# Anomaly score below this (more negative = more abnormal) raises an alert.
ANOMALY_SCORE_ALERT_THRESHOLD = -0.05

# Supervised classifier probability above which a process is flagged
# "high confidence keylogger-like".
CLASSIFIER_PROB_ALERT_THRESHOLD = 0.75

# Number of consecutive suspicious samples required before an alert is
# raised for a given process — reduces one-off false positives.
CONSECUTIVE_HITS_TO_ALERT = 2

RANDOM_SEED = 42
