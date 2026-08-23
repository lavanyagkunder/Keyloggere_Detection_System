"""
train_model.py
---------------
Builds a synthetic training set that captures the *behavioral pattern*
of keylogger-like software (high keystroke/IO correlation, hidden
window, unsigned binary, autostart persistence, execution from a
suspicious path) versus ordinary desktop applications, then trains:

  1. An IsolationForest (unsupervised) for general anomaly scoring —
     useful because real-world "unknown" malware won't look exactly
     like the synthetic positive class.
  2. A RandomForestClassifier (supervised) trained on the labeled
     synthetic set for a calibrated "keylogger-like probability".

No real keystroke-capturing code is generated anywhere in this
project — the positive class below is purely numeric feature
statistics describing what such a process *would* look like from the
outside, which is all the detector ever observes.

Run:  python -m src.train_model
"""

import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, roc_auc_score

from . import config
from .feature_extractor import FEATURE_NAMES

rng = np.random.default_rng(config.RANDOM_SEED)


def _generate_normal_samples(n: int) -> np.ndarray:
    cpu = rng.gamma(shape=2.0, scale=3.0, size=n).clip(0, 100)
    mem = rng.gamma(shape=2.0, scale=1.5, size=n).clip(0, 100)
    threads = rng.poisson(lam=12, size=n).clip(1, 200)
    io_rate = rng.exponential(scale=2000, size=n)          # bytes/sec, bursty but not keystroke-locked
    net_conn = rng.poisson(lam=2, size=n)
    visible = rng.binomial(1, 0.85, size=n)                 # most legit apps have a window
    suspicious_path = rng.binomial(1, 0.05, size=n)
    autostart = rng.binomial(1, 0.20, size=n)                # some legit apps autostart
    signed = rng.binomial(1, 0.90, size=n)
    correlation = rng.normal(loc=0.05, scale=0.15, size=n).clip(-1, 1)  # near-zero correlation

    return np.column_stack([cpu, mem, threads, io_rate, net_conn,
                             visible, suspicious_path, autostart, signed,
                             correlation])


def _generate_keylogger_like_samples(n: int) -> np.ndarray:
    cpu = rng.gamma(shape=1.2, scale=1.0, size=n).clip(0, 100)      # low, stealthy footprint
    mem = rng.gamma(shape=1.0, scale=1.0, size=n).clip(0, 100)
    threads = rng.poisson(lam=3, size=n).clip(1, 50)
    io_rate = rng.exponential(scale=1500, size=n) + 300              # writes logs periodically
    net_conn = rng.poisson(lam=1.2, size=n)                          # sometimes exfiltrates
    visible = rng.binomial(1, 0.05, size=n)                          # hidden, no window
    suspicious_path = rng.binomial(1, 0.65, size=n)
    autostart = rng.binomial(1, 0.75, size=n)                        # wants to survive reboot
    signed = rng.binomial(1, 0.10, size=n)                           # rarely code-signed
    correlation = rng.normal(loc=0.75, scale=0.15, size=n).clip(-1, 1)  # writes track keystrokes

    return np.column_stack([cpu, mem, threads, io_rate, net_conn,
                             visible, suspicious_path, autostart, signed,
                             correlation])


def generate_dataset(n_normal: int = 4000, n_positive: int = 400) -> pd.DataFrame:
    normal = _generate_normal_samples(n_normal)
    positive = _generate_keylogger_like_samples(n_positive)

    X = np.vstack([normal, positive])
    y = np.concatenate([np.zeros(n_normal), np.ones(n_positive)])

    df = pd.DataFrame(X, columns=FEATURE_NAMES)
    df["label"] = y.astype(int)
    return df.sample(frac=1.0, random_state=config.RANDOM_SEED).reset_index(drop=True)


def train_and_save(df: pd.DataFrame = None):
    if df is None:
        df = generate_dataset()
        os.makedirs(config.DATA_DIR, exist_ok=True)
        df.to_csv(config.TRAINING_DATA_PATH, index=False)
        print(f"Synthetic dataset written to {config.TRAINING_DATA_PATH} "
              f"({len(df)} rows)")

    X = df[FEATURE_NAMES].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=config.RANDOM_SEED, stratify=y
    )

    scaler = StandardScaler().fit(X_train)
    X_train_s = scaler.transform(X_train)
    X_test_s = scaler.transform(X_test)

    # --- Unsupervised anomaly model (trained on normal-only traffic) ----
    iso_forest = IsolationForest(
        n_estimators=200,
        contamination=config.ISOLATION_FOREST_CONTAMINATION,
        random_state=config.RANDOM_SEED,
    )
    iso_forest.fit(X_train_s[y_train == 0])

    # --- Supervised classifier -----------------------------------------
    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=8,
        class_weight="balanced",
        random_state=config.RANDOM_SEED,
    )
    clf.fit(X_train_s, y_train)

    # --- Evaluation -------------------------------------------------------
    y_pred = clf.predict(X_test_s)
    y_proba = clf.predict_proba(X_test_s)[:, 1]
    print("\n=== RandomForest classification report (held-out test set) ===")
    print(classification_report(y_test, y_pred, target_names=["normal", "keylogger-like"]))
    print(f"ROC-AUC: {roc_auc_score(y_test, y_proba):.4f}")

    iso_pred = iso_forest.predict(X_test_s)          # -1 = anomaly, 1 = normal
    iso_pred_binary = (iso_pred == -1).astype(int)
    print("\n=== IsolationForest anomaly report (held-out test set) ===")
    print(classification_report(y_test, iso_pred_binary, target_names=["normal", "keylogger-like"]))

    feature_importance = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_), key=lambda x: -x[1]
    )
    print("\nTop feature importances (RandomForest):")
    for name, imp in feature_importance:
        print(f"  {name:28s} {imp:.4f}")

    os.makedirs(config.MODEL_DIR, exist_ok=True)
    joblib.dump({"isolation_forest": iso_forest, "classifier": clf}, config.MODEL_PATH)
    joblib.dump(scaler, config.SCALER_PATH)
    print(f"\nModels saved to {config.MODEL_PATH}")
    print(f"Scaler saved to {config.SCALER_PATH}")


if __name__ == "__main__":
    train_and_save()
