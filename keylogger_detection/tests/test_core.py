"""
Platform-independent unit tests. Process/keystroke monitors touch
Windows-only APIs, so those are exercised manually on target hardware;
these tests cover the pure-logic pieces: feature extraction math and
synthetic dataset generation/training.

Run:  python -m pytest tests/ -v
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import pytest

from src.feature_extractor import FeatureExtractor, FEATURE_NAMES
from src.train_model import generate_dataset, train_and_save
from src import config


class FakeKeystrokeMonitor:
    """Deterministic stand-in for KeystrokeMonitor in tests."""
    def __init__(self, rate=0.0):
        self.rate = rate

    def rate_per_second(self, window_seconds=5):
        return self.rate


def _sample(pid=1234, io=0.0):
    return {
        "pid": pid, "name": "test.exe", "exe": r"C:\test\test.exe",
        "timestamp": 0.0, "cpu_percent": 1.0, "memory_percent": 0.5,
        "num_threads": 2, "io_write_bytes_per_sec": io,
        "network_connections": 0, "has_visible_window": True,
        "is_suspicious_path": False, "is_autostart": False, "is_signed": True,
    }


def test_feature_vector_length():
    fe = FeatureExtractor(FakeKeystrokeMonitor(0.0), window_size=12)
    out = fe.extract([_sample()])
    assert len(out) == 1
    assert out[0]["vector"].shape == (len(FEATURE_NAMES),)


def test_correlation_detects_keystroke_locked_io():
    """A process whose IO write rate rises in lockstep with keystroke
    rate across samples should end up with high correlation."""
    ks = FakeKeystrokeMonitor(0.0)
    fe = FeatureExtractor(ks, window_size=12)

    for i in range(12):
        ks.rate = float(i % 3)               # varies 0,1,2,0,1,2...
        io = (i % 3) * 5000.0                 # io write tracks keystroke rate exactly
        fe.extract([_sample(pid=1, io=io)])

    vec = fe.extract([_sample(pid=1, io=10000.0)])[0]["vector"]
    corr = dict(zip(FEATURE_NAMES, vec))["keystroke_io_correlation"]
    assert corr > 0.8, f"expected strong positive correlation, got {corr}"


def test_no_correlation_for_steady_io():
    """A process with constant IO regardless of typing should show ~0 correlation."""
    ks = FakeKeystrokeMonitor(0.0)
    fe = FeatureExtractor(ks, window_size=12)

    for i in range(12):
        ks.rate = float(i % 3)
        fe.extract([_sample(pid=2, io=1000.0)])  # constant IO

    vec = fe.extract([_sample(pid=2, io=1000.0)])[0]["vector"]
    corr = dict(zip(FEATURE_NAMES, vec))["keystroke_io_correlation"]
    assert corr == 0.0  # zero variance -> defined as no correlation


def test_prune_removes_dead_pids():
    fe = FeatureExtractor(FakeKeystrokeMonitor(0.0))
    fe.extract([_sample(pid=99)])
    assert 99 in fe._io_history
    fe.prune(active_pids=set())
    assert 99 not in fe._io_history


def test_synthetic_dataset_shape_and_balance():
    df = generate_dataset(n_normal=200, n_positive=40)
    assert set(FEATURE_NAMES).issubset(df.columns)
    assert len(df) == 240
    assert df["label"].sum() == 40


def test_synthetic_classes_are_separable_on_correlation_feature():
    """Sanity check that the positive class really does look different
    on the key signal (keystroke_io_correlation), since the classifier
    depends on this separation existing."""
    df = generate_dataset(n_normal=500, n_positive=500)
    normal_corr = df[df.label == 0]["keystroke_io_correlation"].mean()
    positive_corr = df[df.label == 1]["keystroke_io_correlation"].mean()
    assert positive_corr - normal_corr > 0.4


@pytest.mark.slow
def test_training_pipeline_runs_end_to_end(tmp_path, monkeypatch):
    """Smoke test: training completes and produces model files."""
    monkeypatch.setattr(config, "MODEL_DIR", str(tmp_path))
    monkeypatch.setattr(config, "MODEL_PATH", str(tmp_path / "model.joblib"))
    monkeypatch.setattr(config, "SCALER_PATH", str(tmp_path / "scaler.joblib"))
    df = generate_dataset(n_normal=300, n_positive=60)
    train_and_save(df)
    assert os.path.exists(config.MODEL_PATH)
    assert os.path.exists(config.SCALER_PATH)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
