"""
feature_extractor.py
---------------------
Combines raw per-process samples (process_monitor) with system-wide
keystroke timing (keystroke_monitor) into the fixed-length numeric
feature vectors consumed by the ML model.

The key behavioral signal for keylogger detection is the correlation
between keystroke bursts and a process's disk-write activity: a process
that tends to write to disk shortly after the user types is behaving
like something that logs keystrokes, regardless of its name or path.
"""

from collections import defaultdict, deque

import numpy as np

from . import config

FEATURE_NAMES = [
    "cpu_percent",
    "memory_percent",
    "num_threads",
    "io_write_bytes_per_sec",
    "network_connections",
    "has_visible_window",
    "is_suspicious_path",
    "is_autostart",
    "is_signed",
    "keystroke_io_correlation",
]


class FeatureExtractor:
    def __init__(self, keystroke_monitor, window_size: int = config.WINDOW_SIZE):
        self._keystroke_monitor = keystroke_monitor
        self._window_size = window_size
        # pid -> deque of recent io_write_bytes_per_sec samples
        self._io_history = defaultdict(lambda: deque(maxlen=window_size))
        # pid -> deque of recent keystroke rates aligned to the same samples
        self._keystroke_history = defaultdict(lambda: deque(maxlen=window_size))

    def _correlation(self, pid) -> float:
        io_series = self._io_history[pid]
        ks_series = self._keystroke_history[pid]
        if len(io_series) < 4 or len(ks_series) < 4:
            return 0.0
        io_arr = np.array(io_series, dtype=float)
        ks_arr = np.array(ks_series, dtype=float)
        if io_arr.std() == 0 or ks_arr.std() == 0:
            return 0.0
        corr = np.corrcoef(io_arr, ks_arr)[0, 1]
        return 0.0 if np.isnan(corr) else float(corr)

    def extract(self, process_samples: list) -> list:
        """
        process_samples: output of ProcessMonitor.sample() for one tick.
        Returns a list of dicts: {pid, name, exe, vector (np.ndarray)}
        """
        keystroke_rate = self._keystroke_monitor.rate_per_second(
            window_seconds=config.SAMPLE_INTERVAL_SECONDS
        ) if self._keystroke_monitor else 0.0

        out = []
        for p in process_samples:
            pid = p["pid"]
            self._io_history[pid].append(p["io_write_bytes_per_sec"])
            self._keystroke_history[pid].append(keystroke_rate)
            corr = self._correlation(pid)

            vector = np.array([
                p["cpu_percent"],
                p["memory_percent"],
                p["num_threads"],
                p["io_write_bytes_per_sec"],
                p["network_connections"],
                float(p["has_visible_window"]),
                float(p["is_suspicious_path"]),
                float(p["is_autostart"]),
                float(p["is_signed"]),
                corr,
            ], dtype=float)

            out.append({
                "pid": pid,
                "name": p["name"],
                "exe": p["exe"],
                "timestamp": p["timestamp"],
                "vector": vector,
            })
        return out

    def prune(self, active_pids: set):
        """Drop history for processes that have exited."""
        for store in (self._io_history, self._keystroke_history):
            for pid in list(store.keys()):
                if pid not in active_pids:
                    del store[pid]
