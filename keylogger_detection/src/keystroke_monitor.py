"""
keystroke_monitor.py
---------------------
Tracks *when* keystrokes happen system-wide so the detector can correlate
keystroke bursts with per-process disk-write activity (a hallmark of a
keylogger: it writes to disk/network shortly after the user types).

IMPORTANT — by design this module NEVER stores which key was pressed,
only a rolling count of keystroke *events* and their timestamps. It
captures no text, so it cannot be used to reconstruct anything the user
typed. This keeps the detector itself from being a privacy risk while
still giving the anomaly model the timing signal it needs.

Requires: pynput  (pip install pynput)
"""

import threading
import time
from collections import deque

try:
    from pynput import keyboard
    PYNPUT_AVAILABLE = True
except ImportError:  # pynput may be unavailable in headless/CI environments
    PYNPUT_AVAILABLE = False


class KeystrokeMonitor:
    """Maintains a rolling log of keystroke timestamps (no key content)."""

    def __init__(self, history_seconds: int = 300):
        self._lock = threading.Lock()
        self._timestamps = deque()
        self._history_seconds = history_seconds
        self._listener = None
        self._running = False

    # -- lifecycle ----------------------------------------------------
    def start(self):
        if not PYNPUT_AVAILABLE:
            print("[keystroke_monitor] pynput not installed — "
                  "keystroke correlation features will be disabled.")
            return
        self._running = True
        self._listener = keyboard.Listener(on_press=self._on_press)
        self._listener.daemon = True
        self._listener.start()

    def stop(self):
        self._running = False
        if self._listener is not None:
            self._listener.stop()

    # -- event handling -------------------------------------------------
    def _on_press(self, key):
        # Deliberately discard `key` entirely — only the event time matters.
        now = time.time()
        with self._lock:
            self._timestamps.append(now)
            self._trim(now)

    def _trim(self, now):
        cutoff = now - self._history_seconds
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()

    # -- query API --------------------------------------------------------
    def count_since(self, since_ts: float) -> int:
        """Number of keystroke events since the given unix timestamp."""
        with self._lock:
            self._trim(time.time())
            return sum(1 for t in self._timestamps if t >= since_ts)

    def rate_per_second(self, window_seconds: float = 60.0) -> float:
        """Average keystrokes/sec over the last `window_seconds`."""
        now = time.time()
        count = self.count_since(now - window_seconds)
        return count / window_seconds if window_seconds > 0 else 0.0

    def timestamps_since(self, since_ts: float):
        with self._lock:
            self._trim(time.time())
            return [t for t in self._timestamps if t >= since_ts]


if __name__ == "__main__":
    # Simple manual smoke test: run for 15s, print keystroke rate.
    mon = KeystrokeMonitor()
    mon.start()
    print("Type for 15 seconds to test the monitor (no keys are logged)...")
    time.sleep(15)
    print(f"Observed rate: {mon.rate_per_second(15):.3f} keys/sec")
    mon.stop()
