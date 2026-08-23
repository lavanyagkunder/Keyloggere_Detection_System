"""
process_monitor.py
-------------------
Enumerates running processes and extracts behavioral features relevant
to keylogger-style activity: I/O write bursts, persistence (autostart),
code-signing status, window visibility, and execution from suspicious
paths. This module intentionally reads only metadata about processes
(psutil / registry / file-signature checks) — it never inspects another
process's memory or intercepts its input.

Requires: psutil (all platforms), pywin32 (Windows-only checks)
"""

import os
import time
import psutil

from . import config

try:
    import winreg
    WINDOWS = True
except ImportError:
    WINDOWS = False

try:
    import win32api
    import win32con
    import win32gui
    import win32process
    PYWIN32_AVAILABLE = True
except ImportError:
    PYWIN32_AVAILABLE = False


# ---------------------------------------------------------------------------
# Autostart / persistence check
# ---------------------------------------------------------------------------
def _load_autostart_image_paths():
    """Return the set of executable paths referenced by Run/RunOnce keys."""
    paths = set()
    if not WINDOWS:
        return paths

    hive_map = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for key_path, hive_name in config.AUTOSTART_REGISTRY_KEYS:
        hive = hive_map[hive_name]
        for access_flag in (0, getattr(winreg, "KEY_WOW64_32KEY", 0)):
            try:
                with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | access_flag) as key:
                    i = 0
                    while True:
                        try:
                            _, value, _ = winreg.EnumValue(key, i)
                            paths.add(str(value).strip('"').lower())
                            i += 1
                        except OSError:
                            break
            except FileNotFoundError:
                continue
            except OSError:
                continue
    return paths


class ProcessMonitor:
    def __init__(self):
        self._autostart_paths = _load_autostart_image_paths()
        self._autostart_refresh_ts = time.time()
        self._prev_io = {}   # pid -> (write_bytes, timestamp)

    def _maybe_refresh_autostart(self):
        # Registry rarely changes; refresh at most every 5 minutes.
        if time.time() - self._autostart_refresh_ts > 300:
            self._autostart_paths = _load_autostart_image_paths()
            self._autostart_refresh_ts = time.time()

    # -- per-process feature extraction --------------------------------
    def _has_visible_window(self, pid: int) -> bool:
        if not (WINDOWS and PYWIN32_AVAILABLE):
            return True  # unknown -> assume normal (visible) to avoid bias
        found = {"visible": False}

        def _cb(hwnd, _):
            try:
                _, whwnd_pid = win32process.GetWindowThreadProcessId(hwnd)
                if whwnd_pid == pid and win32gui.IsWindowVisible(hwnd) and win32gui.GetWindowText(hwnd):
                    found["visible"] = True
            except Exception:
                pass
            return True

        try:
            win32gui.EnumWindows(_cb, None)
        except Exception:
            return True
        return found["visible"]

    def _is_suspicious_path(self, exe_path: str) -> bool:
        if not exe_path:
            return False
        lowered = exe_path.lower()
        return any(frag in lowered for frag in config.SUSPICIOUS_PATH_FRAGMENTS)

    def _is_autostart(self, exe_path: str) -> bool:
        if not exe_path:
            return False
        return exe_path.strip('"').lower() in self._autostart_paths

    def _is_signed(self, exe_path: str) -> bool:
        """Best-effort Authenticode signature check (Windows only)."""
        if not (WINDOWS and exe_path and os.path.exists(exe_path)):
            return True  # can't verify -> don't penalize
        try:
            import win32api as _w32api
            _w32api.GetFileVersionInfo(exe_path, "\\")
            # Presence of version info isn't proof of signing, but the
            # full WinVerifyTrust call requires ctypes + wintrust.dll;
            # see docs/architecture for the production-grade approach.
            return True
        except Exception:
            return False

    def sample(self):
        """Return a list of feature dicts, one per running process."""
        self._maybe_refresh_autostart()
        now = time.time()
        results = []

        for proc in psutil.process_iter(
            ["pid", "name", "exe", "cpu_percent", "memory_percent", "num_threads"]
        ):
            try:
                pid = proc.info["pid"]
                exe_path = proc.info.get("exe") or ""
                io = proc.io_counters() if hasattr(proc, "io_counters") else None
                write_bytes = io.write_bytes if io else 0

                prev_write, prev_ts = self._prev_io.get(pid, (write_bytes, now))
                dt = max(now - prev_ts, 1e-6)
                write_rate = max(write_bytes - prev_write, 0) / dt
                self._prev_io[pid] = (write_bytes, now)

                try:
                    connections = len(proc.connections(kind="inet"))
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    connections = 0

                features = {
                    "pid": pid,
                    "name": proc.info.get("name") or "unknown",
                    "exe": exe_path,
                    "timestamp": now,
                    "cpu_percent": proc.info.get("cpu_percent") or 0.0,
                    "memory_percent": proc.info.get("memory_percent") or 0.0,
                    "num_threads": proc.info.get("num_threads") or 0,
                    "io_write_bytes_per_sec": write_rate,
                    "network_connections": connections,
                    "has_visible_window": self._has_visible_window(pid),
                    "is_suspicious_path": self._is_suspicious_path(exe_path),
                    "is_autostart": self._is_autostart(exe_path),
                    "is_signed": self._is_signed(exe_path),
                }
                results.append(features)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        return results


if __name__ == "__main__":
    pm = ProcessMonitor()
    time.sleep(1)  # let psutil establish CPU% baselines
    for row in pm.sample()[:10]:
        print(row)
