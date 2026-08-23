"""
gui.py
------
Minimal Tkinter dashboard for demo purposes: shows the most recent
alerts from the SQLite database, auto-refreshing every few seconds.
Run this alongside `python -m src.detector` (in a separate process/
terminal) for a live presentation.

Run:  python -m src.gui
"""

import tkinter as tk
from tkinter import ttk
from datetime import datetime

from . import config
from .database import AlertDatabase

REFRESH_MS = 3000


class DashboardApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Keylogger Detection System — Live Alerts")
        self.root.geometry("900x420")

        self.db = AlertDatabase()

        header = ttk.Label(
            root, text="Live Detection Alerts", font=("Segoe UI", 14, "bold")
        )
        header.pack(pady=8)

        columns = ("time", "pid", "process", "path", "anomaly", "proba", "reason")
        self.tree = ttk.Treeview(root, columns=columns, show="headings", height=15)
        headings = {
            "time": "Time", "pid": "PID", "process": "Process",
            "path": "Path", "anomaly": "Anomaly Score",
            "proba": "P(keylogger)", "reason": "Reason",
        }
        widths = {"time": 140, "pid": 60, "process": 130, "path": 200,
                  "anomaly": 100, "proba": 100, "reason": 220}
        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col], anchor="w")
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)

        self.status = ttk.Label(root, text="Waiting for data...")
        self.status.pack(pady=4)

        self._refresh()

    def _refresh(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

        alerts = self.db.recent_alerts(limit=100)
        for a in alerts:
            ts = datetime.fromtimestamp(a["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
            self.tree.insert("", "end", values=(
                ts, a["pid"], a["process_name"], a["exe_path"] or "",
                f"{a['anomaly_score']:.3f}" if a["anomaly_score"] is not None else "",
                f"{a['classifier_probability']:.3f}" if a["classifier_probability"] is not None else "",
                a["reason"],
            ))

        self.status.config(text=f"{len(alerts)} alert(s) — last refresh "
                                 f"{datetime.now().strftime('%H:%M:%S')}")
        self.root.after(REFRESH_MS, self._refresh)


def main():
    root = tk.Tk()
    DashboardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
