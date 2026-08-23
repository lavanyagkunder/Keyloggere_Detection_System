# 🔐 Keylogger Detection System

> A lightweight, behavior-based keylogger detector for Windows — powered by machine learning, not signatures.

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-ML-orange?logo=scikitlearn)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows)
![License](https://img.shields.io/badge/License-Academic%20Project-lightgrey)

---

## 🧠 What it does

Most antivirus tools catch keyloggers by matching known malware *signatures* — which means brand-new or repackaged keyloggers slip right through. This project takes a different approach: it watches **how a process behaves** and flags anything that looks like it's logging your keystrokes, even if it's never been seen before.

It looks for the tell-tale pattern of a keylogger:

- ⌨️ Does the process's **disk-write activity spike right after you type**?
- 👻 Is it **hiding its window** from the user?
- 🔁 Does it **persist across reboots** via autostart entries?
- ✍️ Is the binary **unsigned** (no trusted publisher)?

These behavioral signals feed into a small ML ensemble — **IsolationForest** (anomaly detection) + **RandomForest** (classification) — that scores every running process in real time.

> 🔒 **Privacy first:** the keystroke monitor records only *when* you typed — never *what* you typed. It cannot reconstruct your keystrokes; it only needs timing to spot suspicious correlation with disk writes.

---

## 📊 Results

Trained and evaluated on a labeled synthetic dataset (4,400 samples):

| Model | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|
| RandomForest | 1.00 | 0.97 | 0.98 | **1.00** |
| IsolationForest | 0.65–1.00 | 0.95–1.00 | 0.79–0.97 | — |

**Top predictive feature:** `keystroke_io_correlation` (40% importance) — exactly the signal the system was designed around. 🎯

---

## 🏗️ Project Structure

keylogger_detection/
├── main.py # 🚀 CLI entry point (train / detect / dashboard)
├── requirements.txt
├── src/
│ ├── config.py # ⚙️ thresholds, paths, sampling interval
│ ├── process_monitor.py # 🖥️ per-process feature extraction (psutil + Win32)
│ ├── keystroke_monitor.py # ⌨️ keystroke timing only — no key content
│ ├── feature_extractor.py # 🧮 builds the 10-D feature vector + correlation
│ ├── train_model.py # 🧠 synthetic dataset + model training
│ ├── detector.py # 🔍 live monitoring loop + alerting
│ ├── database.py # 🗄️ SQLite alert storage
│ └── gui.py # 📺 Tkinter live-alerts dashboard
├── tests/
│ └── test_core.py # ✅ unit tests (pytest)
├── models/ # trained model artifacts
├── data/ # synthetic training data
├── logs/ # detection.log + alerts.db
└── docs/
├── Keylogger_Detection_System_Report.docx
├── architecture_diagram.png
└── generate_report.js


---

## ⚡ Quick Start

**1. Set up the environment**
```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

**2. Train the models**
```bash
python main.py train
```

**3. Run the live detector**
```bash
python main.py detect
```

**4. Watch alerts on the dashboard** (in a second terminal)
```bash
python main.py dashboard
```

---

## ✅ Running the Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

Covers the platform-independent logic: feature-vector math, the keystroke↔I/O correlation calculation, and synthetic dataset generation/training. Windows-specific pieces (registry lookup, window visibility, code-signing) should be smoke-tested manually on the target machine with:
```bash
python -m src.process_monitor
```

---

## ⚠️ Limitations

- 🧪 Trained on **synthetic behavioral data** — models the *statistics* of keylogger behavior described in security literature, not a specific real sample. Validate against real malware in an isolated VM before production use.
- 🕵️ A sophisticated keylogger that throttles/randomizes write timing, or injects into an already-trusted signed process, could evade detection — this is an *aid*, not a guarantee.
- 🪟 The code-signing check is a best-effort placeholder — production use should call `WinVerifyTrust` for a real Authenticode check.

---

## 🔮 Future Enhancements

- Full Authenticode signature verification
- Kernel-level keyboard hook enumeration
- Real malware validation in a sandboxed VM
- Network-destination reputation for exfiltration detection
- Package as a Windows background service

---

## 📄 Full Report

See [`docs/Keylogger_Detection_System_Report.docx`](docs/Keylogger_Detection_System_Report.docx) for the complete write-up: abstract, problem statement, literature survey, architecture, evaluation results, testing, and future work.

---

<p align="center">Built as an academic cybersecurity mini-project 🎓</p>


