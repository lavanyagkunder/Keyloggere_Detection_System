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
