"""
Keylogger Detection System — entry point.

Usage:
    python main.py train        # generate synthetic data + train models
    python main.py detect       # run the live detection loop (console)
    python main.py dashboard    # launch the Tkinter alert dashboard
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src import config  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Keylogger Detection System")
    parser.add_argument(
        "command", choices=["train", "detect", "dashboard"],
        help="train: build model | detect: run monitor | dashboard: view alerts",
    )
    args = parser.parse_args()

    if args.command == "train":
        from src.train_model import train_and_save
        train_and_save()

    elif args.command == "detect":
        if not os.path.exists(config.MODEL_PATH):
            print("No trained model found. Run 'python main.py train' first.")
            sys.exit(1)
        from src.detector import KeyloggerDetector
        KeyloggerDetector().run_forever()

    elif args.command == "dashboard":
        from src.gui import main as gui_main
        gui_main()


if __name__ == "__main__":
    main()
