"""
report_generator.py
--------------------
Takes all the anomalies found by the other modules and writes:
  1) A human-readable .txt report (one per run, timestamped)
  2) A running .csv log (one row per anomaly, appended every run)
"""

import csv
import os
from datetime import datetime

from config import REPORT_DIR, LOG_FILE

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _ensure_report_dir():
    if not os.path.exists(REPORT_DIR):
        os.makedirs(REPORT_DIR)


def _sort_anomalies(anomalies):
    return sorted(anomalies, key=lambda a: SEVERITY_ORDER.get(a["severity"], 9))


def write_text_report(all_anomalies):
    _ensure_report_dir()
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = os.path.join(REPORT_DIR, f"report_{timestamp}.txt")

    sorted_anomalies = _sort_anomalies(all_anomalies)

    with open(filename, "w", encoding="utf-8") as f:
        f.write("=" * 70 + "\n")
        f.write("  WINDOWS SERVICE & PROCESS MONITORING AGENT - REPORT\n")
        f.write(f"  Generated: {datetime.now().isoformat()}\n")
        f.write("=" * 70 + "\n\n")

        if not sorted_anomalies:
            f.write("No anomalies detected. System looks clean this run.\n")
        else:
            f.write(f"Total findings: {len(sorted_anomalies)}\n\n")
            for i, a in enumerate(sorted_anomalies, start=1):
                f.write(f"[{i}] SEVERITY: {a['severity']}  TYPE: {a['type']}\n")
                f.write(f"    {a['detail']}\n\n")

    return filename


def append_csv_log(all_anomalies):
    file_exists = os.path.exists(LOG_FILE)
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["timestamp", "severity", "type", "detail"])
        timestamp = datetime.now().isoformat()
        for a in _sort_anomalies(all_anomalies):
            writer.writerow([timestamp, a["severity"], a["type"], a["detail"]])


def print_summary(all_anomalies):
    sorted_anomalies = _sort_anomalies(all_anomalies)
    print("\n" + "=" * 60)
    print("  MONITORING SUMMARY")
    print("=" * 60)
    if not sorted_anomalies:
        print("  No anomalies detected. Clean run.")
    else:
        for a in sorted_anomalies:
            print(f"  [{a['severity']:8}] {a['detail']}")
    print("=" * 60 + "\n")
