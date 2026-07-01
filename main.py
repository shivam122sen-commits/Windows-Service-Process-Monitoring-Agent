"""
main.py
-------
This is the file you actually run.

USAGE (from Command Prompt / PowerShell, on WINDOWS):

    python main.py            -> runs ONE scan and writes a report
    python main.py --watch    -> keeps scanning every 60 seconds (Ctrl+C to stop)
    python main.py --watch --interval 30   -> scan every 30 seconds instead
"""

import argparse
import time

from process_monitor import get_process_list, find_suspicious_parent_child
from service_audit import audit_services
from unauthorized_detector import find_unauthorized_processes
from report_generator import write_text_report, append_csv_log, print_summary


def run_one_scan():
    print("Scanning running processes...")
    processes = get_process_list()

    print("Analyzing parent-child process relationships...")
    parent_child_anomalies = find_suspicious_parent_child(processes)

    print("Auditing startup services...")
    service_anomalies, _services = audit_services()

    print("Checking for unauthorized / unknown processes...")
    unauthorized_anomalies = find_unauthorized_processes(processes)

    all_anomalies = (
        parent_child_anomalies + service_anomalies + unauthorized_anomalies
    )

    print_summary(all_anomalies)

    report_path = write_text_report(all_anomalies)
    append_csv_log(all_anomalies)

    print(f"Full report saved to: {report_path}")
    print("Running log updated: monitor_log.csv")

    return all_anomalies


def main():
    parser = argparse.ArgumentParser(
        description="Windows Service & Process Monitoring Agent"
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Keep scanning repeatedly instead of running once.",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Seconds between scans when using --watch (default: 60).",
    )
    args = parser.parse_args()

    if not args.watch:
        run_one_scan()
        return

    print(f"Starting continuous monitoring (every {args.interval}s). Press Ctrl+C to stop.")
    try:
        while True:
            run_one_scan()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")


if __name__ == "__main__":
    main()
