"""
service_audit.py
-----------------
Enumerates Windows services (using psutil, which has built-in Windows
service support) and compares them against a saved "baseline" so that any
NEWLY added service is flagged. Also flags services whose executable path
looks suspicious.

The very first time you run this, it will just SAVE the baseline (there's
nothing to compare against yet). Every run after that will detect new /
changed services.
"""

import json
import os
import psutil

from config import SERVICE_BASELINE_FILE, SUSPICIOUS_PATH_FRAGMENTS


def get_services():
    """
    Returns a list of dicts describing every Windows service currently
    registered on the system.
    """
    services = []
    for svc in psutil.win_service_iter():
        try:
            d = svc.as_dict()
            services.append(
                {
                    "name": d.get("name"),
                    "display_name": d.get("display_name"),
                    "start_type": d.get("start_type"),
                    "status": d.get("status"),
                    "binpath": d.get("binpath"),
                    "username": d.get("username"),
                    "pid": d.get("pid"),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return services


def load_baseline():
    if not os.path.exists(SERVICE_BASELINE_FILE):
        return None
    with open(SERVICE_BASELINE_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_baseline(services):
    names = sorted({s["name"] for s in services})
    with open(SERVICE_BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(names, f, indent=2)


def _has_suspicious_path(binpath):
    if not binpath:
        return False
    lower = binpath.lower()
    return any(fragment in lower for fragment in SUSPICIOUS_PATH_FRAGMENTS)


def audit_services():
    """
    Returns (anomalies, services).
    anomalies is a list of flagged services (new service, or suspicious
    path). services is the full current list (used to update baseline).
    """
    services = get_services()
    baseline = load_baseline()
    anomalies = []

    if baseline is None:
        # First run ever: nothing to compare against, just record it.
        save_baseline(services)
        return anomalies, services

    baseline_set = set(baseline)

    for svc in services:
        if svc["name"] not in baseline_set:
            anomalies.append(
                {
                    "type": "new_startup_service",
                    "severity": "MEDIUM",
                    "service_name": svc["name"],
                    "display_name": svc["display_name"],
                    "binpath": svc["binpath"],
                    "detail": f"New service detected: {svc['name']} "
                    f"({svc['display_name']}) -> {svc['binpath']}",
                }
            )

        if _has_suspicious_path(svc["binpath"]):
            anomalies.append(
                {
                    "type": "suspicious_service_path",
                    "severity": "HIGH",
                    "service_name": svc["name"],
                    "binpath": svc["binpath"],
                    "detail": f"Service {svc['name']} runs from a suspicious "
                    f"path: {svc['binpath']}",
                }
            )

    # Refresh the baseline so next run's "new service" check stays current.
    save_baseline(services)
    return anomalies, services
