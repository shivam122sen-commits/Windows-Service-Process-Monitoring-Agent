"""
process_monitor.py
-------------------
Looks at every running process, figures out who its "parent" process is,
and flags any parent -> child combination that matches a known suspicious
pattern (see config.SUSPICIOUS_PARENT_CHILD).
"""

import psutil
from config import SUSPICIOUS_PARENT_CHILD


def get_process_list():
    """
    Returns a list of dicts, one per running process, with the basic
    info we need: pid, ppid, name, exe path, username.
    """
    processes = []
    for proc in psutil.process_iter(
        ["pid", "ppid", "name", "exe", "username", "create_time"]
    ):
        try:
            info = proc.info
            processes.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            # Process died between listing and reading, or we don't have
            # permission to see it. Either way, skip it.
            continue
    return processes


def build_pid_lookup(processes):
    """Turns the process list into a dict keyed by PID for fast lookups."""
    return {p["pid"]: p for p in processes}


def find_suspicious_parent_child(processes):
    """
    Compares every process's (parent_name, child_name) pair against the
    known-bad list in config.py. Returns a list of anomaly dicts.
    """
    pid_lookup = build_pid_lookup(processes)
    anomalies = []

    for proc in processes:
        ppid = proc.get("ppid")
        parent = pid_lookup.get(ppid)

        if not parent:
            continue

        child_name = (proc.get("name") or "").lower()
        parent_name = (parent.get("name") or "").lower()

        for bad_parent, bad_child in SUSPICIOUS_PARENT_CHILD:
            if parent_name == bad_parent and child_name == bad_child:
                anomalies.append(
                    {
                        "type": "suspicious_parent_child",
                        "severity": "HIGH",
                        "parent_name": parent.get("name"),
                        "parent_pid": parent.get("pid"),
                        "child_name": proc.get("name"),
                        "child_pid": proc.get("pid"),
                        "child_exe": proc.get("exe"),
                        "detail": f"{parent.get('name')} (PID {parent.get('pid')}) "
                        f"spawned {proc.get('name')} (PID {proc.get('pid')})",
                    }
                )
    return anomalies
