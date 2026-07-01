"""
unauthorized_detector.py
-------------------------
Flags processes that are:
  1) On the explicit blacklist (always bad), or
  2) Running from a suspicious folder (temp, downloads, appdata, etc.)
     AND not on the whitelist, or
  3) Simply unknown (not on whitelist, not in a trusted system folder).
"""

from config import (
    PROCESS_WHITELIST,
    PROCESS_BLACKLIST,
    SUSPICIOUS_PATH_FRAGMENTS,
    TRUSTED_PATH_FRAGMENTS,
)


def _path_has_any(path, fragments):
    if not path:
        return False
    lower = path.lower()
    return any(fragment in lower for fragment in fragments)


def find_unauthorized_processes(processes):
    """
    processes: list of dicts from process_monitor.get_process_list()
    Returns a list of anomaly dicts.
    """
    anomalies = []

    for proc in processes:
        name = (proc.get("name") or "").lower()
        exe = proc.get("exe") or ""

        # Rule 1: blacklist match -> always high severity
        if name in PROCESS_BLACKLIST:
            anomalies.append(
                {
                    "type": "blacklisted_process",
                    "severity": "CRITICAL",
                    "process_name": proc.get("name"),
                    "pid": proc.get("pid"),
                    "exe": exe,
                    "detail": f"Blacklisted process running: {proc.get('name')} "
                    f"(PID {proc.get('pid')})",
                }
            )
            continue

        is_whitelisted = name in PROCESS_WHITELIST
        in_suspicious_path = _path_has_any(exe, SUSPICIOUS_PATH_FRAGMENTS)
        in_trusted_path = _path_has_any(exe, TRUSTED_PATH_FRAGMENTS)

        # Rule 2: running from a suspicious folder
        if in_suspicious_path:
            anomalies.append(
                {
                    "type": "process_in_suspicious_path",
                    "severity": "HIGH",
                    "process_name": proc.get("name"),
                    "pid": proc.get("pid"),
                    "exe": exe,
                    "detail": f"{proc.get('name')} (PID {proc.get('pid')}) is "
                    f"running from a suspicious location: {exe}",
                }
            )
            continue

        # Rule 3: unknown process, not in a trusted system folder
        if not is_whitelisted and not in_trusted_path and exe:
            anomalies.append(
                {
                    "type": "unknown_process",
                    "severity": "LOW",
                    "process_name": proc.get("name"),
                    "pid": proc.get("pid"),
                    "exe": exe,
                    "detail": f"Unrecognized process not on whitelist: "
                    f"{proc.get('name')} (PID {proc.get('pid')}) -> {exe}",
                }
            )

    return anomalies
