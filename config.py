"""
config.py
---------
All the "rules" the monitoring agent uses live here.
You can edit these lists any time WITHOUT touching the rest of the code.
"""

# ---------------------------------------------------------------------------
# 1) SUSPICIOUS PARENT -> CHILD PROCESS PAIRS
# ---------------------------------------------------------------------------
# Format: (parent_process_name, child_process_name)
# These are classic malware / attacker patterns (e.g. Office spawning a
# shell, or a shell spawning a script host).
SUSPICIOUS_PARENT_CHILD = [
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("winword.exe", "wscript.exe"),
    ("excel.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"),
    ("outlook.exe", "powershell.exe"),
    ("outlook.exe", "cmd.exe"),
    ("powershell.exe", "cmd.exe"),
    ("cmd.exe", "powershell.exe"),
    ("explorer.exe", "powershell.exe"),
    ("svchost.exe", "cmd.exe"),
    ("mshta.exe", "powershell.exe"),
    ("wscript.exe", "cmd.exe"),
    ("cscript.exe", "cmd.exe"),
]

# ---------------------------------------------------------------------------
# 2) PROCESS WHITELIST
# ---------------------------------------------------------------------------
# Lowercase process names that are considered SAFE / EXPECTED.
# Anything not in this list is not automatically "bad" - it just gets a
# lower trust score. Combine this with the blacklist and path checks below.
PROCESS_WHITELIST = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
    "lsass.exe", "svchost.exe", "explorer.exe", "winlogon.exe",
    "spoolsv.exe", "taskhostw.exe", "dwm.exe", "chrome.exe", "firefox.exe",
    "msedge.exe", "python.exe", "pythonw.exe", "code.exe", "notepad.exe",
    "outlook.exe", "winword.exe", "excel.exe", "powerpnt.exe",
}

# ---------------------------------------------------------------------------
# 3) PROCESS BLACKLIST
# ---------------------------------------------------------------------------
# Process names that should ALWAYS be flagged as high severity if seen
# running (common attacker / dual-use tool names). Add to this as needed.
PROCESS_BLACKLIST = {
    "mimikatz.exe", "psexec.exe", "netcat.exe", "nc.exe", "ncat.exe",
    "procdump.exe", "rundll32.exe.exe",  # example of a spoofed name
}

# ---------------------------------------------------------------------------
# 4) SUSPICIOUS FILE-PATH FRAGMENTS
# ---------------------------------------------------------------------------
# If a running process's executable path contains any of these fragments,
# it is considered suspicious (malware loves to run from these locations).
SUSPICIOUS_PATH_FRAGMENTS = [
    r"\appdata\local\temp",
    r"\appdata\roaming",
    r"\windows\temp",
    r"\users\public",
    r"\downloads",
    r"\programdata",
    r"\recycle.bin",
]

# Paths that are normally considered SAFE for executables to run from.
TRUSTED_PATH_FRAGMENTS = [
    r"\windows\system32",
    r"\windows\syswow64",
    r"\program files",
    r"\program files (x86)",
]

# ---------------------------------------------------------------------------
# 5) SERVICE AUDIT SETTINGS
# ---------------------------------------------------------------------------
# Baseline file that stores the "known good" list of services the first
# time you run the tool. Any NEW service seen later gets flagged.
SERVICE_BASELINE_FILE = "service_baseline.json"

# ---------------------------------------------------------------------------
# 6) OUTPUT SETTINGS
# ---------------------------------------------------------------------------
REPORT_DIR = "reports"
LOG_FILE = "monitor_log.csv"
