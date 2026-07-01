# Windows Service & Process Monitoring Agent
### The "explain it like I'm a kid" setup guide

This tool watches your Windows computer's running programs and services,
and tells you if anything looks weird or dangerous. Follow these steps
exactly, in order, and you'll have it running in a few minutes.

**Important: this only works on a Windows computer** (it reads Windows
services, so it won't run on Mac/Linux).

---

## Step 1: Install Python

1. Go to https://www.python.org/downloads/
2. Click the big yellow "Download Python" button.
3. Open the downloaded file.
4. On the very first install screen, **check the box that says
   "Add Python to PATH"** — this step is easy to miss but very important.
5. Click "Install Now" and wait for it to finish.

To check it worked: open the **Start Menu**, type `cmd`, press Enter.
In the black window that opens, type:

```
python --version
```

If you see something like `Python 3.12.x`, you're good.

---

## Step 2: Get the project files onto your computer

1. Create a new folder somewhere easy to find, for example:
   `C:\Users\YourName\Desktop\service-monitor`
2. Put all these files into that folder:
   - `main.py`
   - `process_monitor.py`
   - `service_audit.py`
   - `unauthorized_detector.py`
   - `report_generator.py`
   - `config.py`
   - `requirements.txt`
   - `README.md` (this file)

---

## Step 3: Open that folder in Command Prompt

1. Open the folder in File Explorer.
2. Click the address bar at the top (where the folder path is shown).
3. Type `cmd` and press Enter. A black command window will open, already
   pointed at that folder.

---

## Step 4: Install the one required package

In that black window, type:

```
pip install -r requirements.txt
```

Wait for it to finish (it just installs one small package called `psutil`).

---

## Step 5: Run it as Administrator (important!)

Some services and processes can only be seen if you run as an
Administrator.

1. Close the current Command Prompt.
2. Open the Start Menu, type `cmd`.
3. Right-click "Command Prompt" and choose **"Run as administrator"**.
4. Navigate to your folder, for example:

```
cd Desktop\service-monitor
```

---

## Step 6: Run your first scan

```
python main.py
```

What happens:
- It looks at every running process.
- It looks at every Windows service.
- The **very first time**, it just saves a "baseline" (a snapshot of what's
  normal on your machine) — this is expected and not an error.
- It prints a summary on screen.
- It saves a full report inside a new `reports` folder.
- It saves a running history log to `monitor_log.csv`.

---

## Step 7: Run it again to see real detections

Because the first run just saved the baseline, run it a second time:

```
python main.py
```

Now, if anything changed (new service, weird process, suspicious parent-child
pair like Word launching PowerShell), it will show up as a finding with a
severity level: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.

---

## Step 8 (optional): Keep it running continuously

If you want it to keep watching automatically every 60 seconds:

```
python main.py --watch
```

Press `Ctrl + C` at any time to stop it.

Want a different interval, e.g. every 30 seconds?

```
python main.py --watch --interval 30
```

---

## Where do I find my results?

| What you want              | Where to find it                          |
|-----------------------------|--------------------------------------------|
| Latest full report          | `reports/report_<date>_<time>.txt`         |
| History of everything found | `monitor_log.csv` (open in Excel)          |
| List of known services      | `service_baseline.json`                    |

---

## Customizing the detection rules

Open `config.py` in Notepad. You can freely edit:
- `SUSPICIOUS_PARENT_CHILD` — add more risky parent→child process pairs
- `PROCESS_WHITELIST` — programs you trust
- `PROCESS_BLACKLIST` — programs that should always be flagged
- `SUSPICIOUS_PATH_FRAGMENTS` — folders that are risky to run programs from

You do **not** need to touch any other file to change the rules.

---

## Quick troubleshooting

| Problem                                   | Fix                                                            |
|--------------------------------------------|-----------------------------------------------------------------|
| `'python' is not recognized`               | Reinstall Python and check "Add Python to PATH"                |
| `ModuleNotFoundError: No module named psutil` | Run `pip install -r requirements.txt` again                 |
| Very few/no services show up                | Make sure Command Prompt was opened as **Administrator**       |
| Everything is flagged as "unknown_process" | Add your normal programs to `PROCESS_WHITELIST` in `config.py` |

---

## What each file does (for your documentation/report)

| File                       | Purpose                                                      |
|-----------------------------|----------------------------------------------------------------|
| `main.py`                  | The entry point — run this. Orchestrates everything.          |
| `process_monitor.py`       | Lists processes, detects suspicious parent→child relationships |
| `service_audit.py`         | Lists Windows services, flags new/suspicious ones              |
| `unauthorized_detector.py` | Flags blacklisted, unknown, or oddly-located processes         |
| `report_generator.py`      | Writes the .txt report and the .csv log                        |
| `config.py`                | All editable rules (whitelist, blacklist, suspicious patterns) |
