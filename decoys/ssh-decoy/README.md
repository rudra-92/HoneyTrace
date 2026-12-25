# HoneyTrace SSH Decoy (`ssh-decoy`)

A lightweight, low-interaction SSH honeypot built with **Python**, **AsyncSSH**, **Pydantic**, and **JSON Lines (JSONL)** logging. It binds strictly to `127.0.0.1:2222`, simulates password authentication without storing passwords, provides a harmless decoy Linux terminal, and logs structured security events to `data/events.jsonl`.

> **Safety Notice:** This honeypot is strictly for local, controlled testing. It binds only to `127.0.0.1`, generates an ephemeral in-memory SSH host key, uses fictional decoy credentials only, never executes operating-system commands (`subprocess` / `os.system`), and never logs attempted passwords.

---

## Architecture & Project Structure

```text
ssh-decoy/
├── app/
│   ├── __init__.py     # Package marker
│   ├── main.py         # Entry point binding strictly to 127.0.0.1:2222
│   ├── ssh_server.py   # AsyncSSH server hooks, fake password auth, and process handler
│   ├── terminal.py     # Stateless command simulator (7 safe commands only)
│   ├── detector.py     # Rule-based threat detection with severity scoring
│   └── logger.py       # Pydantic SSHEvent model and thread-safe JSONL writer
├── data/
│   └── events.jsonl    # Append-only structured JSON Lines event log
├── tests/
│   └── test_ssh_decoy.py  # Pytest suite (auth, terminal, detection, privacy, safety)
├── requirements.txt    # Python dependencies
└── README.md           # Documentation, setup, and testing guide
```

### Component Flow
1. **Incoming Connection (`app/ssh_server.py`)**: `DecoySSHServer.connection_made()` records `source_ip`, assigns a UUID `session_id`, and checks `SSHThreatDetector.evaluate_connection()`.
2. **Fake Password Auth (`app/ssh_server.py`)**: `validate_password()` compares against fictional in-memory decoy accounts (`analyst` / `honeytrace-demo`, `guest` / `guest-demo`) and discards the password immediately without storing or logging it. It records `username`, `auth_outcome`, `timestamp_utc`, and runs `evaluate_auth_attempt()`.
3. **Simulated Terminal (`app/terminal.py`)**: After authentication, `SimulatedTerminal` serves an interactive shell or single-command session supporting only `whoami`, `pwd`, `ls`, `uname`, `id`, `help`, and `exit` with predefined static outputs. Any other command or shell operator returns `command not found` and is flagged by `evaluate_command()`.
4. **Structured Logging (`app/logger.py`)**: Every connection, auth attempt, command, and disconnect is written as one validated `SSHEvent` JSON line to `data/events.jsonl` with `timestamp_utc`, `severity` (`info`, `low`, `medium`, `high`), and `threat_indicators`.

### Suspicious Indicators Detected (`app/detector.py`)
- **`repeated_auth_failures`** (`high`): Multiple failed logins from the same source IP within the sliding window.
- **`multiple_usernames_attempted`** (`medium`): Multiple distinct usernames tried from the same source IP.
- **`unusual_command_attempt`** (`medium` / `high`): Commands outside the 7 allowed decoy commands or containing shell metacharacters.
- **`repeated_connections`** (`medium`): High connection frequency from the same source IP.

---

## Setup & Running Locally

Run commands from `c:\Users\manas\OneDrive\Desktop\testing\ssh-decoy`:

1. **Create and activate a virtual environment**:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies**:
   ```powershell
   python -m pip install -r requirements.txt
   ```

3. **Run the automated test suite**:
   ```powershell
   python -m pytest -v
   ```

4. **Start the SSH decoy on `127.0.0.1:2222`**:
   ```powershell
   python -m app.main
   ```

5. **Test manually with an SSH client** (in a second terminal):
   ```powershell
   ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL analyst@127.0.0.1
   ```
   - Enter password `honeytrace-demo` (or try wrong passwords/usernames first to trigger detection indicators).
   - Try allowed commands (`whoami`, `pwd`, `ls`, `uname`, `id`, `help`, `exit`) and disallowed commands (e.g. `cat /etc/passwd`).

6. **Inspect recorded events and confirm no passwords were logged**:
   ```powershell
   Get-Content .\data\events.jsonl -Tail 10
   Select-String -Path .\data\events.jsonl -Pattern "honeytrace-demo"
   ```
   `Select-String` should return nothing.
