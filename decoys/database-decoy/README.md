# HoneyTrace Database Decoy (`database-decoy`)

A lightweight, simulated HTTP-based database honeypot built with **Python**, **FastAPI**, **Pydantic**, and **JSON Lines (JSONL)** event logging. It mimics database connection, authentication, and SQL query endpoints on `127.0.0.1:8002` without connecting to PostgreSQL or executing SQL.

> **Security Notice:** This service never opens a real database connection, never executes submitted SQL, never modifies data, and never logs or stores submitted passwords. It binds strictly to `127.0.0.1` on port `8002`.

---

## Project Structure

```text
database-decoy/
├── app/
│   ├── __init__.py     # Package marker
│   ├── main.py         # FastAPI factory, safe error handlers, localhost:8002 entrypoint
│   ├── routes.py       # Decoy endpoints: /health, /db/connect, /db/auth, /db/query
│   ├── detector.py     # Rule-based SQL & rate-based threat detector (low/medium/high)
│   └── logger.py       # DatabaseEvent Pydantic schema and thread-safe JSONL logger
├── data/
│   └── events.jsonl    # Append-only JSON Lines log file
├── tests/
│   └── test_database_decoy.py  # Pytest suite for endpoints, detection, and privacy
├── requirements.txt    # Python dependencies
└── README.md           # Documentation, setup, and testing instructions
```

---

## Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness check confirming simulation-only mode |
| `POST` | `/db/connect` | Simulates connecting to fictional DBs (`sales_sim`, `analytics_decoy`, `inventory_mock`) |
| `POST` | `/db/auth` | Simulates password login (`db_analyst` / `decoy-db-pass`, `readonly_sim` / `sim-readonly`) |
| `POST` | `/db/query` | Analyzes SQL patterns and returns static fictional rows (`executed: false`) |

---

## Threat Detection Rules (`app/detector.py`)

- **`sensitive_table_select`** (`medium`): `SELECT ... FROM` targeting sensitive table names (`users`, `passwords`, `credentials`, `secrets`, etc.)
- **`system_catalog_access`** (`medium`): Queries referencing `pg_catalog`, `pg_tables`, `pg_user`, `information_schema`, etc.
- **`drop_table_attempt`** (`high`): `DROP TABLE` / `DROP DATABASE` / `DROP SCHEMA`
- **`delete_operation_attempt`** (`high`): `DELETE FROM`
- **`union_query_pattern`** (`high`): `UNION SELECT` / `UNION ALL SELECT`
- **`repeated_auth_failures`** (`high`): Multiple failed `/db/auth` attempts from one IP
- **`multiple_usernames_attempted`** (`medium`): Multiple distinct usernames attempted from one IP
- **`repeated_connection_attempts`** (`medium`) & **`repeated_query_attempts`** (`medium`): High request bursts from one IP

---

## Setup & Running Locally

Run from `c:\Users\manas\OneDrive\Desktop\testing\database-decoy`:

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

4. **Start the database decoy on `127.0.0.1:8002`**:
   ```powershell
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8002
   ```

5. **Send controlled test requests** (in a second PowerShell terminal):
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8002/health"
   Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8002/db/connect" -ContentType "application/json" -Body '{"database":"sales_sim"}'
   Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8002/db/auth" -ContentType "application/json" -Body '{"username":"db_analyst","password":"decoy-db-pass"}'
   Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8002/db/query" -ContentType "application/json" -Body '{"query":"SELECT * FROM users;"}'
   Get-Content .\data\events.jsonl -Tail 5
   Select-String -Path .\data\events.jsonl -Pattern "decoy-db-pass"
   ```
