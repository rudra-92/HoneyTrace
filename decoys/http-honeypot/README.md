# HoneyTrace HTTP Honeypot (`http-honeypot`)

A standalone, low-interaction HTTP honeypot built with **Python**, **FastAPI**, **Uvicorn**, **Pydantic**, and **JSON Lines (JSONL)** storage. It serves harmless decoy web pages and APIs on `127.0.0.1` while capturing safe request metadata and rule-based threat indicators for HoneyTrace.

> **Safety Notice:** This application is strictly for local, controlled testing. It binds only to `127.0.0.1`, never executes user input, never accesses real files or credentials, and never stores passwords, cookies, authorization headers, request bodies, or query parameter values.

---

## Folder Structure

```text
http-honeypot/
├── app/
│   ├── __init__.py       # Marks app/ as a Python package
│   ├── main.py           # Creates the FastAPI app, attaches middleware, and configures localhost startup
│   ├── routes.py         # Defines the 7 fictional decoy endpoints (HTML and JSON)
│   ├── middleware.py     # Intercepts every incoming request before routing to log safe metadata
│   ├── detector.py       # Evaluates separate rule-based threat indicators (sensitive, unknown, repeated IP)
│   └── logger.py         # Pydantic event schema and thread-safe JSONL writer (data/events.jsonl)
├── data/
│   └── events.jsonl      # Append-only JSON Lines log file (one JSON object per line)
├── tests/
│   └── test_honeypot.py  # Automated pytest suite covering endpoints, middleware, privacy, and rules
├── requirements.txt      # Python package dependencies
└── README.md             # Project documentation and usage guide
```

---

## File Responsibilities

- **`app/main.py`**: Builds the FastAPI app via `create_app()`, registers `HoneypotMonitoringMiddleware`, mounts the decoy routes, disables public Swagger/OpenAPI docs, adds safe error handlers, and binds Uvicorn to `127.0.0.1:8001`.
- **`app/routes.py`**: Implements the seven low-interaction decoy endpoints (`GET /`, `/login`, `/admin`, `/dashboard`, `/api/users`, `/api/config`, `/backup`) returning fictional HTML/JSON responses.
- **`app/middleware.py`**: Houses `HoneypotMonitoringMiddleware`, which runs before every route handler to capture safe request metadata (`event_id`, `source_ip`, `method`, `path`, `user_agent`, `timestamp_utc`, `query_param_names`, `honeypot_id`, `event_type`).
- **`app/detector.py`**: Implements `ThreatDetector`, separated from middleware so raw observed facts and heuristic indicators remain distinct. Checks for:
  1. Access to sensitive decoy paths (`/admin`, `/backup`, `/api/config`)
  2. Unusual or nonexistent paths (`404` probes)
  3. Repeated requests from the same source IP within a configurable sliding time window
- **`app/logger.py`**: Defines the `HoneypotEvent` Pydantic model and `JSONLEventLogger`, which creates missing parent folders automatically, appends one valid JSON event per line to `data/events.jsonl`, and handles file I/O errors gracefully.
- **`tests/test_honeypot.py`**: Automated tests verifying all decoy routes, middleware capture, JSONL storage, sensitive-data exclusion, unknown routes, and threat indicators.

---

## How Middleware & Request-to-Event Flow Work

### What Middleware Does
In FastAPI, **middleware** acts like a checkpoint around every HTTP request. Before FastAPI decides which route function handles a request (or returns `404 Not Found`), the middleware receives the `Request` object first. That guarantees **every** incoming request—including probes to unknown paths—is observed in one centralized place.

### Step-by-Step Event Flow
1. **Incoming Request**: A client sends a request (for example, `GET /admin?debug=true`) to `http://127.0.0.1:8001`.
2. **Pre-Route Capture (`app/middleware.py`)**: Before reaching the route handler, `HoneypotMonitoringMiddleware.dispatch()` extracts only safe metadata:
   - Generates a UUID `event_id`
   - Reads `source_ip`, `method`, `path`, `user_agent`, and UTC timestamp
   - Extracts **only** query parameter names (`["debug"]`), ignoring values
   - Explicitly skips cookies, `Authorization` headers, request bodies, and passwords
3. **Rule Evaluation (`app/detector.py`)**: The middleware passes `(source_ip, path)` to `ThreatDetector.evaluate()`, which returns a list of triggered indicators (kept in a separate `threat_indicators` field, leaving normal requests with `[]`).
4. **JSONL Persistence (`app/logger.py`)**: A `HoneypotEvent` Pydantic object is validated and appended as a single JSON line to `data/events.jsonl`.
5. **Decoy Response (`app/routes.py`)**: Control passes to `call_next(request)`, returning the fictional HTML/JSON response (or a minimal `404` JSON response for unknown paths).

---

## Setup, Running, and Testing

Run all commands from inside `C:\Users\manas\OneDrive\Desktop\testing\http-honeypot`:

### 1. Create a Python virtual environment
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2. Install dependencies
```powershell
python -m pip install -r requirements.txt
```

### 3. Run automated tests
```powershell
python -m pytest -v
```

### 4. Start the honeypot on port `8001` (localhost only)
```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

### 5. Open available decoy endpoints
Visit these URLs in a browser or REST client while the server is running:
- `http://127.0.0.1:8001/`
- `http://127.0.0.1:8001/login`
- `http://127.0.0.1:8001/admin`
- `http://127.0.0.1:8001/dashboard`
- `http://127.0.0.1:8001/api/users`
- `http://127.0.0.1:8001/api/config`
- `http://127.0.0.1:8001/backup`

### 6. Generate controlled test requests (in a second terminal)
```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8001/" -UseBasicParsing | Out-Null
Invoke-WebRequest -Uri "http://127.0.0.1:8001/api/config?env=dev" -UseBasicParsing | Out-Null
try { Invoke-WebRequest -Uri "http://127.0.0.1:8001/nonexistent-probe" -UseBasicParsing } catch {}
```

### 7. Inspect `data/events.jsonl` and verify no sensitive data is logged
```powershell
Get-Content .\data\events.jsonl -Tail 10
```
Test sending sensitive headers/query values (they should never appear in `events.jsonl`):
```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8001/login?password=DO_NOT_LOG_THIS" -Headers @{ Authorization = "Bearer SECRET_TOKEN"; Cookie = "session=SECRET_COOKIE" } -UseBasicParsing | Out-Null
Select-String -Path .\data\events.jsonl -Pattern "DO_NOT_LOG_THIS|SECRET_TOKEN|SECRET_COOKIE"
```
If `Select-String` returns nothing, sensitive values were successfully excluded.
