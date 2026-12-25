# HoneyTrace Backend

Backend service for **HoneyTrace**, a cybersecurity deception and threat monitoring platform.

## Tech Stack

- Python
- FastAPI
- SQLAlchemy 2.x
- PostgreSQL (`psycopg` v3 driver)
- Pydantic
- python-dotenv
- Pytest

## Project Structure

```text
backend/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── core/
│   │   ├── __init__.py
│   │   └── config.py
│   ├── database/
│   │   ├── __init__.py
│   │   └── connection.py
│   ├── models/
│   │   └── __init__.py
│   ├── schemas/
│   │   └── __init__.py
│   ├── routes/
│   │   └── __init__.py
│   └── services/
│       └── __init__.py
├── tests/
│   └── test_health.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Setup

1. Create and activate a virtual environment inside `backend/`:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Create a `.env` file from `.env.example` and configure your PostgreSQL connection:

   ```powershell
   Copy-Item .env.example .env
   ```

   Update `DATABASE_URL` in `.env`:

   ```env
   DATABASE_URL=postgresql+psycopg://postgres:postgres@localhost:5432/honeytrace
   ```

## Running the API

```powershell
uvicorn app.main:app --reload
```

### Health Check

- `GET /health`: Verifies application configuration and executes a lightweight `SELECT 1` connectivity check against PostgreSQL.
  - Returns `200 OK` when the database is reachable.
  - Returns `503 Service Unavailable` when configuration is missing/invalid or PostgreSQL cannot be reached.

## Running Tests

```powershell
python -m pytest
```
