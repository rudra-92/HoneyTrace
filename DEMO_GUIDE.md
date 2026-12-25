# HoneyTrace Hackathon Demo Guide

## Prerequisites
- **PostgreSQL** running on `127.0.0.1:5432` with database `honeytrace` migrated to head (`f027c648e6d2`).
- Existing virtual environments:
  - `backend\.venv`
  - `shopkart\.venv`
- Node/npm dependencies installed in `frontend\node_modules`.
- `backend\.env` configured locally (`AI_PROVIDER=groq`, `AI_MODEL=openai/gpt-oss-120b`, `GROQ_REASONING_EFFORT=low`, `AI_MAX_OUTPUT_TOKENS=4096`).

## One-Click Startup
From `C:\Users\manas\OneDrive\Desktop\HoneyTrace`:

```powershell
# Uses the real AI provider configured in backend\.env (groq, openrouter, gemini, openai, anthropic)
.\scripts\start-honeytrace-demo.ps1
```

Logs are written per service inside `logs\demo\`.

## One-Click Shutdown
```powershell
.\scripts\stop-honeytrace-demo.ps1
```
Stops only the processes started by the launcher (and their child trees). PostgreSQL and all database records are preserved.

## Service Ports
| Service | Address |
| --- | --- |
| PostgreSQL | `127.0.0.1:5432` |
| ShopKart (embedded storefront) | `127.0.0.1:8000` |
| HTTP Honeypot | `127.0.0.1:8001` |
| Database Decoy | `127.0.0.1:8002` |
| HoneyTrace Backend API | `127.0.0.1:8003` |
| SSH Decoy | `127.0.0.1:2222` |
| HoneyTrace Frontend (Vite) | `127.0.0.1:5173` |

## Judge Demonstration Sequence
1. Open **HoneyTrace** (`http://127.0.0.1:5173`) and show **Honeypot Health** (`3 / 3` sensors online, `0` failures, `0` pending events).
2. Navigate to **Demo Mode** (`/demo`). Note the auto-generated `sim-demo-xxxxxxxx` simulation ID.
3. Browse **ShopKart** inside the embedded storefront iframe (normal browsing generates zero HoneyTrace noise events).
4. Click **Probe Sensitive Paths (D001)**, **Simulate Path Scan (D002)**, and **Simulate Suspicious DB Query (DB001)** (`executed=false` — zero real SQL executed).
5. Click **Refresh Incidents** → click **Investigate Incident →**.
6. Walk through **Attack Journey & MITRE** (`suspected` mappings) and **Threat Memory**.
7. Open **AI Investigation** and click **Analyze Incident** once (real Groq `openai/gpt-oss-120b` report persists in PostgreSQL).
8. Refresh the browser to show report history persistence.

## Switching Real AI Providers
HoneyTrace **never** silently substitutes another provider. To switch providers, update `AI_PROVIDER` and the corresponding API key in `backend\.env`, then restart:
- `groq` → `GROQ_API_KEY` (default model: `openai/gpt-oss-120b`, `GROQ_REASONING_EFFORT=low`)
- `openrouter` → `OPENROUTER_API_KEY` (default model: `openrouter/free`)
- `gemini` → `GEMINI_API_KEY` (default model: `gemini-2.5-flash`)
- `openai` → `OPENAI_API_KEY` (default model: `gpt-4o-mini`)
- `anthropic` → `ANTHROPIC_API_KEY` (default model: `claude-sonnet-5-6`)

## Troubleshooting
- **Port already in use:** Run `.\scripts\stop-honeytrace-demo.ps1` first or check `Get-NetTCPConnection -State Listen`.
- **Sensor shows offline:** Confirm `SENSOR_HEARTBEAT_TOKEN_*` in `backend\.env` matches the launcher environment (the launcher loads them automatically from `backend\.env` or uses dev defaults).
- **ShopKart offline banner inside Demo Mode:** Wait a few seconds and click **Retry**; check `logs\demo\shopkart.err.log`.
- **AI returns HTTP 429 / 503:** Wait briefly and retry manually, or switch to another configured real provider in `backend\.env`.
