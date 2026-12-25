# HoneyTrace

**HoneyTrace** is a deception-based Security Operations Center (SOC) platform that pairs realistic local decoy services (HTTP, SSH, and simulated Database) with deterministic threat detection, cross-honeypot incident correlation, behavioral fingerprinting (**Threat Memory**), synthetic honeytokens, MITRE ATT&CK mapping, a **25-scenario Multi-Vector Attack Simulation Lab**, and **AI-assisted incident investigation** powered by real, configurable LLM providers.

---

## Architecture

```text
ShopKart (:8000) ──► embedded in Attack Simulation Lab / Demo Mode (:5173)
                           │
                           ▼ (loopback-only simulation runner / Vite proxies)
┌──────────────────────────────────────────────────────────────────────┐
│  decoys/http-honeypot (:8001)   ──┐                                  │
│  decoys/ssh-decoy     (:2222)   ──┼──► HoneyTrace Backend (:8003)    │
│  decoys/database-decoy(:8002)   ──┘    (FastAPI + SQLAlchemy 2.x)    │
└──────────────────────────────────────────────┬───────────────────────┘
                                               │
                                               ▼
                                    PostgreSQL (:5432)
                                    (honeytrace app DB)
                                               │
                                               ▼
                                   HoneyTrace Frontend (:5173)
                                   (React + Vite + TypeScript)
```

All services run locally on loopback (`127.0.0.1`) and follow a strict **Router → Service → Repository → PostgreSQL** backend architecture.

---

## Components

| Component | Path | Default Port | Description |
|---|---|---|---|
| **Backend API** | `backend/` | `8003` | FastAPI API, ingestion, detection, correlation, evidence, Threat Memory, honeytokens, AI investigation, health monitoring, and simulation runner |
| **Frontend SOC Console** | `frontend/` | `5173` | Monochrome enterprise SOC UI (Overview, Events, Alerts, Incidents, Attack Journey, Threat Memory, Honeytokens, Honeypot Health, Attack Simulation Lab, AI Provider Settings) |
| **ShopKart Storefront** | `shopkart/` | `8000` | Demo e-commerce storefront embedded inside HoneyTrace's Demo Mode tab |
| **HTTP Honeypot** | `decoys/http-honeypot/` | `8001` | Low-interaction HTTP decoy logging path probes, methods, headers, and simulation IDs |
| **SSH Decoy** | `decoys/ssh-decoy/` | `2222` | AsyncSSH low-interaction SSH decoy with fictional credentials and simulated shell |
| **Database Decoy** | `decoys/database-decoy/` | `8002` | Simulated database API (`simulation_no_real_db`, always `executed: false`, never connects to PostgreSQL) |

---

## Core Capabilities

- **Detection Engine (`backend/app/detection/`):**
  - **HTTP rules:** `D001` (Sensitive Path Access), `D002` (HTTP Path Scanning), `D003` (Auth Probing), `D004` (API Enumeration), `D005` (Config File Discovery), `D006` (Directory Traversal), `D007` (Suspicious HTTP Method), `D008` (Scanner User-Agent), `D009` (HTTP SQLi Pattern), `D010` (HTTP XSS Pattern).
  - **SSH rules:** `S001` (Repeated Auth Failures), `S002` (Unusual/Metachar Command), `S003` (Username Enumeration), `S004` (Privilege Escalation Probing), `S005` (Reconnaissance Command Sequence).
  - **Database rules:** `DB001` (Sensitive Table/Catalog Query), `DB002` (Destructive SQL / UNION Pattern), `DB003` (Schema Enumeration), `DB004` (Privilege Escalation), `DB005` (Bulk Extraction Pattern).
  - **Honeytokens:** `HTK001` (`critical` deception tripwire).
- **Cross-Honeypot Incident Correlation:** Correlates alerts across distinct honeypots from the same source IP and time window (`CORRELATION_WINDOW_MINUTES`, default `10`).
- **Evidence Collection Layer:** Bounded, sanitized, chronologically ordered incident evidence packages (`GET /api/v1/incidents/{id}/evidence`).
- **MITRE ATT&CK Mapping:** Deterministic local catalog (`app/detection/mitre.py`). All automated rule mappings carry `mapping_status="suspected"` with explicit caveats; ambiguous rules remain explicitly unmapped.
- **Behavioral Fingerprinting (Threat Memory):** Deterministic feature extraction and weighted similarity scoring across sessions (including cross-IP relationships) without claiming attacker attribution.
- **Synthetic Honeytokens:** HMAC-SHA256 hashed synthetic tokens (`htk_sim_...`); plaintext is displayed once at creation and redacted before event persistence.
- **Attack Simulation Lab (`/demo`):** 25 real loopback-only attack scenarios (10 HTTP, 7 SSH via `asyncssh`, 8 simulated Database) with individual/bulk selection, execution history, and embedded ShopKart storefront tab.
- **Honeypot Health Monitoring:** Authenticated per-sensor heartbeats, online/offline status, forwarding failure counters, and pending queue counts.
- **AI-Assisted Investigation (No Mock AI):** Strictly validated structured JSON reports persisted in PostgreSQL with full evidence-reference verification, prompt-injection isolation (`<UNTRUSTED_EVIDENCE_JSON>`), secret redaction, and explicit provider/model selection.

---

## Supported AI Providers

Configure only the provider(s) you intend to use in `backend/.env` (never commit real keys):

| Provider ID | Env Variable | Default Model | Notes |
|---|---|---|---|
| `groq` | `GROQ_API_KEY` | `openai/gpt-oss-120b` | Fast strict `json_schema` support (`GROQ_REASONING_EFFORT=low`) |
| `nvidia` | `NVIDIA_API_KEY` | `nvidia/nemotron-3.5-super-vl-120b-a12b` | Selectable verified callable models: `nvidia/nemotron-3.5-super-vl-120b-a12b`, `nvidia/nemotron-3.5-lightning-30b-a3b`, `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` (`NVIDIA_TIMEOUT_SECONDS=120`) |
| `openrouter` | `OPENROUTER_API_KEY` | `openrouter/free` | OpenAI-compatible router |
| `gemini` | `GEMINI_API_KEY` | `gemini-2.5-flash` | Google Gemini API |
| `openai` | `OPENAI_API_KEY` | `gpt-4o-mini` | OpenAI API |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-6` | Anthropic Messages API |

There is **no mock AI provider**, no silent fallback, and no automatic provider switching on failure. Default provider/model selection from `/ai-settings` persists non-secret metadata to `backend/data/ai_preferences.json` without modifying `.env`.

---

## Setup & Installation

### Prerequisites
- Python 3.11+ (Windows PowerShell recommended for included launcher scripts)
- Node.js 18+ and `npm`
- PostgreSQL 15+ running on `127.0.0.1:5432`

### 1. PostgreSQL Setup
Create the application database and user (separate from the simulated database decoy):
```sql
CREATE DATABASE honeytrace;
CREATE USER honeytrace WITH PASSWORD '<your-strong-password>';
GRANT ALL PRIVILEGES ON DATABASE honeytrace TO honeytrace;
```

### 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
# Edit backend\.env with your DATABASE_URL and desired AI provider key
.\.venv\Scripts\python.exe -m alembic upgrade head
```

### 3. ShopKart Setup
```powershell
cd ..\shopkart
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Decoy Dependencies
```powershell
python -m pip install -r ..\decoys\http-honeypot\requirements.txt
python -m pip install -r ..\decoys\ssh-decoy\requirements.txt
python -m pip install -r ..\decoys\database-decoy\requirements.txt
```

### 5. Frontend Setup
```powershell
cd ..\frontend
npm install
```

---

## Running the Complete Demo

Start all 6 services (PostgreSQL must already be running on `127.0.0.1:5432`):

```powershell
.\scripts\start-honeytrace-demo.ps1
```

Open:
- **SOC Console:** `http://127.0.0.1:5173/`
- **Attack Simulation Lab:** `http://127.0.0.1:5173/demo`
- **AI Provider Settings:** `http://127.0.0.1:5173/ai-settings`
- **Backend API Docs:** `http://127.0.0.1:8003/docs`

Stop all launcher-managed services:
```powershell
.\scripts\stop-honeytrace-demo.ps1
```

*(Note: Always start ShopKart via `shopkart\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000`.)*

---

## Running Tests

Backend (from `backend/`):
```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Frontend (from `frontend/`):
```powershell
npm run typecheck
npm run build
```

---

## Security & Scope Limitations

- **Loopback-only simulations:** The Attack Simulation Runner enforces `assert_loopback_decoy_target()`, restricting traffic strictly to `127.0.0.1:8001`, `127.0.0.1:2222`, and `127.0.0.1:8002`. External hosts and PostgreSQL (`5432`) are blocked.
- **No host command execution / no real SQL execution:** The SSH decoy emulates a restricted shell; the database decoy inspects SQL with regex/string rules only (`executed: false`).
- **Analytical caveats:** Automated MITRE ATT&CK mappings are always `suspected` (never confirmed attribution). Behavioral similarity in Threat Memory never proves two sessions share the same actor.
- **Demo/local authentication posture:** HoneyTrace is built as a local/controlled hackathon SOC platform; deploy behind proper authentication, TLS, and strong production secrets (`HONEYTOKEN_HMAC_SECRET`, `SENSOR_HEARTBEAT_TOKEN_*`) before exposing beyond localhost.
