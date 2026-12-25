"""Fictional decoy routes for the low-interaction HTTP honeypot.

Every route returns static, harmless placeholder HTML or JSON data.
No real authentication, file access, command execution, or secrets exist here.
"""

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, JSONResponse

router = APIRouter()


def _render_decoy_page(title: str, heading: str, body_html: str) -> str:
    """Wrap decoy HTML content in a clean, minimal page template."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style>
    body {{ font-family: Arial, sans-serif; background: #f4f6f9; color: #1e293b; margin: 0; padding: 2rem; }}
    .card {{ max-width: 680px; margin: 2rem auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 2rem; }}
    h1 {{ margin-top: 0; font-size: 1.5rem; }}
    nav a {{ margin-right: 1rem; color: #2563eb; text-decoration: none; }}
    .field {{ margin-bottom: 1rem; }}
    label {{ display: block; font-weight: bold; margin-bottom: 0.35rem; }}
    input {{ width: 100%; padding: 0.55rem; border: 1px solid #cbd5e1; border-radius: 6px; box-sizing: border-box; }}
    button {{ padding: 0.6rem 1.2rem; background: #2563eb; color: #ffffff; border: none; border-radius: 6px; cursor: pointer; }}
    .muted {{ color: #64748b; font-size: 0.9rem; }}
  </style>
</head>
<body>
  <div class="card">
    <nav>
      <a href="/">Home</a>
      <a href="/login">Login</a>
      <a href="/dashboard">Dashboard</a>
      <a href="/admin">Admin</a>
    </nav>
    <hr />
    <h1>{heading}</h1>
    {body_html}
  </div>
</body>
</html>"""


@router.get("/", response_class=HTMLResponse)
def fake_landing_page() -> HTMLResponse:
    """Fake website landing page."""
    html = _render_decoy_page(
        title="Northstar Portal",
        heading="Welcome to Northstar Internal Portal",
        body_html=(
            "<p>Operations portal for regional inventory and service status.</p>"
            "<p class='muted'>System release v2.4.1-sim | Status: Online</p>"
        ),
    )
    return HTMLResponse(content=html)


@router.get("/login", response_class=HTMLResponse)
def fake_login_page() -> HTMLResponse:
    """Fake login page (static decoy UI; no real authentication exists)."""
    html = _render_decoy_page(
        title="Sign In - Northstar Portal",
        heading="Portal Sign In",
        body_html="""
        <p class="muted">Enter your organization username and password to continue.</p>
        <form action="/login" method="get">
          <div class="field">
            <label for="username">Username</label>
            <input id="username" name="username" type="text" placeholder="operator@example.invalid" />
          </div>
          <div class="field">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" placeholder="••••••••" />
          </div>
          <button type="submit">Sign In</button>
        </form>
        """,
    )
    return HTMLResponse(content=html)


@router.get("/admin", response_class=HTMLResponse)
def fake_admin_panel() -> HTMLResponse:
    """Fake administrative panel decoy."""
    html = _render_decoy_page(
        title="Admin Console - Northstar Portal",
        heading="Administration Console",
        body_html=(
            "<p>Administrative maintenance window is active (read-only decoy mode).</p>"
            "<ul>"
            "<li>Cluster Node: sim-node-01</li>"
            "<li>Pending Tasks: 3 scheduled jobs</li>"
            "<li>Audit State: Active</li>"
            "</ul>"
        ),
    )
    return HTMLResponse(content=html)


@router.get("/dashboard", response_class=HTMLResponse)
def fake_dashboard() -> HTMLResponse:
    """Fake operational dashboard decoy."""
    html = _render_decoy_page(
        title="Dashboard - Northstar Portal",
        heading="Operations Dashboard",
        body_html=(
            "<p>Fictional service overview:</p>"
            "<ul>"
            "<li>Active Workers: 4 (simulated)</li>"
            "<li>Queued Reports: 12</li>"
            "<li>Last Sync: 2026-01-15T09:30:00Z</li>"
            "</ul>"
        ),
    )
    return HTMLResponse(content=html)


@router.get("/api/users")
def fake_users_api() -> JSONResponse:
    """Fake users API returning fictional non-sensitive records."""
    return JSONResponse(
        content={
            "service": "northstar-directory-sim",
            "users": [
                {
                    "id": 1,
                    "username": "alex.mercer",
                    "role": "analyst",
                    "status": "active",
                },
                {
                    "id": 2,
                    "username": "samira.khan",
                    "role": "operator",
                    "status": "active",
                },
                {
                    "id": 3,
                    "username": "devon.brooks",
                    "role": "viewer",
                    "status": "inactive",
                },
            ],
        }
    )


@router.get("/api/config")
def fake_config_api() -> JSONResponse:
    """Fake configuration API returning harmless fictional settings."""
    return JSONResponse(
        content={
            "environment": "staging-decoy",
            "region": "local-sim-1",
            "debug_mode": False,
            "telemetry_enabled": True,
            "feature_flags": {
                "beta_portal": False,
                "legacy_export": True,
            },
        }
    )


@router.get("/backup")
def fake_backup_endpoint() -> JSONResponse:
    """Fake backup metadata endpoint returning fictional archive entries."""
    return JSONResponse(
        content={
            "status": "simulated_archive_listing",
            "message": "Snapshot metadata is mocked for local testing.",
            "archives": [
                {
                    "name": "mock-snapshot-2026-01-01.tar.gz",
                    "size_mb": 14.2,
                    "available": False,
                },
                {
                    "name": "mock-snapshot-2026-01-08.tar.gz",
                    "size_mb": 15.8,
                    "available": False,
                },
            ],
        }
    )
