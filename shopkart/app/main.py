"""FastAPI application entry point for ShopKart."""

from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.routes import api, pages

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="ShopKart",
    description="Mock e-commerce testing storefront for HoneyTrace",
    version="1.0.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(pages.router)
app.include_router(api.router)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse | HTMLResponse:
    """Return JSON errors for API routes and clean HTML errors for page routes."""
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.detail or "Request error"},
        )

    html = (
        f"<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
        f"<title>{exc.status_code} - ShopKart</title>"
        f"<link rel='stylesheet' href='/static/css/style.css'></head>"
        f"<body><main class='container error-page'>"
        f"<div class='error-card'>"
        f"<h1>{exc.status_code}</h1>"
        f"<p>{exc.detail or 'The requested page could not be found.'}</p>"
        f"<a class='btn btn-primary' href='/'>Back to ShopKart</a>"
        f"</div></main></body></html>"
    )
    return HTMLResponse(content=html, status_code=exc.status_code)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return structured validation errors without echoing sensitive inputs."""
    safe_errors = [
        {
            "field": " -> ".join(str(part) for part in err.get("loc", [])),
            "message": err.get("msg", "Invalid value"),
        }
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"error": "Invalid request payload", "details": safe_errors},
    )


@app.exception_handler(Exception)
async def unexpected_exception_handler(
    request: Request, exc: Exception
) -> JSONResponse:
    """Catch unhandled errors safely without exposing internal tracebacks."""
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "An unexpected server error occurred."},
    )
