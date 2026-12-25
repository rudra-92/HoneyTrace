"""HTML page routes rendered with Jinja2 templates."""

from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.data import ADMIN_STATS, PRODUCTS, USERS

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["pages"])


def _get_categories() -> list[str]:
    """Return sorted unique product categories."""
    return sorted({product["category"] for product in PRODUCTS})


@router.get("/", response_class=HTMLResponse)
def home_page(request: Request) -> HTMLResponse:
    """Render the ShopKart storefront homepage."""
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "products": PRODUCTS,
            "categories": _get_categories(),
            "active_page": "home",
        },
    )


@router.get("/products", response_class=HTMLResponse)
def products_page(request: Request) -> HTMLResponse:
    """Render the storefront focused on the product catalog."""
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "products": PRODUCTS,
            "categories": _get_categories(),
            "active_page": "products",
        },
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> HTMLResponse:
    """Render the simulated customer login page."""
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"active_page": "login"},
    )


@router.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request) -> HTMLResponse:
    """Render the fake admin dashboard with mock metrics and catalog data."""
    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "stats": ADMIN_STATS,
            "products": PRODUCTS,
            "users": USERS,
            "active_page": "admin",
        },
    )
