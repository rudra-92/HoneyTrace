"""JSON API endpoints for ShopKart."""

import re
from typing import Any

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.data import PRODUCTS, USERS

router = APIRouter(prefix="/api", tags=["api"])

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LoginRequest(BaseModel):
    """Schema for simulated login requests."""

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=256)


@router.get("/products")
def list_products(
    q: str | None = Query(default=None, description="Optional search term"),
    category: str | None = Query(default=None, description="Optional category filter"),
) -> dict[str, Any]:
    """Return mock products, optionally filtered by search query or category."""
    results = PRODUCTS

    if category and category.lower() != "all":
        cat_lower = category.strip().lower()
        results = [p for p in results if p["category"].lower() == cat_lower]

    if q and q.strip():
        term = q.strip().lower()
        results = [
            p
            for p in results
            if term in p["name"].lower()
            or term in p["description"].lower()
            or term in p["category"].lower()
        ]

    return {"count": len(results), "products": results}


@router.get("/products/{product_id}")
def get_product(product_id: int) -> dict[str, Any]:
    """Return a single mock product by its ID."""
    if product_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Product ID must be a positive integer.",
        )

    for product in PRODUCTS:
        if product["id"] == product_id:
            return product

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Product with id {product_id} was not found.",
    )


@router.get("/users")
def list_users() -> dict[str, Any]:
    """Return mock user profiles without any sensitive credentials."""
    return {"count": len(USERS), "users": USERS}


@router.post("/login")
def simulated_login(payload: LoginRequest) -> dict[str, Any]:
    """Simulate a login attempt without storing, logging, or verifying passwords."""
    clean_email = payload.email.strip().lower()
    has_password = bool(payload.password.strip())

    if not EMAIL_PATTERN.match(clean_email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a valid email address.",
        )

    if not has_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password field cannot be blank.",
        )

    # Intentionally do not store, inspect, log, or echo the submitted password.
    return {
        "status": "simulated",
        "authenticated": False,
        "email": clean_email,
        "message": (
            f"Simulated login accepted for {clean_email}. "
            "No real session was created and no password was stored."
        ),
    }
