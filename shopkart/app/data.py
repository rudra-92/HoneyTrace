"""Mock product, user, and dashboard data for ShopKart.

All records are completely fictional and intended solely for local
testing and HoneyTrace simulation environments.
"""

from typing import Any

PRODUCTS: list[dict[str, Any]] = [
    {
        "id": 1,
        "name": "AeroPulse Wireless Headphones",
        "category": "Audio",
        "price": 149.99,
        "stock": 28,
        "rating": 4.8,
        "badge": "Best Seller",
        "image": "/static/images/headphones.svg",
        "description": (
            "Over-ear Bluetooth 5.3 headphones with adaptive noise cancellation, "
            "40-hour battery life, and memory-foam ear cushions."
        ),
    },
    {
        "id": 2,
        "name": "KeyCraft TKL Mechanical Keyboard",
        "category": "Peripherals",
        "price": 119.00,
        "stock": 17,
        "rating": 4.7,
        "badge": "Popular",
        "image": "/static/images/keyboard.svg",
        "description": (
            "Compact tenkeyless mechanical keyboard with hot-swappable tactile "
            "switches, aluminum top plate, and subtle white backlighting."
        ),
    },
    {
        "id": 3,
        "name": "ChronoFit Smart Watch S2",
        "category": "Wearables",
        "price": 199.50,
        "stock": 14,
        "rating": 4.6,
        "badge": "New",
        "image": "/static/images/smartwatch.svg",
        "description": (
            "AMOLED fitness and notification watch with 7-day battery, GPS "
            "tracking, and water resistance up to 50 meters."
        ),
    },
    {
        "id": 4,
        "name": "GlidePro Ergonomic Mouse",
        "category": "Peripherals",
        "price": 59.99,
        "stock": 42,
        "rating": 4.5,
        "badge": None,
        "image": "/static/images/mouse.svg",
        "description": (
            "Sculpted wireless mouse with dual-mode Bluetooth/2.4GHz connectivity, "
            "quiet micro-switches, and adjustable DPI up to 4000."
        ),
    },
    {
        "id": 5,
        "name": "DockHub 8-in-1 USB-C Adapter",
        "category": "Accessories",
        "price": 49.00,
        "stock": 55,
        "rating": 4.7,
        "badge": "Value Pick",
        "image": "/static/images/usbc-hub.svg",
        "description": (
            "Machined aluminum USB-C hub featuring 4K HDMI output, 100W pass-through "
            "charging, Gigabit Ethernet, and dual SD card readers."
        ),
    },
    {
        "id": 6,
        "name": "VaultDrive 1TB Portable SSD",
        "category": "Storage",
        "price": 109.99,
        "stock": 21,
        "rating": 4.9,
        "badge": "Top Rated",
        "image": "/static/images/ssd.svg",
        "description": (
            "Pocket-sized NVMe external solid-state drive delivering up to 1050 MB/s "
            "transfer speeds with shock-resistant anodized casing."
        ),
    },
    {
        "id": 7,
        "name": "Lumina 1080p Studio Webcam",
        "category": "Accessories",
        "price": 74.50,
        "stock": 33,
        "rating": 4.4,
        "badge": None,
        "image": "/static/images/webcam.svg",
        "description": (
            "Full HD 60fps webcam with dual noise-reducing microphones, auto light "
            "correction, and an integrated magnetic privacy shutter."
        ),
    },
    {
        "id": 8,
        "name": "ElevaDesk Aluminum Laptop Stand",
        "category": "Workspace",
        "price": 44.99,
        "stock": 60,
        "rating": 4.6,
        "badge": None,
        "image": "/static/images/laptop-stand.svg",
        "description": (
            "Foldable ventilated riser crafted from brushed aluminum to lift "
            "11-to-17 inch laptops to an ergonomic eye-level angle."
        ),
    },
]

# Entirely fictional user profiles without passwords or sensitive credentials.
USERS: list[dict[str, Any]] = [
    {
        "id": 101,
        "name": "Maya Lin",
        "email": "maya.lin@example.test",
        "role": "customer",
        "status": "active",
        "joined_at": "2025-03-14",
        "orders_count": 6,
    },
    {
        "id": 102,
        "name": "Jonas Patel",
        "email": "jonas.patel@example.test",
        "role": "customer",
        "status": "active",
        "joined_at": "2025-06-02",
        "orders_count": 3,
    },
    {
        "id": 103,
        "name": "Elena Novak",
        "email": "elena.novak@example.test",
        "role": "editor",
        "status": "active",
        "joined_at": "2024-11-19",
        "orders_count": 11,
    },
    {
        "id": 104,
        "name": "Marcus Vance",
        "email": "marcus.vance@example.test",
        "role": "customer",
        "status": "inactive",
        "joined_at": "2025-01-28",
        "orders_count": 1,
    },
    {
        "id": 105,
        "name": "Priya Nair",
        "email": "priya.nair@example.test",
        "role": "viewer",
        "status": "active",
        "joined_at": "2026-02-09",
        "orders_count": 4,
    },
]

ADMIN_STATS: dict[str, Any] = {
    "monthly_revenue": "$48,920",
    "revenue_delta": "+14.2% vs last month",
    "total_orders": 412,
    "orders_delta": "+9.8% vs last month",
    "active_customers": len([u for u in USERS if u["status"] == "active"]),
    "total_products": len(PRODUCTS),
    "low_stock_count": len([p for p in PRODUCTS if p["stock"] < 20]),
}
