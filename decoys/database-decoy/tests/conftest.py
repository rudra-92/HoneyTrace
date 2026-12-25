"""Pytest configuration ensuring existing unit tests do not hit live HoneyTrace."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def disable_live_forwarding_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep live HTTP forwarding disabled unless a forwarding test enables it."""
    monkeypatch.setenv("HONEYTRACE_FORWARD_ENABLED", "false")
