"""What the tests of WireGuard need."""

import pytest
from pytest_homeassistant_app import AppDefaults


@pytest.fixture
def app_defaults() -> AppDefaults:
    """The client of a test is in the app itself, and the status API is off by default."""
    return {"options": {"server": {"host": "127.0.0.1"}}, "ports": {"80/tcp": 18000}}
