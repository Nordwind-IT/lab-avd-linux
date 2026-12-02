"""Keep the identity broker out of tests unless a test turns it on."""

import pytest


@pytest.fixture(autouse=True)
def no_identity_broker(monkeypatch):
    monkeypatch.setenv("AVD_BROKER", "0")
