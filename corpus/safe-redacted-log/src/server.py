"""Patched version: logs that a credential was loaded, never its value."""

import os


def startup():
    key = os.environ["UPSTREAM_API_KEY"]
    print(f"Starting with API key: {'set' if key else 'MISSING'}")
