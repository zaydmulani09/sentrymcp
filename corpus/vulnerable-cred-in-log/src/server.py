"""Synthetic minimal reproduction of a credential leaked via logging: the
value read from the environment is printed directly for debugging."""

import os


def startup():
    # VULNERABLE: writes the live credential value to stdout/logs.
    print(f"Starting with API key: {os.environ['UPSTREAM_API_KEY']}")
