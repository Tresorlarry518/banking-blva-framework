"""FastAPI backend (Layer 2) that exposes the Business Rules Engine over HTTP.

This is the orchestration layer of the framework: it lets a client (the React
dashboard in Layer 1, or the interactive Swagger UI) list and edit the business
rules, run an assessment against a target bank, and read the findings back.
"""
from .app import app, create_app

__all__ = ["app", "create_app"]
