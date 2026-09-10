"""Vercel entrypoint for the SecureCode AI FastAPI application."""

from src.api.main import app

__all__ = ["app"]