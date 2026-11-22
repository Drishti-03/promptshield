"""
PromptShield Security Module
Implements authentication via X-API-Key header, sliding-window rate limiting,
security headers middleware, and CORS configuration (Hard Rule 8).
"""

import time
import os
from typing import Dict, List
from collections import defaultdict
from fastapi import Request, Header, HTTPException, FastAPI
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

load_dotenv()

# In-memory sliding-window rate limiter per client IP
_rate_counters: Dict[str, List[float]] = defaultdict(list)
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX = 60     # max requests per window


def check_rate_limit(client_ip: str) -> None:
    """Enforces sliding-window rate limiting per client IP."""
    now = time.monotonic()
    # Evict timestamps older than the sliding window
    _rate_counters[client_ip] = [t for t in _rate_counters[client_ip] if now - t < RATE_LIMIT_WINDOW]
    if len(_rate_counters[client_ip]) >= RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({RATE_LIMIT_MAX} requests per {RATE_LIMIT_WINDOW}s). Please slow down."
        )
    _rate_counters[client_ip].append(now)


def clear_rate_limits():
    """Resets in-memory rate limits (useful for testing)."""
    _rate_counters.clear()


def verify_api_key(
    request: Request,
    x_api_key: str = Header(default="", alias="X-API-Key")
) -> str:
    """
    FastAPI dependency validating the X-API-Key header against the API_KEY environment variable.
    Also executes rate-limit checks per client IP.
    """
    expected_key = os.getenv("API_KEY", "")

    # If API_KEY is set in environment, require matching X-API-Key header
    if expected_key:
        if not x_api_key or x_api_key != expected_key:
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: Missing or invalid X-API-Key header."
            )

    # Enforce rate limiting
    client_ip = request.client.host if request.client else "127.0.0.1"
    check_rate_limit(client_ip)

    return x_api_key


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds standard cybersecurity headers to every HTTP response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response


def configure_security(app: FastAPI):
    """Configures CORS and security headers middleware on a FastAPI instance."""
    # 1. Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 2. Add Security Headers middleware
    app.add_middleware(SecurityHeadersMiddleware)
