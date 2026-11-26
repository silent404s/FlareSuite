"""Sanitized Error Handling for FlareSuite API and network calls."""

import re
from typing import Optional, List, Dict, Any


def sanitize_message(msg: str) -> str:
    """Masks tokens, secrets, emails, and sensitive keys from error messages."""
    if not msg:
        return ""
    # Mask Bearer tokens
    msg = re.sub(r'Bearer\s+[A-Za-z0-9_-]+', 'Bearer [REDACTED]', msg, flags=re.IGNORECASE)
    # Mask API keys
    msg = re.sub(r'(?:api[-_]?key|token)[=:\s]+["\']?[A-Za-z0-9_-]{8,}["\']?', 'token=[REDACTED]', msg, flags=re.IGNORECASE)
    # Mask email patterns
    msg = re.sub(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', '[EMAIL]', msg)
    return msg


class FlareSuiteError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None, errors: Optional[List[Dict[str, Any]]] = None):
        sanitized = sanitize_message(message)
        super().__init__(sanitized)
        self.message = sanitized
        self.status_code = status_code
        self.errors = errors or []


class AuthenticationError(FlareSuiteError):
    pass


class ForbiddenError(FlareSuiteError):
    pass


class NotFoundError(FlareSuiteError):
    pass


class RateLimitError(FlareSuiteError):
    def __init__(
        self,
        message: str = "Batas permintaan Cloudflare API tercapai (HTTP 429).",
        retry_after: Optional[int] = None,
    ):
        self.retry_after = retry_after
        if retry_after is not None:
            message = f"{message} Coba lagi dalam {retry_after} detik."
        super().__init__(message, status_code=429)


class ApiError(FlareSuiteError):
    pass


class NetworkError(FlareSuiteError):
    pass


class ValidationError(FlareSuiteError):
    pass
