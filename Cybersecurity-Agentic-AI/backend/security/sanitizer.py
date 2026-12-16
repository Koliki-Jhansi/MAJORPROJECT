"""Centralized exception and log sanitization to prevent credential or token leakage."""

import re

_DSN_PATTERN = re.compile(
    r"(?i)\b(?:postgresql(?:\+\w+)?|postgres|mysql(?:\+\w+)?|mssql(?:\+\w+)?|oracle(?:\+\w+)?|redis|mongodb(?:\+srv)?)"
    r"://[^\s'\"<>]+"
)
_URL_CREDS_PATTERN = re.compile(r"(?i)(https?://)([^:@\s/]+):([^@\s/]+)@")
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_API_KEY_TOKEN_PATTERN = re.compile(
    r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xoxb-[A-Za-z0-9-]+)\b"
)
_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|jwt_secret_key|api_key|apikey|access_token|refresh_token|token|authorization)"
    r"\s*([=:])\s*(['\"]?)[^\s,'\";&}]+\3"
)
_URL_QUERY_SECRET_PATTERN = re.compile(
    r"(?i)([?&](?:api_key|apikey|token|access_token|key|password|secret)=)[^&\s'\"]+"
)

MAX_SANITIZED_ERROR_LENGTH = 300


def sanitize_text(raw_text: str | None) -> str:
    """Redact passwords, JWTs, API keys, DSNs, and sensitive URL parameters from text."""
    if not raw_text:
        return ""

    cleaned = str(raw_text)
    cleaned = _DSN_PATTERN.sub("[REDACTED_DSN]", cleaned)
    cleaned = _URL_CREDS_PATTERN.sub(r"\1[REDACTED_CREDS]@", cleaned)
    cleaned = _URL_QUERY_SECRET_PATTERN.sub(r"\1[REDACTED]", cleaned)
    cleaned = _JWT_PATTERN.sub("[REDACTED_JWT]", cleaned)
    cleaned = _BEARER_PATTERN.sub("Bearer [REDACTED_TOKEN]", cleaned)
    cleaned = _API_KEY_TOKEN_PATTERN.sub("[REDACTED_API_KEY]", cleaned)
    cleaned = _KV_SECRET_PATTERN.sub(r"\1\2[REDACTED]", cleaned)

    # Collapse newlines/excess whitespace and bound length to avoid dumping large payloads.
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > MAX_SANITIZED_ERROR_LENGTH:
        cleaned = cleaned[: MAX_SANITIZED_ERROR_LENGTH - 3] + "..."
    return cleaned


def sanitize_exception(exc: BaseException, prefix: str | None = None) -> str:
    """Format an exception safely while preserving exception type and redacting secrets."""
    exc_type = type(exc).__name__
    msg = sanitize_text(str(exc))
    if prefix:
        return f"{prefix} ({exc_type}): {msg}" if msg else f"{prefix} ({exc_type})"
    return f"{exc_type}: {msg}" if msg else exc_type
