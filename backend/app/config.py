"""Configuration settings for Secure Device Authentication System."""

import os
import secrets
from pathlib import Path
from typing import Optional
from pydantic import BaseModel
from dotenv import load_dotenv

# Load .env file if present
env_path = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=env_path)

# Protocol constant (not configurable): AUTH_V2 evidence timestamps must be within
# this many seconds of server time, in either direction.
AUTH_TIMESTAMP_MAX_DRIFT_SECONDS = 30

# Admin key policy. These are public values (former hard-coded defaults and common
# placeholders), listed only so they can be rejected; they are not credentials.
MIN_ADMIN_API_KEY_LENGTH = 32
KNOWN_INSECURE_ADMIN_API_KEYS = frozenset({
    "dev-admin-auth-key-change-me",
    "change-me",
    "changeme",
})
ADMIN_KEY_HINT = (
    "Set ADMIN_API_KEY in backend/.env to a random value of at least "
    f"{MIN_ADMIN_API_KEY_LENGTH} characters, e.g. generated with: "
    'python -c "import secrets; print(secrets.token_urlsafe(32))"'
)


class Settings(BaseModel):
    app_name: str = "Secure Device Authentication System"
    app_env: str = os.getenv("APP_ENV", "development")
    app_host: str = os.getenv("APP_HOST", "127.0.0.1")
    app_port: int = int(os.getenv("APP_PORT", "8000"))

    # Challenge and session lifetimes in seconds
    challenge_expiry_seconds: int = int(os.getenv("CHALLENGE_EXPIRY_SECONDS", "60"))
    session_expiry_seconds: int = int(os.getenv("SESSION_EXPIRY_SECONDS", "300"))
    
    # Strict telemetry and event authorization requirement
    # When enabled (or in production), telemetry and audit endpoints require authentication
    require_telemetry_auth: bool = os.getenv("REQUIRE_TELEMETRY_AUTH", "false").lower() in ("true", "1", "yes")
    
    # CORS origins
    cors_origins: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000"
        ).split(",")
        if origin.strip()
    ]
    
    # Administrative API key to prevent arbitrary device registry modifications.
    # No fallback default: it must come from the environment / backend/.env.
    admin_api_key: Optional[str] = os.getenv("ADMIN_API_KEY") or None

    # Storage file paths. DB_PATH overrides the default (used by the test suite to
    # keep tests away from the real backend/secure_auth.db).
    db_path: Path = (
        Path(os.environ["DB_PATH"]) if os.getenv("DB_PATH")
        else Path(__file__).parent.parent / "secure_auth.db"
    )


settings = Settings()


def admin_api_key_problem(key: Optional[str]) -> Optional[str]:
    """Return why an admin key is unacceptable, or None if it is acceptable.

    The message never includes the key value.
    """
    if not key or not key.strip():
        return "ADMIN_API_KEY is missing or empty."
    if key.strip().lower() in KNOWN_INSECURE_ADMIN_API_KEYS:
        return "ADMIN_API_KEY is set to a published default/placeholder value."
    if len(key) < MIN_ADMIN_API_KEY_LENGTH:
        return f"ADMIN_API_KEY is shorter than {MIN_ADMIN_API_KEY_LENGTH} characters."
    return None


def validate_admin_api_key(key: Optional[str]) -> None:
    """Raise RuntimeError (with a clear, value-free message) if the admin key is unacceptable."""
    problem = admin_api_key_problem(key)
    if problem:
        raise RuntimeError(f"Refusing to start: {problem} {ADMIN_KEY_HINT}")


def admin_key_matches(provided: Optional[str]) -> bool:
    """Constant-time check of a presented admin key against the configured one.

    Never authenticates when the configured key is missing or fails policy, and
    never raises on unusual (e.g. non-ASCII) input.
    """
    configured = settings.admin_api_key
    if not provided or admin_api_key_problem(configured):
        return False
    return secrets.compare_digest(provided.encode("utf-8"), configured.encode("utf-8"))
