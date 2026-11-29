"""Configuration settings for Secure Device Authentication System."""

import os
from pathlib import Path
from pydantic import BaseModel
from dotenv import load_dotenv

# Load .env file if present
env_path = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=env_path)


class Settings(BaseModel):
    app_name: str = "Secure Device Authentication System"
    app_env: str = os.getenv("APP_ENV", "development")
    app_host: str = os.getenv("APP_HOST", "127.0.0.1")
    app_port: int = int(os.getenv("APP_PORT", "8000"))
    secret_key: str = os.getenv("SECRET_KEY", "dev-secret-device-auth-key-32bytes-long-now")
    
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
    
    # Administrative API key to prevent arbitrary device registry modifications
    admin_api_key: str = os.getenv("ADMIN_API_KEY", "dev-admin-auth-key-change-me")
    
    # Storage file paths. DB_PATH overrides the default (used by the test suite to
    # keep tests away from the real backend/secure_auth.db).
    db_path: Path = (
        Path(os.environ["DB_PATH"]) if os.getenv("DB_PATH")
        else Path(__file__).parent.parent / "secure_auth.db"
    )


settings = Settings()
