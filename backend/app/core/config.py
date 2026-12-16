from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.version import APP_VERSION


class Settings(BaseSettings):
    API_V1_STR: str = "/api/v1"
    PROJECT_NAME: str = "SentinalScan"
    VERSION: str = APP_VERSION
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    
    # Security
    API_KEY: str = ""
    SECRET_KEY: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 8 
    
    # CORS — restrict to known dev origins by default
    BACKEND_CORS_ORIGINS: list[str] = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
    ]

    @field_validator("BACKEND_CORS_ORIGINS", mode="before")
    def assemble_cors_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",")]
        elif isinstance(v, (list, str)):
            return v
        raise ValueError(v)

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    # Security & Rate Limiting
    ENABLE_DOCS: bool = True
    MAX_REQUEST_BODY_BYTES: int = 1_048_576
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    RATE_LIMIT_REQUESTS_PER_WINDOW: int = 120
    RATE_LIMIT_SCAN_STARTS_PER_WINDOW: int = 10
    RATE_LIMIT_AUTH_FAILURES_PER_WINDOW: int = 10

    # Scanner Defaults
    DEFAULT_MAX_PAGES: int = 50
    DEFAULT_WORKERS: int = 5
    DEFAULT_TIMEOUT: int = 15
    USER_AGENT: str = f"SentinalScan/{APP_VERSION}"
    SCAN_POLICY_DB: str = str(Path(__file__).resolve().parents[2] / "data" / "scan-policy.sqlite3")
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8", 
        env_prefix="SENTINAL_",
        case_sensitive=True,
        extra="ignore"
    )

settings = Settings()
