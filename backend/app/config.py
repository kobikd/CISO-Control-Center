from functools import lru_cache
from pydantic import field_validator
from pydantic_settings import BaseSettings

_WEAK_SECRET_KEYS = {
    "dev-secret-change-me",
    "change-me-to-a-random-64-char-string",
}


class Settings(BaseSettings):
    database_url: str = "mysql+asyncmy://ccc:ccc@localhost:3306/ccc"
    redis_url: str = "redis://localhost:6379/0"
    secret_key: str = "dev-secret-change-me"
    google_client_id: str = ""
    google_client_secret: str = ""
    microsoft_client_id: str = ""
    microsoft_client_secret: str = ""
    oauth_redirect_base: str = "http://localhost:8000"
    session_ttl_hours: int = 24
    db_echo: bool = False
    dev_auth_bypass: bool = False
    screenshots_dir: str = "/app/screenshots"

    model_config = {"env_file": ".env", "extra": "ignore"}

    @field_validator("secret_key")
    @classmethod
    def secret_key_must_not_be_default(cls, v: str) -> str:
        if v in _WEAK_SECRET_KEYS:
            import warnings
            warnings.warn(
                "SECRET_KEY is set to a known weak default. "
                "Generate a strong key with: python -c \"import secrets; print(secrets.token_hex(32))\"",
                stacklevel=2,
            )
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()
