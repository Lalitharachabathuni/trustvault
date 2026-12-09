import os
from dataclasses import dataclass

from dotenv import load_dotenv


def database_url(value: str) -> str:
    scheme, separator, address = value.partition("://")
    if separator and scheme in {"postgres", "postgresql", "postgresql+psycopg"}:
        return "postgresql+psycopg://" + address
    raise ValueError("A PostgreSQL connection URL is required")


@dataclass(frozen=True)
class Settings:
    database: str
    secret: str
    secure_cookies: bool = True

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        secret = os.environ["CSRF_SECRET"]
        if len(secret) < 32:
            raise ValueError("CSRF_SECRET must be at least 32 characters")
        secure = os.getenv("SECURE_COOKIES", "true").lower()
        if secure not in {"true", "false"}:
            raise ValueError("SECURE_COOKIES must be true or false")
        # Neon CLI env pulls refresh DATABASE_URL with the provisioning role.
        # A linked checkout must use the separately provisioned runtime login.
        key = "TRUSTVAULT_DATABASE_URL" if os.getenv("NEON_BRANCH_ID") else "DATABASE_URL"
        return cls(database_url(os.environ[key]), secret, secure == "true")
