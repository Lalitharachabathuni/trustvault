"""Write a new .env with random local-development credentials."""

import os
from pathlib import Path
from secrets import token_urlsafe


def main():
    owner_password = token_urlsafe(24)
    app_password = token_urlsafe(24)
    output = Path(".env")
    values = {
        "POSTGRES_PASSWORD": owner_password,
        "APP_DB_PASSWORD": app_password,
        "DATABASE_URL": f"postgresql+psycopg://trustvault_app:{app_password}@127.0.0.1:55432/vault",
        "MIGRATION_DATABASE_URL": (
            f"postgresql+psycopg://postgres:{owner_password}@127.0.0.1:55432/vault"
        ),
        "CSRF_SECRET": token_urlsafe(48),
        "SECURE_COOKIES": "false",
    }
    try:
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise SystemExit(".env already exists. Its current settings were kept.") from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        for key, value in values.items():
            file.write(f"{key}={value}\n")
    print("Created .env with local development settings.")


if __name__ == "__main__":
    main()
