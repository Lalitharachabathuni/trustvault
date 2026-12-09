import hashlib
import hmac
import re
import secrets

SESSION_TOKEN = re.compile(r"[a-zA-Z0-9_-]{43}")
CSRF_TOKEN = re.compile(r"[a-zA-Z0-9_-]{43}\.[a-f0-9]{64}")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def sign(secret: str, session: str, nonce: str) -> str:
    return hmac.digest(secret.encode(), f"{session}.{nonce}".encode(), "sha256").hex()


def csrf_token(secret: str, session: str) -> str:
    nonce = secrets.token_urlsafe(32)
    return f"{nonce}.{sign(secret, session, nonce)}"


def valid_csrf(secret: str, session: str, cookie: str, submitted: str) -> bool:
    if not CSRF_TOKEN.fullmatch(cookie) or not CSRF_TOKEN.fullmatch(submitted):
        return False
    if not hmac.compare_digest(cookie, submitted):
        return False
    nonce, signature = cookie.split(".")
    return hmac.compare_digest(signature, sign(secret, session, nonce))
