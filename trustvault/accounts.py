from datetime import datetime, timedelta, timezone
from functools import lru_cache
from secrets import token_urlsafe
from uuid import uuid4

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from trustvault.models import LoginSession, RateBucket, User
from trustvault.security import SESSION_TTL
from trustvault.tokens import digest

PASSWORDS = PasswordHasher()
RATE_WINDOW = 300


@lru_cache(maxsize=1)
def dummy_hash():
    return PASSWORDS.hash(token_urlsafe(32))


def authenticate(db: Session, email: str, password: str):
    user = db.scalar(select(User).where(User.email == email))
    reference = dummy_hash()
    in_bounds = 12 <= len(password) <= 128
    try:
        matched = PASSWORDS.verify(
            user.password_hash if user else reference, password if in_bounds else "invalid-password"
        )
    except VerificationError:
        matched = False
    return user if matched and in_bounds else None


def take_attempt(db, action, client):
    window = int(datetime.now(timezone.utc).timestamp()) // RATE_WINDOW
    key = digest(f"{action}:{client}")
    query = insert(RateBucket).values(key=key, window=window, attempts=1)
    query = query.on_conflict_do_update(
        index_elements=[RateBucket.key, RateBucket.window],
        set_={"attempts": RateBucket.attempts + 1},
    ).returning(RateBucket.attempts)
    attempts = db.scalar(query)
    return attempts <= (8 if action == "login" else 5)


def register(db, email, password):
    query = (
        insert(User)
        .values(
            id=uuid4(),
            email=email,
            password_hash=PASSWORDS.hash(password),
            created_at=datetime.now(timezone.utc),
        )
        .on_conflict_do_nothing(index_elements=[User.email])
        .returning(User.id)
    )
    return db.scalar(query)


def end_session(db, token):
    if token:
        db.execute(delete(LoginSession).where(LoginSession.id_hash == digest(token)))


def new_session(db, user, old_token):
    end_session(db, old_token)
    now = datetime.now(timezone.utc)
    token = token_urlsafe(32)
    db.add(
        LoginSession(
            id_hash=digest(token),
            user_id=user.id,
            created_at=now,
            expires_at=now + timedelta(seconds=SESSION_TTL),
        )
    )
    return token
