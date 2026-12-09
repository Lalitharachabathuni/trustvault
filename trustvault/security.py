from datetime import datetime, timezone
from secrets import token_urlsafe

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse

from trustvault.inputs import MAX_REQUEST
from trustvault.models import LoginSession, User
from trustvault.tokens import SESSION_TOKEN, csrf_token, digest, valid_csrf

SESSION_TTL = 12 * 60 * 60


class RequestProtection:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        nonce = token_urlsafe(18)
        scope.setdefault("state", {})["style_nonce"] = nonce

        async def send_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if "Content-Security-Policy" not in headers:
                    headers["Content-Security-Policy"] = (
                        f"default-src 'none'; style-src 'nonce-{nonce}'; "
                        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
                    )
                headers["X-Frame-Options"] = "DENY"
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Cache-Control"] = "no-store"
            await send(message)

        # Bound the complete request before the multipart parser touches the file.
        if scope["method"] == "POST":
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > MAX_REQUEST:
                    response = PlainTextResponse("Request is too large.", 413)
                    return await response(scope, receive, send_headers)
                body.extend(chunk)
                if not message.get("more_body"):
                    break

            sent_body = False

            async def replay():
                nonlocal sent_body
                if sent_body:
                    return await receive()
                sent_body = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            return await self.app(scope, replay, send_headers)
        return await self.app(scope, receive, send_headers)


def get_db(request: Request):
    with Session(request.app.state.engine) as db:
        yield db


Db = Depends(get_db)


def cookie_name(request, base):
    return "__Host-" + base if request.app.state.settings.secure_cookies else base


def session_id(request):
    value = request.cookies.get(cookie_name(request, "tv-session"), "")
    return value if SESSION_TOKEN.fullmatch(value) else ""


def set_cookie(request, response, base, value):
    response.set_cookie(
        cookie_name(request, base),
        value,
        max_age=SESSION_TTL,
        httponly=True,
        secure=request.app.state.settings.secure_cookies,
        samesite="lax",
    )


def clear_cookie(request, response, base):
    response.delete_cookie(
        cookie_name(request, base),
        httponly=True,
        secure=request.app.state.settings.secure_cookies,
        samesite="lax",
    )


def current_user(request: Request, db: Session = Db):
    token = session_id(request)
    if not token:
        return None
    return db.scalar(
        select(User)
        .join(LoginSession, LoginSession.user_id == User.id)
        .where(
            LoginSession.id_hash == digest(token),
            LoginSession.expires_at > datetime.now(timezone.utc),
        )
    )


def require_user(user=Depends(current_user)):
    if user is None:
        raise HTTPException(401)
    return user


async def form_fields(request: Request):
    async with request.form(max_files=1, max_fields=10, max_part_size=4096) as form:
        yield form


def form_text(form, key):
    value = form.get(key)
    return value if isinstance(value, str) else ""


def csrf_ok(request, submitted):
    cookie = request.cookies.get(cookie_name(request, "tv-csrf"), "")
    return valid_csrf(request.app.state.settings.secret, session_id(request), cookie, submitted)


def page_token(request, response):
    token = request.cookies.get(cookie_name(request, "tv-csrf"), "")
    if not csrf_ok(request, token):
        token = csrf_token(request.app.state.settings.secret, session_id(request))
        set_cookie(request, response, "tv-csrf", token)
    return token
