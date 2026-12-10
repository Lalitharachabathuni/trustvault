import hashlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

from trustvault.accounts import (
    authenticate,
    dummy_hash,
    end_session,
    new_session,
    register,
    take_attempt,
)
from trustvault.audit import verify_chain, write_audit
from trustvault.config import Settings
from trustvault.documents import Access, read_access, write_access
from trustvault.inputs import MAX_FILE, classify_file, email_address, safe_filename, valid_email
from trustvault.models import Audit, Document, Share, User
from trustvault.policy import Decision, decide
from trustvault.security import (
    Db,
    RequestProtection,
    clear_cookie,
    csrf_ok,
    current_user,
    form_fields,
    form_text,
    page_token,
    require_user,
    session_id,
    set_cookie,
)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def display_utc(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


templates.env.filters["utc"] = display_utc
MSG = {
    400: "The request could not be processed.",
    401: "Sign in to continue.",
    403: "You don't have permission to complete this request.",
    404: "This page or document is unavailable.",
    405: "This request method is unavailable.",
    409: "The request conflicts with the current state.",
    413: "The file exceeds the 10 MiB limit.",
    415: "The file type is unsupported or its contents do not match the extension.",
    429: "Too many attempts. Try again in a few minutes.",
    503: "The vault is temporarily unavailable.",
}
PREVIEW_TYPES = {"application/pdf", "image/png", "image/jpeg", "text/plain"}


def render(request, template, *, user=None, status=200, **context):
    # Render after issuing a token so the form and cookie are set on the same response.
    response = Response(status_code=status)
    token = page_token(request, response)
    page = templates.TemplateResponse(
        request=request,
        name=template,
        context={"user": user, "csrf": token, **context},
        status_code=status,
    )
    for name, value in response.raw_headers:
        if name == b"set-cookie":
            page.raw_headers.append((name, value))
    return page


def redirect(url):
    return RedirectResponse(url, status_code=303)


def record_access(db, action, access, status, *, target=None, reason=None):
    write_audit(
        db,
        action,
        status,
        actor=access.user,
        document=access.document,
        document_id=access.document_id,
        target=target,
        reason=reason,
    )
    db.commit()
    if status >= 400:
        raise HTTPException(status)


def active_shares(db, document):
    return db.execute(
        select(Share, User.email)
        .join(User, User.id == Share.grantee_id)
        .where(Share.document_id == document.id, Share.revoked_at.is_(None))
        .order_by(User.email)
    ).all()


def file_response(document, disposition):
    escaped = quote(document.filename, safe="")
    response = Response(
        document.content,
        media_type=document.mime,
        headers={"Content-Disposition": f"{disposition}; filename*=UTF-8''{escaped}"},
    )
    response.headers["Content-Security-Policy"] = (
        "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )
    return response


def create_app(settings=None, engine=None):
    settings = settings or Settings.from_env()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.engine = (
        engine
        if engine is not None
        else create_engine(
            settings.database,
            pool_pre_ping=True,
            isolation_level="READ COMMITTED",
        )
    )
    app.add_middleware(RequestProtection)

    @app.exception_handler(StarletteHTTPException)
    def handle_http_error(request, exc):
        return render(
            request,
            "error.html",
            status=exc.status_code,
            message=MSG.get(exc.status_code, MSG[400]),
        )

    @app.exception_handler(SQLAlchemyError)
    def handle_database_error(request, exc):
        # Error pages contain no SQL, connection details, or bind parameters.
        return render(request, "error.html", status=503, message=MSG[503])

    @app.get("/healthz")
    def health(db: Session = Db):
        db.execute(select(Audit.seq).limit(1))
        return {"status": "ok"}

    @app.get("/login")
    @app.get("/signup")
    def account_form(request: Request):
        return render(request, "account.html", mode=request.url.path.strip("/"))

    def signed_in_response(request, db, user):
        response = redirect("/vault")
        set_cookie(request, response, "tv-session", new_session(db, user, session_id(request)))
        clear_cookie(request, response, "tv-csrf")
        return response

    @app.post("/login")
    def login(request: Request, db: Session = Db, form=Depends(form_fields)):
        email = email_address(form_text(form, "email"))
        password = form_text(form, "password")
        client = request.client.host if request.client else "unknown"
        user = None
        if not csrf_ok(request, form_text(form, "csrf")):
            status, reason = 403, "csrf"
        elif not take_attempt(db, "login", client):
            status, reason = 429, "rate_limit"
        else:
            user = authenticate(db, email if valid_email(email) else "", password)
            status, reason = (303, None) if user else (401, "credentials")
        response = signed_in_response(request, db, user) if user else None
        write_audit(db, "login", status, actor=user, reason=reason)
        db.commit()
        if response:
            return response
        message = "Email or password is incorrect." if status == 401 else MSG[status]
        return render(request, "account.html", status=status, mode="login", message=message)

    @app.post("/signup")
    def signup(request: Request, db: Session = Db, form=Depends(form_fields)):
        if not csrf_ok(request, form_text(form, "csrf")):
            raise HTTPException(403)
        client = request.client.host if request.client else "unknown"
        email = email_address(form_text(form, "email"))
        password = form_text(form, "password")
        available = take_attempt(db, "signup", client)
        valid = valid_email(email) and 12 <= len(password) <= 128
        if available and valid:
            user = register(db, email, password)
            if user is not None:
                response = signed_in_response(request, db, user)
                write_audit(db, "login", 303, actor=user, reason="signup")
                db.commit()
                return response
        db.commit()
        if not available:
            raise HTTPException(429)
        if not valid:
            return render(
                request,
                "account.html",
                status=400,
                mode="signup",
                message="Use a valid email and a password of 12–128 characters.",
            )
        return redirect("/login")

    @app.post("/logout")
    def logout(
        request: Request, db: Session = Db, user=Depends(require_user), form=Depends(form_fields)
    ):
        if not csrf_ok(request, form_text(form, "csrf")):
            raise HTTPException(403)
        end_session(db, session_id(request))
        db.commit()
        response = redirect("/login")
        clear_cookie(request, response, "tv-session")
        clear_cookie(request, response, "tv-csrf")
        return response

    @app.get("/")
    def home(request: Request, user=Depends(current_user)):
        return render(request, "home.html", user=user)

    @app.get("/vault")
    def dashboard(request: Request, q: str = "", scope: str = "all", db: Session = Db, user=Depends(require_user)):
        query = select(Document).where(Document.deleted_at.is_(None))
        owned = db.scalars(
            query.where(Document.owner_id == user.id).order_by(Document.created_at.desc())
        ).all()
        shared = (
            db.execute(
                select(Document, Share.level)
                .join(Share, Share.document_id == Document.id)
                .where(
                    Share.grantee_id == user.id,
                    Share.revoked_at.is_(None),
                    Document.deleted_at.is_(None),
                )
                .order_by(Document.created_at.desc())
            ).all()
            if not user.is_admin
            else []
        )
        managed = (
            db.scalars(
                query.where(Document.owner_id != user.id).order_by(Document.created_at.desc())
            ).all()
            if user.is_admin
            else []
        )
        term = q.strip().casefold()
        def matches(doc):
            return term in doc.title.casefold() or term in doc.filename.casefold()

        if scope not in {"all", "owned", "shared"}:
            scope = "all"
        return render(
            request, "dashboard.html", user=user, q=q, scope=scope,
            owned_count=len(owned), shared_count=len(shared),
            owned=[doc for doc in owned if matches(doc)],
            shared=[row for row in shared if matches(row[0])], managed=managed
        )

    @app.post("/documents")
    def upload(
        request: Request, db: Session = Db, user=Depends(current_user), form=Depends(form_fields)
    ):
        status = 303
        document = None
        if not user:
            status = 401
        elif not csrf_ok(request, form_text(form, "csrf")):
            status = 403
        else:
            title = form_text(form, "title").strip()
            file = form.get("file")
            if not 1 <= len(title) <= 120 or "\0" in title or not isinstance(file, UploadFile):
                status = 400
            else:
                filename = safe_filename(file.filename or "")
                data = file.file.read(MAX_FILE + 1)
                kind = classify_file(filename, data)
                if len(data) > MAX_FILE:
                    status = 413
                elif kind is None:
                    status = 415
                else:
                    document = Document(
                        id=uuid4(),
                        owner_id=user.id,
                        title=title,
                        filename=filename,
                        mime=kind[0],
                        size=len(data),
                        sha256=hashlib.sha256(data).hexdigest(),
                        content=data,
                        created_at=datetime.now(timezone.utc),
                    )
                    db.add(document)
        record_access(db, "upload", Access(None, document, user, Decision(status)), status)
        return redirect(f"/documents/{document.id}")

    @app.get("/documents/{document_id}")
    def document_page(request: Request, db: Session = Db, access=read_access("view")):
        status = access.decision.status
        document = access.document
        manageable = status == 200 and access.user.id == document.owner_id
        shares = active_shares(db, document) if manageable else []
        can_download = (
            status == 200
            and decide(
                access.user.id,
                document.owner_id,
                False,
                access.user.is_admin,
                access.level,
                "download",
            ).allowed
        )
        record_access(db, "view", access, status, reason="metadata")
        return render(
            request,
            "document.html",
            user=access.user,
            document=document,
            shares=shares,
            manageable=manageable,
            can_download=can_download,
            can_preview=document.mime in PREVIEW_TYPES,
        )

    @app.get("/documents/{document_id}/preview")
    def preview(db: Session = Db, access=read_access("view")):
        status = access.decision.status
        response = None
        if status == 200:
            if access.document.mime in PREVIEW_TYPES:
                response = file_response(access.document, "inline")
            else:
                status = 415
        record_access(db, "view", access, status, reason="preview")
        return response

    @app.get("/documents/{document_id}/download")
    def download(db: Session = Db, access=read_access("download")):
        status = access.decision.status
        response = file_response(access.document, "attachment") if status == 200 else None
        record_access(db, "download", access, status)
        return response

    @app.get("/documents/{document_id}/manage")
    def manage(request: Request, db: Session = Db, access=read_access("share")):
        if not access.decision.allowed:
            raise HTTPException(access.decision.status)
        return render(
            request,
            "document.html",
            user=access.user,
            document=access.document,
            shares=active_shares(db, access.document),
            manageable=True,
            can_download=False,
            can_preview=False,
        )

    @app.post("/documents/{document_id}/share")
    def share(db: Session = Db, access=write_access("share"), form=Depends(form_fields)):
        status = access.decision.status
        target = None
        if status == 200:
            email = email_address(form_text(form, "email"))
            level = form_text(form, "level")
            user = (
                db.scalar(select(User).where(User.email == email)) if valid_email(email) else None
            )
            if (
                user
                and not user.is_admin
                and user.id not in {access.document.owner_id, access.user.id}
            ):
                target = user.id
            if target is None or level not in {"view", "download"}:
                status = 400
            else:
                now = datetime.now(timezone.utc)
                grant = db.scalar(
                    select(Share).where(
                        Share.document_id == access.document.id,
                        Share.grantee_id == target,
                        Share.revoked_at.is_(None),
                    )
                )
                if grant:
                    grant.revoked_at = now
                    db.flush()
                db.add(
                    Share(
                        id=uuid4(),
                        document_id=access.document.id,
                        grantee_id=target,
                        granted_by=access.user.id,
                        level=level,
                        granted_at=now,
                    )
                )
                status = 303
        record_access(db, "share", access, status, target=target)
        return redirect(f"/documents/{access.document.id}/manage")

    @app.post("/documents/{document_id}/revoke")
    def revoke(db: Session = Db, access=write_access("revoke"), form=Depends(form_fields)):
        status = access.decision.status
        target = None
        if status == 200:
            email = email_address(form_text(form, "email"))
            email = email if valid_email(email) else ""
            grant = db.scalar(
                select(Share)
                .join(User, User.id == Share.grantee_id)
                .where(
                    User.email == email,
                    Share.document_id == access.document.id,
                    Share.revoked_at.is_(None),
                )
            )
            if grant:
                target = grant.grantee_id
                grant.revoked_at = datetime.now(timezone.utc)
                status = 303
            else:
                status = 400
        record_access(db, "revoke", access, status, target=target)
        return redirect(f"/documents/{access.document.id}/manage")

    @app.post("/documents/{document_id}/delete")
    def delete_document(db: Session = Db, access=write_access("delete")):
        status = access.decision.status
        if status == 200:
            access.document.deleted_at = datetime.now(timezone.utc)
            status = 303
        record_access(db, "delete", access, status)
        return redirect("/vault")

    def audit_page(request, db, user, query, title, before):
        if before is not None:
            query = query.where(Audit.seq < max(1, min(before, 2**63 - 1)))
        entries = db.scalars(query.order_by(Audit.seq.desc()).limit(101)).all()
        next_before = entries[99].seq if len(entries) > 100 else None
        return render(
            request,
            "audit.html",
            user=user,
            entries=entries[:100],
            verification=verify_chain(db),
            title=title,
            next_before=next_before,
        )

    @app.get("/audit")
    def audit_all(
        request: Request, before: int | None = None, db: Session = Db, user=Depends(require_user)
    ):
        query = select(Audit)
        if not user.is_admin:
            owned = select(Document.id).where(Document.owner_id == user.id)
            query = query.where(
                or_(
                    Audit.document_id.in_(owned),
                    (Audit.actor_id == user.id) & (Audit.action == "login"),
                )
            )
        return audit_page(request, db, user, query, "Audit log", before)

    @app.get("/documents/{document_id}/audit")
    def audit_document(
        request: Request,
        before: int | None = None,
        db: Session = Db,
        access=read_access("read_audit"),
    ):
        if not access.decision.allowed:
            raise HTTPException(access.decision.status)
        query = select(Audit).where(Audit.document_id == access.document.id)
        return audit_page(request, db, access.user, query, "Document audit", before)

    @app.get("/audit/verify")
    def audit_verify(db: Session = Db, user=Depends(require_user)):
        result = verify_chain(db)
        return {
            "valid": result.valid,
            "head": result.head,
            "first_broken_seq": result.first_broken_seq,
        }

    # Make the unknown-account hash once at startup, before any login attempt.
    dummy_hash()
    return app
