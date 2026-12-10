import os
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from itertools import count, product
from secrets import token_urlsafe
from threading import Event
from uuid import UUID, uuid4

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

import trustvault.app as routes
import trustvault.documents as documents
from trustvault.accounts import PASSWORDS
from trustvault.config import Settings, database_url
from trustvault.inputs import MAX_FILE
from trustvault.models import Audit, Document, LoginSession, Share, User
from trustvault.security import current_user, require_user
from trustvault.tokens import digest

PASSWORD = "a test passphrase with spaces"
TOKEN_RE = re.compile(r'name="csrf" value="([^"]+)"')
ENDPOINTS = {
    "view": ("GET", "", {}),
    "preview": ("GET", "/preview", {}),
    "download": ("GET", "/download", {}),
    "manage": ("GET", "/manage", {}),
    "share": ("POST", "/share", {"level": "view"}),
    "revoke": ("POST", "/revoke", {}),
    "delete": ("POST", "/delete", {}),
    "read_audit": ("GET", "/audit", {}),
}
ACTORS = ("anonymous", "stranger", "view", "download", "revoked", "owner", "admin")


def now():
    return datetime.now(timezone.utc)


def csrf(client, page="/vault"):
    return TOKEN_RE.search(client.get(page).text)[1]


@pytest.fixture(scope="session")
def runtime():
    url = os.getenv("TEST_DATABASE_URL")
    admin_url = os.getenv("TEST_MIGRATION_DATABASE_URL")
    if not url or not admin_url:
        pytest.skip(
            "Set TEST_DATABASE_URL and TEST_MIGRATION_DATABASE_URL to a disposable database"
        )
    engine = create_engine(database_url(url))
    admin = create_engine(database_url(admin_url))
    app = routes.create_app(Settings(database_url(url), "x" * 64), engine=engine)
    yield app, engine, admin
    engine.dispose()
    admin.dispose()


@pytest.fixture(scope="module")
def password_hash():
    return PASSWORDS.hash(PASSWORD)


@pytest.fixture
def lab(runtime, password_hash):
    app, engine, admin = runtime
    prefix = uuid4().hex[:16]
    actors = {role: uuid4() for role in ACTORS if role != "anonymous"}
    actors["recipient"] = uuid4()
    clients = {}
    base = 1 + uuid4().int % 240
    tail = count(1)
    with Session(admin) as db:
        for role, uid in actors.items():
            db.add(
                User(
                    id=uid,
                    email=f"{prefix}-{role}@example.test",
                    password_hash=password_hash,
                    is_admin=role == "admin",
                    created_at=now(),
                )
            )
        db.flush()
        for role in ACTORS:
            client = TestClient(
                app,
                base_url="https://testserver",
                client=(f"10.{base}.{next(tail)}.{uuid4().int % 250 + 1}", 5555),
            )
            if role != "anonymous":
                token = token_urlsafe(32)
                db.add(
                    LoginSession(
                        id_hash=digest(token),
                        user_id=actors[role],
                        created_at=now(),
                        expires_at=now() + timedelta(hours=1),
                    )
                )
                client.cookies.set("__Host-tv-session", token, domain="testserver.local", path="/")
            clients[role] = client
        db.commit()
    yield clients, actors, prefix, engine, admin
    for client in clients.values():
        client.close()


def seed(admin, actors, state):
    document_id = uuid4()
    if state == "missing":
        return document_id
    with Session(admin) as db:
        db.add(
            Document(
                id=document_id,
                owner_id=actors["owner"],
                title=f"Vault {document_id}",
                filename="notes.txt",
                mime="text/plain",
                size=5,
                sha256=digest("hello"),
                content=b"hello",
                created_at=now(),
                deleted_at=now() if state == "deleted" else None,
            )
        )
        db.flush()
        if state in {"shared", "revoked", "deleted"}:
            for role in ("view", "download", "revoked", "recipient"):
                revoked = role == "revoked" or state == "revoked"
                db.add(
                    Share(
                        id=uuid4(),
                        document_id=document_id,
                        grantee_id=actors[role],
                        level="download" if role == "download" else "view",
                        granted_by=actors["owner"],
                        granted_at=now(),
                        revoked_at=now() if revoked else None,
                    )
                )
        db.commit()
    return document_id


def test_route_coverage():
    app = routes.create_app(Settings("postgresql+psycopg://x:x@localhost/x", "x" * 64))
    public = {
        ("GET", "/"),
        ("GET", "/healthz"),
        ("GET", "/login"),
        ("GET", "/signup"),
        ("POST", "/login"),
        ("POST", "/signup"),
    }

    def guards(node):
        for dependency in node.dependencies:
            yield dependency.call
            yield from guards(dependency)

    routes_seen = set()
    for route in app.routes:
        assert isinstance(route, APIRoute)
        for method in route.methods:
            key = (method, route.path)
            routes_seen.add(key)
            if key not in public:
                checks = set(guards(route.dependant))
                assert current_user in checks
                if "{document_id}" in route.path:
                    assert any(
                        getattr(check, "__module__", "") == "trustvault.documents"
                        for check in checks
                    )
                elif key != ("POST", "/documents"):
                    assert require_user in checks
    assert public <= routes_seen
    app.state.engine.dispose()


@pytest.mark.parametrize("state", ["private", "shared", "revoked", "deleted", "missing"])
def test_endpoint_actor_matrix(lab, state):
    clients, actors, prefix, _, admin = lab
    tokens = {role: csrf(clients[role]) for role in ACTORS if role != "anonymous"}
    for endpoint, role in product(ENDPOINTS, ACTORS):
        method, suffix, fields = ENDPOINTS[endpoint]
        ident = seed(admin, actors, state)
        url = f"/documents/{ident}{suffix}"
        client = clients[role]
        if method == "POST":
            response = client.post(
                url,
                data={
                    **fields,
                    "csrf": tokens.get(role, ""),
                    "owner_id": str(actors["owner"]),
                    "email": f"{prefix}-recipient@example.test",
                },
                follow_redirects=False,
            )
        else:
            response = client.get(url)
        expected = 404
        if role == "anonymous":
            expected = 401
        elif state not in {"deleted", "missing"}:
            management = endpoint in {"manage", "share", "revoke", "delete", "read_audit"}
            if role == "owner" or (role == "admin" and management):
                expected = (
                    400
                    if endpoint == "revoke" and state != "shared"
                    else 303
                    if method == "POST"
                    else 200
                )
            elif state == "shared" and role in {"view", "download"} and not management:
                expected = 403 if endpoint == "download" and role == "view" else 200
        assert response.status_code == expected, (role, state, endpoint, response.text)


def test_share_upgrade_revoke_and_delete(lab):
    clients, actors, prefix, _, admin = lab
    owner, viewer, other = (clients[key] for key in ("owner", "view", "stranger"))
    ident = seed(admin, actors, "private")
    url = f"/documents/{ident}"
    owner_csrf = csrf(owner)
    assert other.get(f"{url}/preview").status_code == 404
    missing = other.get(f"/documents/{uuid4()}/preview")
    hidden = other.get(f"{url}/preview")

    def normalize(value):
        return re.sub(r'nonce="[a-zA-Z0-9_-]+"', "", value)

    assert normalize(hidden.text) == normalize(missing.text)
    form = {"csrf": owner_csrf, "email": f"{prefix}-view@example.test"}
    assert (
        owner.post(
            f"{url}/share", data={**form, "level": "view"}, follow_redirects=False
        ).status_code
        == 303
    )
    assert f"Vault {ident}" in viewer.get("/vault").text
    assert viewer.get(f"{url}/preview").content == b"hello"
    assert viewer.get(f"{url}/download").status_code == 403
    assert (
        owner.post(
            f"{url}/share", data={**form, "level": "download"}, follow_redirects=False
        ).status_code
        == 303
    )
    attachment = viewer.get(f"{url}/download")
    assert attachment.content == b"hello"
    assert attachment.headers["content-disposition"].startswith("attachment;")
    assert owner.post(f"{url}/revoke", data=form, follow_redirects=False).status_code == 303
    assert viewer.get(f"{url}/preview").status_code == 404
    assert viewer.get(f"{url}/download").status_code == 404
    assert f"Vault {ident}" not in viewer.get("/vault").text
    assert (
        owner.post(f"{url}/delete", data={"csrf": owner_csrf}, follow_redirects=False).status_code
        == 303
    )
    assert owner.get(url).status_code == 404
    assert f"Vault {ident}" in owner.get("/audit").text
    assert f"Vault {ident}" not in other.get("/audit").text


def test_upload_validation_xss_and_csrf(lab):
    clients, _, _, _, _ = lab
    owner = clients["owner"]
    token = csrf(owner)
    title = "<script>alert(1)</script>"
    data = {"title": title, "csrf": token}
    files = {"file": ("<img onerror=test>.txt", b"<script>alert(1)</script>", "text/html")}
    blocked = owner.post("/documents", data={"title": title}, files=files)
    assert blocked.status_code == 403
    assert (
        owner.post(
            "/documents", data=data, files={"file": ("bad.html", b"<html>")}, follow_redirects=False
        ).status_code
        == 415
    )
    assert (
        owner.post(
            "/documents",
            data=data,
            files={"file": ("big.txt", b"x" * (MAX_FILE + 1))},
            follow_redirects=False,
        ).status_code
        == 413
    )
    response = owner.post("/documents", data=data, files=files, follow_redirects=False)
    assert response.status_code == 303
    url = response.headers["location"]
    page = owner.get(url)
    assert title not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    preview = owner.get(f"{url}/preview")
    assert preview.content == b"<script>alert(1)</script>"
    assert preview.headers["content-type"].startswith("text/plain")
    assert "sandbox" in preview.headers["content-security-policy"]
    assert preview.headers["x-content-type-options"] == "nosniff"
    assert preview.headers["cache-control"] == "no-store"
    assert owner.post(f"{url}/delete").status_code == 403


def test_session_rotation_expiry_and_logout(lab):
    clients, _, prefix, _, admin = lab
    owner = clients["owner"]
    cookie = "__Host-tv-session"
    old = owner.cookies.get(cookie)
    data = {"csrf": csrf(owner), "email": f"{prefix}-owner@example.test", "password": PASSWORD}
    signed_in = owner.post("/login", data=data, follow_redirects=False)
    assert signed_in.status_code == 303
    assert "HttpOnly" in signed_in.headers["set-cookie"]
    assert "Secure" in signed_in.headers["set-cookie"]
    assert "SameSite=lax" in signed_in.headers["set-cookie"]
    current = owner.cookies.get(cookie)
    assert current != old
    with TestClient(owner.app, base_url="https://testserver") as stale:
        stale.cookies.set(cookie, old)
        assert stale.get("/vault").status_code == 401
        stale.cookies.set(cookie, ("A" if current[0] != "A" else "B") + current[1:])
        assert stale.get("/vault").status_code == 401
    assert (
        owner.post("/logout", data={"csrf": csrf(owner)}, follow_redirects=False).status_code == 303
    )
    owner.cookies.set(cookie, current, domain="testserver.local", path="/")
    assert owner.get("/vault").status_code == 401
    viewer = clients["view"]
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE sessions SET expires_at = now() - interval '1 hour' WHERE id_hash = :hash"
            ),
            {"hash": digest(viewer.cookies.get(cookie))},
        )
    assert viewer.get("/vault").status_code == 401


def test_signup_login_generic_error_and_rate_limit(lab):
    clients, _, prefix, _, _ = lab
    client = clients["anonymous"]
    token = csrf(client, "/signup")
    email = f"{prefix}-new@example.test"
    data = {"csrf": token, "email": email, "password": PASSWORD}
    created = client.post("/signup", data=data, follow_redirects=False)
    assert created.status_code == 303 and created.headers["location"] == "/vault"
    vault = client.get("/vault")
    assert vault.status_code == 200 and email in vault.text

    client.cookies.clear()
    data["csrf"] = csrf(client, "/signup")
    duplicate = client.post("/signup", data={**data, "password": "another valid password"},
                            follow_redirects=False)
    assert duplicate.status_code == 303 and duplicate.headers["location"] == "/login"
    assert client.get("/vault").status_code == 401
    for email in (email, "missing@example.test", "' OR 1=1 --@example.test"):
        rejected = client.post(
            "/login", data={**data, "email": email, "password": "wrong password"}
        )
        assert rejected.status_code == 401
        assert "Email or password is incorrect." in rejected.text
    for _ in range(5):
        assert client.post("/login", data={**data, "password": "wrong password"}).status_code == 401
    assert client.post("/login", data=data).status_code == 429
    fresh = clients["stranger"]
    assert (
        fresh.post(
            "/login", data={**data, "csrf": csrf(fresh, "/login")}, follow_redirects=False
        ).status_code
        == 303
    )


def test_audit_entries_permissions_and_tamper_detection(lab):
    clients, actors, _, engine, admin = lab
    ident = seed(admin, actors, "private")
    assert clients["owner"].get(f"/documents/{ident}/download").status_code == 200
    assert clients["stranger"].get(f"/documents/{ident}/download").status_code == 404
    with Session(engine) as db:
        entries = db.scalars(
            select(Audit).where(Audit.document_id == ident).order_by(Audit.seq)
        ).all()
        assert [(row.action, row.outcome) for row in entries] == [
            ("download", "allowed"),
            ("download", "denied"),
        ]
        seq = entries[0].seq
        title = entries[0].doc_title
    for sql in (
        "UPDATE audit_log SET doc_title = NULL",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ):
        with pytest.raises(DBAPIError, match="permission denied"), engine.begin() as connection:
            connection.execute(text(sql))
        with pytest.raises(DBAPIError, match="append-only"), admin.begin() as connection:
            connection.execute(text(sql))

    reviewer = clients["admin"]
    assert reviewer.get("/audit/verify").json()["valid"]
    try:
        with admin.begin() as connection:
            connection.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_append_only"))
            connection.execute(
                text("UPDATE audit_log SET doc_title = 'tampered' WHERE seq = :seq"),
                {"seq": seq},
            )
            connection.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_append_only"))
        verification = reviewer.get("/audit/verify").json()
        assert verification["valid"] is False
        assert verification["first_broken_seq"] == seq
    finally:
        with admin.begin() as connection:
            connection.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_append_only"))
            connection.execute(
                text("UPDATE audit_log SET doc_title = :title WHERE seq = :seq"),
                {"seq": seq, "title": title},
            )
            connection.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_append_only"))
    assert reviewer.get("/audit/verify").json()["valid"]


def test_concurrent_revoke_serializes_download(lab, monkeypatch):
    clients, actors, prefix, _, admin = lab
    ident = seed(admin, actors, "shared")
    url = f"/documents/{ident}"
    owner, recipient = clients["owner"], clients["download"]
    form = {"csrf": csrf(owner), "email": f"{prefix}-download@example.test"}
    revoke_writing, download_entered, revoke_can_commit = Event(), Event(), Event()
    original_audit = routes.write_audit

    # Pause the revoke transaction while it owns the document lock.
    def observe_audit(db, action, status, **kwargs):
        if action == "revoke":
            revoke_writing.set()
            assert revoke_can_commit.wait(5)
        return original_audit(db, action, status, **kwargs)

    original_authorize = documents.authorize

    def observe_authorize(db, user, document_id, action):
        if action == "download":
            download_entered.set()
        return original_authorize(db, user, document_id, action)

    monkeypatch.setattr(routes, "write_audit", observe_audit)
    monkeypatch.setattr(documents, "authorize", observe_authorize)
    with ThreadPoolExecutor(max_workers=2) as workers:
        revoke = workers.submit(owner.post, f"{url}/revoke", data=form, follow_redirects=False)
        assert revoke_writing.wait(4)
        download = workers.submit(recipient.get, f"{url}/download")
        try:
            assert download_entered.wait(4)
            with pytest.raises(TimeoutError):
                download.result(timeout=0.2)
        finally:
            revoke_can_commit.set()
        assert revoke.result().status_code == 303
        assert download.result().status_code == 404


def test_failed_audit_rolls_back_document_change(lab, monkeypatch):
    clients, actors, _, engine, admin = lab
    ident = seed(admin, actors, "private")
    owner = clients["owner"]
    token = csrf(owner)

    def fail_audit(db, action, status, **kwargs):
        assert action == "delete"
        db.flush()
        raise SQLAlchemyError("simulated audit storage failure")

    monkeypatch.setattr(routes, "write_audit", fail_audit)
    response = owner.post(f"/documents/{ident}/delete", data={"csrf": token})
    assert response.status_code == 503
    with Session(engine) as db:
        assert db.get(Document, ident).deleted_at is None
        assert db.scalar(select(Audit).where(Audit.document_id == ident)) is None


def test_one_audit_entry_per_security_action(lab):
    clients, actors, prefix, engine, _ = lab
    owner, viewer = clients["anonymous"], clients["view"]
    document_id = None

    @contextmanager
    def entry(action, actor, status, target=None):
        with Session(engine) as db:
            previous = db.scalar(select(func.max(Audit.seq))) or 0
        started = now()
        yield
        finished = now()
        with Session(engine) as db:
            row = db.scalars(select(Audit).where(Audit.seq > previous)).one()
            assert row.seq == previous + 1
            assert started <= row.ts <= finished
            assert (row.action, row.actor_id, row.document_id) == (action, actor, document_id)
            assert row.target_user_id == target
            assert row.outcome == ("allowed" if status < 400 else "denied")
            assert row.detail["status"] == status

    credentials = {"email": f"{prefix}-owner@example.test", "csrf": csrf(owner, "/login")}
    with entry("login", None, 401):
        assert owner.post("/login", data={**credentials, "password": "incorrect"}).status_code == 401
    with entry("login", actors["owner"], 303):
        response = owner.post("/login", data={**credentials, "password": PASSWORD},
                              follow_redirects=False)
        assert response.status_code == 303
    form = {"csrf": csrf(owner), "title": "Audit test"}
    with entry("upload", actors["owner"], 400):
        assert owner.post("/documents", data=form).status_code == 400
    with entry("upload", actors["owner"], 303):
        response = owner.post("/documents", data=form, files={"file": ("test.txt", b"hello")},
                              follow_redirects=False)
        assert response.status_code == 303
        path = response.headers["location"]
        document_id = UUID(path.rsplit("/", 1)[1])

    grant = {"csrf": form["csrf"], "email": f"{prefix}-view@example.test", "level": "download"}
    for action in ("share", "revoke"):
        with entry(action, actors["owner"], 400):
            response = owner.post(f"{path}/{action}", data={**grant, "email": ""})
            assert response.status_code == 400
    with entry("share", actors["owner"], 303, actors["view"]):
        assert owner.post(path + "/share", data=grant, follow_redirects=False).status_code == 303
    for action, suffix in (("view", ""), ("view", "/preview"), ("download", "/download")):
        with entry(action, actors["view"], 200):
            assert viewer.get(path + suffix).status_code == 200
    with entry("revoke", actors["owner"], 303, actors["view"]):
        assert owner.post(path + "/revoke", data=grant, follow_redirects=False).status_code == 303
    for action, suffix in (("view", "/preview"), ("download", "/download")):
        with entry(action, actors["view"], 404):
            assert viewer.get(path + suffix).status_code == 404
    assert owner.get("/audit/verify").json()["valid"]
