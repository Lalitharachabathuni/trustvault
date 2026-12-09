from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from trustvault.models import Document, Share, User
from trustvault.policy import Decision, decide
from trustvault.security import Db, csrf_ok, current_user, form_fields, form_text


@dataclass
class Access:
    document_id: UUID | None
    document: Document | None
    user: User | None
    decision: Decision
    level: str | None = None


def authorize(db, user, document_id, action):
    document = None
    level = None
    if user is not None and document_id is not None:
        # Mutations and reads take the same row lock before looking up the live grant.
        document = db.scalar(select(Document).where(Document.id == document_id).with_for_update())
        if document is not None and document.deleted_at is None:
            level = db.scalar(
                select(Share.level).where(
                    Share.document_id == document_id,
                    Share.grantee_id == user.id,
                    Share.revoked_at.is_(None),
                )
            )
    decision = decide(
        user.id if user else None,
        document.owner_id if document else None,
        document is not None and document.deleted_at is not None,
        bool(user and user.is_admin),
        level,
        action,
    )
    return Access(document_id, document, user, decision, level)


def load_access(db, user, raw_id, action):
    try:
        document_id = UUID(raw_id)
    except ValueError:
        document_id = None
    return authorize(db, user, document_id, action)


def read_access(action):
    def guard(document_id: str, db: Session = Db, user=Depends(current_user)):
        return load_access(db, user, document_id, action)

    return Depends(guard)


def write_access(action):
    def guard(
        document_id: str,
        request: Request,
        db: Session = Db,
        user=Depends(current_user),
        form=Depends(form_fields),
    ):
        if user is not None and not csrf_ok(request, form_text(form, "csrf")):
            try:
                parsed_id = UUID(document_id)
            except ValueError:
                parsed_id = None
            return Access(parsed_id, None, user, Decision(403))
        return load_access(db, user, document_id, action)

    return Depends(guard)
