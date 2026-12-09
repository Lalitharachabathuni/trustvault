from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import func, select

from trustvault.chain import GENESIS, hash_entry
from trustvault.models import Audit

AUDIT_LOCK = 8473708831621


def write_audit(
    db, action, status, *, actor=None, document=None, document_id=None, target=None, reason=None
):
    db.execute(select(func.pg_advisory_xact_lock(AUDIT_LOCK)))
    head = db.execute(
        select(Audit.seq, Audit.entry_hash).order_by(Audit.seq.desc()).limit(1)
    ).first()
    seq, prev_hash = (head.seq + 1, head.entry_hash) if head else (1, GENESIS)
    fields = {
        "seq": seq,
        "ts": datetime.now(timezone.utc),
        "actor_id": actor.id if actor else None,
        "action": action,
        "document_id": document.id if document else document_id,
        "doc_title": document.title if document else None,
        "target_user_id": target,
        "outcome": "allowed" if status < 400 else "denied",
        "detail": {"status": status, **({"reason": reason} if reason else {})},
    }
    db.add(Audit(**fields, prev_hash=prev_hash, entry_hash=hash_entry(prev_hash, **fields)))


@dataclass
class Verification:
    valid: bool
    head: str
    first_broken_seq: int | None


def verify_chain(db):
    prev_hash = GENESIS
    expected_seq = 1
    rows = db.scalars(select(Audit).order_by(Audit.seq).execution_options(yield_per=256))
    try:
        for row in rows:
            computed = hash_entry(
                prev_hash,
                seq=row.seq,
                ts=row.ts,
                actor_id=row.actor_id,
                action=row.action,
                document_id=row.document_id,
                doc_title=row.doc_title,
                target_user_id=row.target_user_id,
                outcome=row.outcome,
                detail=row.detail,
            )
            if row.seq != expected_seq or row.prev_hash != prev_hash or row.entry_hash != computed:
                return Verification(False, prev_hash, min(row.seq, expected_seq))
            prev_hash = computed
            expected_seq += 1
        return Verification(True, prev_hash, None)
    finally:
        rows.close()
