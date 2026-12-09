import hashlib
import json
from datetime import timezone

GENESIS = "0" * 64


def hash_entry(
    prev_hash, *, seq, ts, actor_id, action, document_id, doc_title, target_user_id, outcome, detail
):
    fields = {
        "seq": seq,
        "ts": ts.astimezone(timezone.utc).isoformat(timespec="microseconds"),
        "actor_id": str(actor_id) if actor_id is not None else None,
        "action": action,
        "document_id": str(document_id) if document_id is not None else None,
        "doc_title": doc_title,
        "target_user_id": str(target_user_id) if target_user_id is not None else None,
        "outcome": outcome,
        "detail": detail,
    }
    payload = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(bytes.fromhex(prev_hash) + payload.encode("utf-8")).hexdigest()
