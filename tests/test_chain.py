from datetime import datetime, timedelta, timezone
from unittest import TestCase
from uuid import UUID

from trustvault.chain import GENESIS, hash_entry


class ChainTests(TestCase):
    def test_hash_is_canonical_and_covers_content(self):
        fields = {
            "seq": 1,
            "ts": datetime(2026, 12, 9, 12, tzinfo=timezone.utc),
            "actor_id": UUID(int=1),
            "action": "view",
            "document_id": UUID(int=2),
            "doc_title": "Résumé",
            "target_user_id": None,
            "outcome": "allowed",
            "detail": {"status": 200, "reason": "preview"},
        }
        original = hash_entry(GENESIS, **fields)
        equivalent = {
            **fields,
            "detail": {"reason": "preview", "status": 200},
            "ts": fields["ts"].astimezone(timezone(timedelta(hours=5, minutes=30))),
        }
        self.assertEqual(original, hash_entry(GENESIS, **equivalent))
        self.assertNotEqual(original, hash_entry(GENESIS, **{**fields, "doc_title": "Résumé!"}))
        self.assertNotEqual(original, hash_entry("1" * 64, **fields))
