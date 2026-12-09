from itertools import product
from unittest import TestCase
from uuid import uuid4

from trustvault.policy import decide


class PolicyTests(TestCase):
    def test_authorization_matrix(self):
        actions = ("view", "download", "share", "revoke", "delete", "read_audit")
        actors = ("anonymous", "stranger", "view", "download", "revoked", "owner", "admin")
        states = ("private", "shared", "revoked", "deleted", "missing")
        owner, other = uuid4(), uuid4()
        expected_shared = {
            "view": (200, 403, 404, 404, 404, 404),
            "download": (200, 200, 404, 404, 404, 404),
        }
        for state, actor, action in product(states, actors, actions):
            with self.subTest(state=state, actor=actor, action=action):
                exists = state != "missing"
                user_id = None if actor == "anonymous" else owner if actor == "owner" else other
                level = actor if state == "shared" and actor in expected_shared else None
                expected = 404
                if actor == "anonymous":
                    expected = 401
                elif state not in {"deleted", "missing"}:
                    if actor == "owner" or (actor == "admin" and action in actions[2:]):
                        expected = 200
                    elif level:
                        expected = expected_shared[level][actions.index(action)]
                self.assertEqual(
                    decide(
                        user_id,
                        owner if exists else None,
                        state == "deleted",
                        actor == "admin",
                        level,
                        action,
                    ).status,
                    expected,
                )

    def test_unknown_action_is_denied(self):
        owner = uuid4()
        self.assertEqual(decide(owner, owner, False, True, None, "edit").status, 404)

    def test_admin_cannot_read_other_users_files_even_with_grant(self):
        owner, admin = uuid4(), uuid4()
        self.assertEqual(decide(admin, owner, False, True, "download", "view").status, 404)
        self.assertEqual(decide(admin, owner, False, True, "download", "download").status, 404)
        self.assertEqual(decide(admin, admin, False, True, None, "download").status, 200)
