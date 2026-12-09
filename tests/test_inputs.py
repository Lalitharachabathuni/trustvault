from unittest import TestCase

from trustvault.inputs import MAX_FILE, classify_file, safe_filename
from trustvault.tokens import csrf_token, valid_csrf


class InputTests(TestCase):
    def test_filename_and_content_validation(self):
        self.assertEqual(safe_filename(r"..\private\notes.txt"), "notes.txt")
        self.assertEqual(safe_filename('evil"\r\n.txt'), "evil.txt")
        self.assertEqual(classify_file("notes.txt", b"hello"), ("text/plain", True))
        self.assertEqual(classify_file("a.zip", b"PK\x05\x06"), ("application/zip", False))
        self.assertIsNone(classify_file("a.png", b"<script>alert(1)</script>"))
        self.assertIsNone(classify_file("a.html", b"<script>alert(1)</script>"))
        self.assertIsNone(classify_file("a.txt", b"x" * (MAX_FILE + 1)))

    def test_csrf_is_bound_to_session(self):
        secret = "a" * 64
        token = csrf_token(secret, "first-session")
        self.assertTrue(valid_csrf(secret, "first-session", token, token))
        self.assertFalse(valid_csrf(secret, "second-session", token, token))
        self.assertFalse(valid_csrf(secret, "first-session", token, ""))
        self.assertFalse(valid_csrf(secret, "first-session", token + "x", token + "x"))
