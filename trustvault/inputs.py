import re
from pathlib import PurePath

MAX_FILE = 10 * 1024 * 1024
MAX_REQUEST = MAX_FILE + 64 * 1024
EMAIL_PATTERN = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9.-]+\.[a-z0-9-]+", re.ASCII)


def email_address(value: str) -> str:
    return value.strip().lower()


def valid_email(value: str) -> bool:
    return len(value) <= 254 and EMAIL_PATTERN.fullmatch(value) is not None


def safe_filename(value: str) -> str:
    name = value.replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^\w .()\-]", "", name).strip(" .")
    stem = PurePath(name).stem[:140]
    return stem + PurePath(name).suffix[:12] if stem else ""


def classify_file(filename: str, data: bytes) -> tuple[str, bool] | None:
    if not 0 < len(data) <= MAX_FILE:
        return None
    ext = PurePath(filename).suffix.lower()
    if ext == ".pdf" and data.startswith(b"%PDF-"):
        return "application/pdf", True
    if ext == ".png" and data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", True
    if ext in {".jpg", ".jpeg"} and data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", True
    if ext == ".zip" and data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "application/zip", False
    if ext == ".txt" and b"\0" not in data:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return None
        return "text/plain", True
    return None
