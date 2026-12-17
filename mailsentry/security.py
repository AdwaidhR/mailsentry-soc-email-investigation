"""Input validation for untrusted uploads. Every uploaded email is treated as hostile."""
import re

from werkzeug.utils import secure_filename

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
ALLOWED_EXT = {".eml", ".txt"}
ALLOWED_MIME = {"message/rfc822", "text/plain", "application/octet-stream", "application/x-eml", ""}
# first bytes of binaries that must never be treated as an email
BAD_MAGIC = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"Rar!", b"\xd0\xcf\x11\xe0")
HEADER_LINE = re.compile(rb"^(From |[\x21-\x39\x3b-\x7e]+:)")


def safe_filename(name):
    """Sanitised display name. Uploads are never written to disk, but we still neutralise paths."""
    cleaned = secure_filename(name or "") or "upload.eml"
    return cleaned[:100]


def _looks_like_email(data):
    if b"\x00" in data[:4096]:
        return False
    if data.startswith(BAD_MAGIC):
        return False
    first = next((l for l in data.lstrip().splitlines()[:1]), b"")
    return bool(HEADER_LINE.match(first))


def validate_upload(filename, content_type, data):
    """Return (safe_name, data) or raise ValueError with a user-safe message."""
    name = safe_filename(filename)
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_EXT:
        raise ValueError("Only .eml (or .txt containing raw email source) files are accepted.")
    if (content_type or "").lower().split(";")[0].strip() not in ALLOWED_MIME:
        raise ValueError("Unexpected content type for an email upload.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("File is larger than the 5 MB limit.")
    if not data.strip():
        raise ValueError("The uploaded file is empty.")
    if not _looks_like_email(data):
        raise ValueError("File does not look like a raw email (RFC 5322 headers expected).")
    return name, data


def validate_pasted(text):
    data = (text or "").encode("utf-8", "replace")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("Pasted source is larger than the 5 MB limit.")
    if not _looks_like_email(data):
        raise ValueError("Pasted text does not look like raw email source (start with headers such as 'From:').")
    return data
