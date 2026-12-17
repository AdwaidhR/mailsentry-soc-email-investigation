import io

import pytest

from mailsentry import security
from tests.conftest import csrf
from tests.helpers import make_eml, sample


def post_eml(client, raw, name="t.eml", mime="message/rfc822"):
    return client.post("/analyse", data={"csrf_token": csrf(client), "eml_file": (io.BytesIO(raw), name, mime)}, content_type="multipart/form-data")


def test_filename_sanitised_against_traversal():
    assert security.safe_filename("../../etc/passwd.eml") == "etc_passwd.eml"
    assert "/" not in security.safe_filename("a/b\\c.eml") and security.safe_filename("") == "upload.eml"


@pytest.mark.parametrize("name,mime,data,msg", [
    ("evil.exe", "application/octet-stream", b"From: a@b\n\nx", "Only .eml"),
    ("a.eml", "image/png", b"From: a@b\n\nx", "content type"),
    ("a.eml", "message/rfc822", b"MZ\x90\x00 binary", "does not look like"),
    ("a.eml", "message/rfc822", b"just some prose", "does not look like"),
    ("a.eml", "message/rfc822", b"", "empty"),
    ("a.eml", "message/rfc822", b"From: a@b\n\n" + b"x" * (security.MAX_UPLOAD_BYTES + 1), "5 MB")])
def test_upload_validation_rejects(name, mime, data, msg):
    with pytest.raises(ValueError, match=msg):
        security.validate_upload(name, mime, data)


def test_upload_validation_accepts_eml():
    name, data = security.validate_upload("ok.eml", "message/rfc822", make_eml())
    assert name == "ok.eml"


def test_paste_validation():
    with pytest.raises(ValueError):
        security.validate_pasted("hello world")
    assert security.validate_pasted("From: a@b.example\nSubject: x\n\nbody")


def test_csrf_required(client):
    r = client.post("/analyse", data={"raw_email": "From: a@b\n\nx"})
    assert r.status_code == 400 and b"CSRF" in r.data
    assert client.post("/settings", data={"action": "reset", "confirm": "DELETE"}).status_code == 400


def test_security_headers(client):
    r = client.get("/")
    h = r.headers
    assert "script-src 'self'" in h["Content-Security-Policy"] and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert "unsafe-inline" not in h["Content-Security-Policy"] and h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"


def test_no_inline_script_or_handlers_in_pages(client):
    for p in ("/", "/analyse", "/mailbox", "/settings"):
        html = client.get(p).get_data(as_text=True).lower()
        assert "onclick=" not in html and "<script>" not in html and "style=" not in html


def test_oversized_request_returns_413(app, client):
    app.config["MAX_CONTENT_LENGTH"] = 1000
    r = client.post("/analyse", data={"csrf_token": csrf(client), "raw_email": "From: a@b\n\n" + "x" * 5000})
    assert r.status_code == 413 and b"Traceback" not in r.data


def test_stored_xss_escaped_in_pages(client, db):
    hostile = make_eml(subject='<script>alert("s")</script>', frm='"<img src=x onerror=alert(1)>" <a@evil.example>',
                       body='<script>alert("b")</script> http://x.example/"><script>alert(2)</script>',
                       html='<html><body><script>alert("h")</script><a href="http://x.example">x</a></body></html>')
    r = post_eml(client, hostile)
    assert r.status_code == 302
    page = client.get(r.headers["Location"]).get_data(as_text=True)
    for bad in ('<script>alert("s")', "<img src=x", '<script>alert("b")', '<script>alert("h")', "<script>alert(2)"):
        assert bad not in page
    assert "&lt;script&gt;" in page
    for p in ("/inbox", "/alerts", "/reports", "/iocs"):
        assert "<script>alert" not in client.get(p).get_data(as_text=True)


def test_reflected_xss_in_search_params_escaped(client):
    payload = '"><script>alert(1)</script>'
    for url in ("/inbox", "/cases", "/iocs", "/reports"):
        assert "<script>alert(1)" not in client.get(url, query_string={"q": payload}).get_data(as_text=True)


def test_stored_xss_in_case_notes_escaped(client, db):
    r = post_eml(client, make_eml(subject="x"))
    eid = int(r.headers["Location"].rsplit("/", 1)[1])
    tok = csrf(client)
    cid = client.post(f"/email/{eid}/case", data={"csrf_token": tok}).headers["Location"].rsplit("/", 1)[1]
    client.post(f"/case/{cid}/note", data={"csrf_token": tok, "note": "<script>alert(9)</script>"})
    assert "<script>alert(9)" not in client.get(f"/case/{cid}").get_data(as_text=True)


def test_error_pages_do_not_leak_internals(client):
    r = client.get("/email/99999")
    assert r.status_code == 404 and b"Traceback" not in r.data and b"/home/" not in r.data


def test_report_download_headers_and_safe_filename(client):
    r = post_eml(client, sample("phish_01_credential_harvest.eml"))
    eid = r.headers["Location"].rsplit("/", 1)[1]
    d = client.get(f"/reports/email/{eid}.html")
    assert d.status_code == 200 and "attachment" in d.headers["Content-Disposition"] and ".." not in d.headers["Content-Disposition"]
    assert client.get(f"/reports/email/{eid}.exe").status_code == 404


def test_default_bind_is_local_only():
    src = open("app.py").read()
    assert 'os.environ.get("MAILSENTRY_HOST", "127.0.0.1")' in src


def test_no_secrets_in_repo_files():
    import pathlib, re
    root = pathlib.Path(__file__).resolve().parent.parent
    ignore = (root / ".gitignore").read_text()
    assert ".env" in ignore and "instance/" in ignore
    env_example = (root / ".env.example").read_text()
    assert not re.search(r"PASSWORD=\S+", env_example)
