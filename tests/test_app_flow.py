import io
import json
import re

from tests.conftest import csrf
from tests.helpers import sample


def test_full_investigation_workflow(client, db):
    tok = csrf(client)
    # 1. upload a real sample
    r = client.post("/analyse", data={"csrf_token": tok, "eml_file": (io.BytesIO(sample("phish_01_credential_harvest.eml")), "p1.eml", "message/rfc822")},
                    content_type="multipart/form-data")
    assert r.status_code == 302
    page = client.get(r.headers["Location"]).get_data(as_text=True)
    assert "Critical" in page and "Sender / Reply-To mismatch" in page
    assert "Link text does not match link destination" in page and "hxxp[://]203[.]0[.]113[.]45" in page
    eid = int(r.headers["Location"].rsplit("/", 1)[1])
    # settings default auto-case >= Medium: a case exists already
    case = db.case_for_email(eid)
    assert case is not None
    cid = case["id"]
    # 2. dashboard reflects real numbers
    s = client.get("/api/stats").get_json()["stats"]
    assert s["total"] == 1 and s["high_critical"] == 1 and s["by_severity"]["Critical"] == 1
    # 3. notes / status / findings / reopen
    client.post(f"/case/{cid}/note", data={"csrf_token": tok, "note": "Checked gateway logs"})
    client.post(f"/case/{cid}/status", data={"csrf_token": tok, "status": "In Progress"})
    client.post(f"/case/{cid}/findings", data={"csrf_token": tok, "findings": "Credential phish."})
    client.post(f"/case/{cid}/status", data={"csrf_token": tok, "status": "Closed"})
    client.post(f"/case/{cid}/status", data={"csrf_token": tok, "status": "Open"})
    cp = client.get(f"/case/{cid}").get_data(as_text=True)
    assert "Checked gateway logs" in cp and "Reopened" in cp and "Credential phish." in cp
    # 4. search/filter pages work
    assert "CASE-0001" in client.get("/cases", query_string={"q": "suspended", "severity": "Critical"}).get_data(as_text=True)
    assert "CASE-0001" not in client.get("/cases", query_string={"status": "Closed"}).get_data(as_text=True)
    assert "hxxp[://]203[.]0[.]113[.]45" in client.get("/iocs", query_string={"type": "url"}).get_data(as_text=True)
    # 5. reports
    j = client.get(f"/reports/case/{cid}.json", follow_redirects=True)
    rep = json.loads(j.data)
    assert rep["case"]["case_id"] == "CASE-0001" and rep["analyst_notes"][0]["note"] == "Checked gateway logs"
    h = client.get(f"/reports/email/{eid}.html").get_data(as_text=True)
    assert "Checked gateway logs" in h and "CASE-0001" in h


def test_duplicate_upload_shows_existing(client, db):
    tok = csrf(client)
    for _ in range(2):
        r = client.post("/analyse", data={"csrf_token": tok, "eml_file": (io.BytesIO(sample("phish_02_bec_giftcards.eml")), "x.eml", "message/rfc822")}, content_type="multipart/form-data")
    page = client.get(r.headers["Location"]).get_data(as_text=True)
    assert "already analysed" in page and db.stats()["total"] == 1


def test_paste_and_invalid_input_paths(client):
    tok = csrf(client)
    ok = client.post("/analyse", data={"csrf_token": tok, "raw_email": "From: a@b.example\nSubject: hi\nDate: Mon, 02 Mar 2026 09:00:00 +0000\nMessage-ID: <1@b>\n\nhello"})
    assert ok.status_code == 302
    bad = client.post("/analyse", data={"csrf_token": tok, "raw_email": "not an email"})
    assert bad.status_code == 400 and b"does not look like" in bad.data
    none = client.post("/analyse", data={"csrf_token": tok})
    assert none.status_code == 400


def test_manual_case_creation_for_low_severity(client, db):
    tok = csrf(client)
    r = client.post("/analyse", data={"csrf_token": tok, "eml_file": (io.BytesIO(sample("legit_01_team_meeting.eml")), "l.eml", "message/rfc822")}, content_type="multipart/form-data")
    eid = int(r.headers["Location"].rsplit("/", 1)[1])
    assert db.case_for_email(eid) is None
    assert client.post(f"/email/{eid}/case", data={"csrf_token": tok}).status_code == 302 and db.case_for_email(eid)


def test_mailbox_config_validation_and_save(client, db):
    tok = csrf(client)
    base = {"csrf_token": tok, "host": "imap.gmail.com", "port": "993", "username": "soc@example.com", "folder": "INBOX", "interval": "60", "ssl": "on"}
    client.post("/mailbox", data={**base, "interval": "5"}, follow_redirects=True)
    assert db.get_settings()["poll_interval"] == "120"  # rejected
    client.post("/mailbox", data={**base, "host": "bad host;rm"}, follow_redirects=True)
    assert db.get_settings()["imap_host"] == ""
    client.post("/mailbox", data={**base, "enabled": "on"}, follow_redirects=True)
    st = db.get_settings()
    assert st["imap_host"] == "imap.gmail.com" and st["poll_interval"] == "60" and st["monitoring_enabled"] == "1"
    page = client.get("/mailbox").get_data(as_text=True)
    assert "soc@example.com" in page and 'type="password"' not in page  # no password field exists in the UI


def test_mailbox_sync_button_with_fake_imap(app, client, db, monkeypatch):
    from tests.test_mailbox import FakeIMAP, PASSWORD, configure
    configure(db, monkeypatch)
    app.config["IMAP_FACTORY"] = lambda h, p, s: FakeIMAP({1: sample("phish_01_credential_harvest.eml")})
    tok = csrf(client)
    page = client.post("/mailbox/sync", data={"csrf_token": tok}, follow_redirects=True).get_data(as_text=True)
    assert "Sync complete: 1 new" in page and PASSWORD not in page
    assert db.stats()["total"] == 1
    assert "Connected read-only" in client.post("/mailbox/test", data={"csrf_token": tok}, follow_redirects=True).get_data(as_text=True)


def test_settings_reset_requires_confirmation(client, db):
    tok = csrf(client)
    client.post("/analyse", data={"csrf_token": tok, "raw_email": "From: a@b.example\nSubject: s\n\nx"})
    client.post("/settings", data={"csrf_token": tok, "action": "reset", "confirm": "no"})
    assert db.stats()["total"] == 1
    client.post("/settings", data={"csrf_token": tok, "action": "reset", "confirm": "DELETE"})
    assert db.stats()["total"] == 0


def test_all_nav_pages_render(client):
    for p in ("/", "/inbox", "/analyse", "/alerts", "/cases", "/iocs", "/reports", "/mailbox", "/settings"):
        assert client.get(p).status_code == 200
