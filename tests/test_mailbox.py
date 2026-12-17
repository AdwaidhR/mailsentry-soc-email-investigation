import imaplib

from mailsentry import mailbox
from tests.helpers import make_eml, sample

PASSWORD = "S3cret-app-pass"


class FakeIMAP:
    """In-memory stand-in for imaplib. Records calls so tests can assert read-only behaviour."""
    instances = []

    def __init__(self, messages, fail_login=False):
        self.messages, self.fail_login, self.calls = messages, fail_login, []
        FakeIMAP.instances.append(self)

    def login(self, u, p):
        self.calls.append(("login", u))
        if self.fail_login:
            raise imaplib.IMAP4.error(f"[AUTHENTICATIONFAILED] bad credentials for {p}")
        return "OK", [b"ok"]

    def select(self, folder, readonly=False):
        self.calls.append(("select", folder, readonly))
        return "OK", [b"1"]

    def response(self, name):
        return name, [b"777"]

    def uid(self, cmd, *args):
        self.calls.append(("uid", cmd, *args))
        if cmd == "SEARCH":
            return "OK", [b" ".join(str(u).encode() for u in sorted(self.messages))]
        uid = int(args[0])
        return "OK", [(b"%d (UID %d BODY[] {n}" % (uid, uid), self.messages[uid]), b")"]

    def logout(self):
        self.calls.append(("logout",))


def configure(db, monkeypatch, password=PASSWORD):
    db.set_settings(imap_host="imap.test.example", imap_user="soc-test@test.example", imap_folder="INBOX")
    if password:
        monkeypatch.setenv(mailbox.ENV_PASSWORD, password)
    else:
        monkeypatch.delenv(mailbox.ENV_PASSWORD, raising=False)


def factory_for(messages, **kw):
    return lambda host, port, ssl_: FakeIMAP(messages, **kw)


def test_sync_ingests_and_auto_cases(db, monkeypatch):
    configure(db, monkeypatch)
    msgs = {1: sample("phish_01_credential_harvest.eml"), 2: sample("legit_01_team_meeting.eml")}
    r = mailbox.sync_once(db, factory_for(msgs))
    assert r["ok"] and r["new"] == 2
    assert db.stats()["total"] == 2 and len(db.list_cases()) == 1  # only the Critical one auto-cased
    assert db.list_cases()[0]["created_by"] == "auto-monitor" and db.last_successful_sync()


def test_second_sync_does_not_duplicate(db, monkeypatch):
    configure(db, monkeypatch)
    f = factory_for({1: sample("phish_02_bec_giftcards.eml")})
    mailbox.sync_once(db, f)
    r = mailbox.sync_once(db, f)
    assert r["ok"] and r["new"] == 0 and r["fetched"] == 0 and db.stats()["total"] == 1


def test_same_content_new_uid_is_duplicate(db, monkeypatch):
    configure(db, monkeypatch)
    raw = sample("phish_02_bec_giftcards.eml")
    mailbox.sync_once(db, factory_for({1: raw}))
    r = mailbox.sync_once(db, factory_for({1: raw, 2: raw}))
    assert r["duplicates"] == 1 and db.stats()["total"] == 1


def test_read_only_access_only(db, monkeypatch):
    configure(db, monkeypatch)
    FakeIMAP.instances.clear()
    mailbox.sync_once(db, factory_for({1: make_eml()}))
    calls = FakeIMAP.instances[0].calls
    assert ("select", "INBOX", True) in calls  # readonly=True
    fetches = [c for c in calls if c[:2] == ("uid", "FETCH")]
    assert fetches and all("PEEK" in c[3] for c in fetches)
    verbs = {c[1] for c in calls if c[0] == "uid"}
    assert verbs <= {"SEARCH", "FETCH"}  # never STORE / COPY / EXPUNGE


def test_login_failure_is_safe_and_redacted(db, monkeypatch):
    configure(db, monkeypatch)
    r = mailbox.sync_once(db, factory_for({}, fail_login=True))
    assert not r["ok"] and PASSWORD not in r["error"] and "[redacted]" in r["error"]
    logged = " ".join(s["message"] for s in db.recent_syncs())
    assert PASSWORD not in logged and db.last_successful_sync() is None


def test_missing_password_env(db, monkeypatch):
    configure(db, monkeypatch, password=None)
    r = mailbox.sync_once(db, factory_for({1: make_eml()}))
    assert not r["ok"] and mailbox.ENV_PASSWORD in r["error"] and db.stats()["total"] == 0


def test_network_error_handled(db, monkeypatch):
    configure(db, monkeypatch)
    def boom(*a):
        raise OSError("network unreachable")
    r = mailbox.sync_once(db, boom)
    assert not r["ok"] and "network unreachable" in r["error"]


def test_garbage_message_skipped_not_fatal(db, monkeypatch):
    configure(db, monkeypatch)
    r = mailbox.sync_once(db, factory_for({1: b"\x00\x01garbage", 2: make_eml()}))
    assert r["ok"] and r["new"] == 1 and r["skipped"] == 1


def test_password_not_stored_in_database(db, monkeypatch):
    configure(db, monkeypatch)
    mailbox.sync_once(db, factory_for({1: make_eml()}))
    assert PASSWORD not in str(db.get_settings())
    assert PASSWORD.encode() not in open(db.path, "rb").read()
