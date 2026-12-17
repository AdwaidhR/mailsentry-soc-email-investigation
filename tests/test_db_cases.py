import pytest

from mailsentry import analyzer
from tests.helpers import make_eml, sample


def add(db, raw, source="upload", ref="t.eml"):
    return db.save_analysis(analyzer.analyze_bytes(raw), source, ref)


def test_persistence_across_connections(tmp_path):
    from mailsentry.db import Database
    p = tmp_path / "p.db"
    d1 = Database(p)
    eid, created = d1.save_analysis(analyzer.analyze_bytes(sample("phish_03_macro_invoice.eml")), "upload", "x")
    d2 = Database(p)  # new object, same file
    e = d2.get_email(eid)
    assert created and e["severity"] == "Medium" and d2.email_detections(eid) and d2.email_iocs(eid)


def test_duplicate_email_prevented(db):
    raw = sample("phish_02_bec_giftcards.eml")
    a, c1 = add(db, raw)
    b, c2 = add(db, raw)
    assert a == b and c1 and not c2 and db.stats()["total"] == 1


def test_processed_key_dedup(db):
    r = analyzer.analyze_bytes(make_eml())
    db.save_analysis(r, "imap", "k", processed_key="imap:INBOX:1:5")
    assert db.is_processed("imap:INBOX:1:5") and not db.is_processed("imap:INBOX:1:6")


def test_ioc_dedup_and_linking(db):
    e1, _ = add(db, make_eml(body="http://shared.evil.example/a", message_id="<1@x>"))
    e2, _ = add(db, make_eml(body="http://shared.evil.example/b", message_id="<2@x>"))
    c1 = db.create_case(e1)
    rows = db.list_iocs("domain", "shared.evil")
    assert len(rows) == 1 and sorted(rows[0]["email_ids"]) == [e1, e2] and rows[0]["case_ids"] == [c1]


def test_case_lifecycle(db):
    eid, _ = add(db, sample("phish_01_credential_harvest.eml"))
    cid = db.create_case(eid)
    assert db.create_case(eid) == cid  # idempotent
    assert db.get_case(cid)["status"] == "Open"
    db.add_note(cid, "Contacted recipient, no click.")
    db.set_status(cid, "In Progress")
    db.set_findings(cid, "Credential phish, no compromise.")
    db.set_status(cid, "Closed")
    db.set_status(cid, "Open")  # reopen
    actions = [h["action"] for h in db.case_history(cid)]
    assert actions == ["Case opened", "Note", "Status changed", "Findings updated", "Status changed", "Reopened"]
    assert db.get_case(cid)["findings"].startswith("Credential")


def test_case_validation(db):
    eid, _ = add(db, make_eml())
    cid = db.create_case(eid)
    with pytest.raises(ValueError): db.set_status(cid, "Deleted")
    with pytest.raises(ValueError): db.add_note(cid, "   ")
    with pytest.raises(ValueError): db.add_note(cid, "x" * 5001)
    with pytest.raises(ValueError): db.add_note(9999, "n")


def test_case_search_and_filters(db):
    a, _ = add(db, sample("phish_01_credential_harvest.eml"))
    b, _ = add(db, sample("phish_03_macro_invoice.eml"))
    ca, cb = db.create_case(a), db.create_case(b)
    db.set_status(cb, "Closed")
    assert [c["id"] for c in db.list_cases(severity="Critical")] == [ca]
    assert [c["id"] for c in db.list_cases(status="Closed")] == [cb]
    assert [c["id"] for c in db.list_cases(q="CASE-0001")] == [ca]
    assert [c["id"] for c in db.list_cases(q="overdue")] == [cb]
    assert db.list_cases(q="%") == []  # LIKE wildcards are escaped


def test_auto_case_threshold(db):
    hi, _ = add(db, sample("phish_01_credential_harvest.eml"))
    lo, _ = add(db, sample("legit_01_team_meeting.eml"))
    assert db.auto_case_if_needed(hi) and db.auto_case_if_needed(lo) is None
    db.set_settings(auto_case_min_severity="None")
    mid, _ = add(db, sample("phish_03_macro_invoice.eml"))
    assert db.auto_case_if_needed(mid) is None


def test_stats_are_real_counts(db):
    for n in ("phish_01_credential_harvest.eml", "phish_02_bec_giftcards.eml", "phish_03_macro_invoice.eml", "legit_01_team_meeting.eml"):
        add(db, sample(n))
    s = db.stats()
    assert (s["total"], s["suspicious"], s["high_critical"], s["awaiting"]) == (4, 3, 2, 3)
    assert s["by_severity"]["Critical"] == 1 and s["by_severity"]["Informational"] == 1
