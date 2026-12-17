import json
import re

from mailsentry import analyzer, reports
from tests.helpers import make_eml, sample


def setup(db, raw=None):
    eid, _ = db.save_analysis(analyzer.analyze_bytes(raw or sample("phish_01_credential_harvest.eml")), "upload", "s.eml")
    cid = db.create_case(eid)
    db.add_note(cid, "Analyst note <script>alert(1)</script>")
    db.set_findings(cid, "Finding & more")
    return eid, cid


def test_json_report_contents(db):
    eid, cid = setup(db)
    rep = json.loads(reports.render_json(reports.build_report(db, eid)))
    for k in ("case", "email", "relevant_headers", "detections", "iocs", "attachments", "risk", "analyst_notes", "recommended_response", "investigation_timestamp"):
        assert k in rep
    assert rep["case"]["case_id"] == "CASE-0001" and rep["risk"]["severity"] == "Critical"
    assert rep["analyst_notes"][0]["note"].startswith("Analyst note")
    assert all("http://" not in i["value_defanged"] for i in rep["iocs"])
    assert any(i["value_defanged"].startswith("hxxp[://]") for i in rep["iocs"])


def test_html_report_escapes_and_defangs(db):
    eid, _ = setup(db)
    html = reports.render_html(reports.build_report(db, eid))
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "CASE-0001" in html and "Critical" in html and "heuristic" in html.lower()
    assert not re.search(r"https?://203\.0\.113\.45", html) and "203[.]0[.]113[.]45" in html


def test_html_report_escapes_hostile_email_fields(db):
    raw = make_eml(subject='<img src=x onerror=alert(1)>', frm='"<b>x</b>" <a@evil.example>', body="hi")
    eid, _ = setup(db, raw)
    html = reports.render_html(reports.build_report(db, eid))
    assert "<img src=x" not in html and "<b>x</b>" not in html


def test_report_without_case(db):
    eid, _ = db.save_analysis(analyzer.analyze_bytes(make_eml()), "upload", "a")
    assert reports.build_report(db, eid)["case"]["case_id"] is None
