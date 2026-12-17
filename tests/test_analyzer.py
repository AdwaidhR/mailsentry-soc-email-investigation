import hashlib

import pytest

from mailsentry import analyzer, iocs
from tests.helpers import make_eml, sample


def rules(raw):
    return {d["rule"] for d in analyzer.analyze_bytes(raw)["detections"]}


def test_header_extraction():
    r = analyzer.analyze_bytes(make_eml(reply_to="r@acme.example", return_path="<rp@acme.example>",
        received="from a.example ([198.51.100.7]) by b.example; Mon, 02 Mar 2026 09:00:00 +0000",
        auth="mx.x; spf=pass; dkim=pass; dmarc=pass"))
    m = r["meta"]
    assert m["from_addr"] == "alice@acme.example" and m["subject"] == "Hello" and m["message_id"] == "<id1@acme.example>"
    assert m["reply_to"] == "r@acme.example" and "rp@acme.example" in m["return_path"] and m["to"] == "bob@acme.example"
    assert len(r["received"]) == 1 and r["authentication"]["reported"]["spf"] == ["pass"]


def test_body_plain_and_html_extracted():
    r = analyzer.analyze_bytes(make_eml(body="plain text here", html="<p>html <b>text</b></p>"))
    assert "plain text here" in r["body_text"] and "html" in r["body_html_source"]


def test_reply_to_mismatch_detected_and_same_domain_ok():
    assert "reply_to_mismatch" in rules(make_eml(reply_to="x@evil.example"))
    assert "reply_to_mismatch" not in rules(make_eml(reply_to="support@mail.acme.example"))


def test_return_path_mismatch():
    assert "return_path_mismatch" in rules(make_eml(return_path="<b@other.example>"))


def test_display_name_spoofing():
    assert "display_name_spoofing" in rules(make_eml(frm='"PayPal Support" <help@random-mail.example>'))
    assert "display_name_spoofing" in rules(make_eml(frm='"ceo@acme.example" <x@evil.example>'))
    assert "display_name_spoofing" not in rules(make_eml(frm='"PayPal" <service@paypal.com>'))


def test_lookalike_domain_flags():
    reasons, strong = analyzer.domain_flags("paypa1-secure.example")
    assert strong and any("look-alike" in r for r in reasons)
    assert analyzer.domain_flags("paypal.com.evil.example")[1]
    assert analyzer.domain_flags("xn--pypal-4ve.example")[1]
    assert not analyzer.domain_flags("amazonaws.com")[1]


def test_url_extraction_and_defang():
    urls = iocs.extract_urls("see http://a.example/x, and (https://b.example/y?z=1). again http://a.example/x")
    assert urls == ["http://a.example/x", "https://b.example/y?z=1"]
    assert iocs.defang("http://a.example/x", "url") == "hxxp[://]a[.]example/x"
    assert iocs.defang("203.0.113.5", "ipv4") == "203[.]0[.]113[.]5"


def test_domain_and_ip_extraction():
    r = analyzer.analyze_bytes(make_eml(body="go to http://203.0.113.9/a and http://login.evil.example/b",
        received="from x ([203.0.113.50]) by y; Mon, 02 Mar 2026 09:00:00 +0000"))
    got = {(i["type"], i["value"]) for i in r["iocs"]}
    assert ("ipv4", "203.0.113.9") in got and ("ipv4", "203.0.113.50") in got
    assert ("domain", "login.evil.example") in got and ("domain", "acme.example") in got
    assert len(got) == len(r["iocs"])  # de-duplicated


def test_ipv6_in_received():
    r = analyzer.analyze_bytes(make_eml(received="from x ([IPv6:2001:db8::25]) by y; Mon, 02 Mar 2026 09:00:00 +0000"))
    assert ("ipv6", "2001:db8::25") in {(i["type"], i["value"]) for i in r["iocs"]}


def test_invalid_ip_not_extracted():
    assert iocs.extract_ips("version 999.1.1.1 time 12:30:45") == []


def test_attachment_metadata_and_sha256():
    data = b"hello attachment"
    r = analyzer.analyze_bytes(make_eml(attachments=[("report.pdf", "application/pdf", data)]))
    a = r["attachments"][0]
    assert a["filename"] == "report.pdf" and a["mime_type"] == "application/pdf" and a["size"] == len(data)
    assert a["sha256"] == hashlib.sha256(data).hexdigest()
    assert ("sha256", a["sha256"]) in {(i["type"], i["value"]) for i in r["iocs"]}


@pytest.mark.parametrize("fname,mime,rule", [("setup.exe", "application/octet-stream", "attachment_executable"),
    ("run.ps1", "text/plain", "attachment_executable"), ("Invoice.pdf.exe", "application/pdf", "attachment_executable"),
    ("data.docm", "application/octet-stream", "attachment_macro_or_html"), ("page.html", "text/html", "attachment_macro_or_html"),
    ("files.zip", "application/zip", "attachment_archive")])
def test_risky_attachments(fname, mime, rule):
    assert rule in rules(make_eml(attachments=[(fname, mime, b"x")]))


def test_safe_attachment_not_flagged():
    assert not {r for r in rules(make_eml(attachments=[("notes.pdf", "application/pdf", b"x")])) if r.startswith("attachment_")}


def test_url_text_mismatch_ip_shortener_form():
    html = ('<a href="http://203.0.113.9/x">www.paypal.com</a> <a href="https://bit.ly/abc">short</a>'
            '<form action="http://evil.example/c"><input type="password"></form>')
    r = rules(make_eml(html=html))
    assert {"url_text_mismatch", "ip_in_url", "url_shortener", "html_form"} <= r


def test_matching_link_text_not_flagged():
    assert "url_text_mismatch" not in rules(make_eml(html='<a href="https://acme.example/a">acme.example</a>'))


def test_language_rules():
    r = rules(make_eml(subject="URGENT", body="Confirm your password now. Please send a wire transfer."))
    assert {"urgent_language", "credential_request", "payment_request"} <= r
    assert not {"urgent_language", "credential_request", "payment_request"} & rules(make_eml(body="Lunch at noon?"))


def test_auth_reported_not_verified():
    res = analyzer.analyze_bytes(make_eml(auth="mx; spf=fail; dkim=pass; dmarc=fail"))
    assert "auth_failure_reported" in {d["rule"] for d in res["detections"]}
    assert res["authentication"]["independently_verified"] is False
    ok = analyzer.analyze_bytes(make_eml(auth="mx; spf=pass; dkim=pass; dmarc=pass"))
    d = next(x for x in ok["detections"] if x["rule"] == "auth_reported_pass")
    assert d["points"] == 0 and "not independent" in d["explanation"].lower()
    assert "auth_headers_absent" in rules(make_eml())


def test_scoring_bands_and_cap():
    assert [analyzer.severity_for_score(s) for s in (0, 9, 10, 24, 25, 49, 50, 74, 75, 100)] == [
        "Informational", "Informational", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]
    r = analyzer.analyze_bytes(sample("phish_01_credential_harvest.eml"))
    assert r["risk"]["score"] == 100 and r["risk"]["severity"] == "Critical"
    assert sum(d["points"] for d in r["detections"]) >= 100
    assert "heuristic" in r["risk"]["notice"].lower()


@pytest.mark.parametrize("name,sev", [("phish_01_credential_harvest.eml", "Critical"), ("phish_02_bec_giftcards.eml", "High"),
    ("phish_03_macro_invoice.eml", "Medium"), ("legit_01_team_meeting.eml", "Informational"), ("legit_02_order_receipt.eml", "Informational")])
def test_sample_severities(name, sev):
    r = analyzer.analyze_bytes(sample(name))
    assert r["risk"]["severity"] == sev
    for d in r["detections"]:
        assert {"name", "severity", "explanation", "evidence", "action"} <= d.keys() and d["evidence"]


@pytest.mark.parametrize("raw", [b"", b"   \n", b"no headers at all just text", b"\x00\x01\x02\xff" * 50])
def test_malformed_input_raises_clean_error(raw):
    with pytest.raises(analyzer.EmailParseError):
        analyzer.analyze_bytes(raw)


def test_malformed_but_parseable_messages_do_not_crash():
    raw = b"From: broken\nSubject: =?bogus?Q?abc?=\nContent-Type: multipart/mixed; boundary=\"zz\"\n\n--zz\nContent-Type: text/html\n\n<a href=><b></a><form\n--zz"
    r = analyzer.analyze_bytes(raw)
    assert "missing_core_headers" in {d["rule"] for d in r["detections"]}


def test_no_network_in_analyzer():
    import inspect
    src = inspect.getsource(analyzer) + inspect.getsource(iocs)
    assert not any(w in src for w in ("urlopen", "requests.", "socket.", "http.client"))
