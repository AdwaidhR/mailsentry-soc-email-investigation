"""HTML and JSON investigation reports. All indicators are DEFANGED; all text is HTML-escaped."""
import json
from html import escape as esc

from . import __version__
from .analyzer import HEURISTIC_NOTICE
from .db import case_label, utcnow
from .iocs import defang, defang_text


def build_report(db, email_id):
    e = db.get_email(email_id)
    if not e:
        raise LookupError("Email not found")
    a = json.loads(e["analysis_json"])
    case = db.case_for_email(email_id)
    history = db.case_history(case["id"]) if case else []
    m = a["meta"]
    return {
        "report_type": "MailSentry email investigation report", "tool_version": __version__, "generated_at": utcnow(),
        "investigation_timestamp": e["analysed_at"],
        "case": ({"case_id": case_label(case["id"]), "status": case["status"], "analyst_findings": defang_text(case["findings"]),
                  "created_at": case["created_at"]} if case else {"case_id": None, "status": "No case opened", "analyst_findings": ""}),
        "analyst_notes": [{"timestamp": h["ts"], "actor": h["actor"], "note": defang_text(h["detail"])} for h in history if h["action"] == "Note"],
        "case_history": [{"timestamp": h["ts"], "actor": h["actor"], "action": h["action"], "detail": defang_text(h["detail"])} for h in history],
        "email": {"subject": m["subject"], "from": m["from"], "to": m["to"], "date": m["date"], "message_id": m["message_id"],
                  "sha256_of_raw_message": a["sha256"], "size_bytes": a["size"], "source": e["source"]},
        "relevant_headers": {"Reply-To": m["reply_to"], "Return-Path": m["return_path"], "Received": [defang_text(x) for x in a["received"]],
                             "Authentication (reported, NOT verified)": a["authentication"]},
        "risk": a["risk"],
        "detections": [{**d, "explanation": defang_text(d["explanation"]), "evidence": [defang_text(e) for e in d["evidence"]]} for d in a["detections"]],
        "iocs": [{"type": i["type"], "value_defanged": defang(i["value"], i["type"]), "context": i["context"]} for i in a["iocs"]],
        "attachments": a["attachments"],
        "recommended_response": a["recommended_response"],
        "notes": ["Indicators are defanged. Extraction does not imply maliciousness.", HEURISTIC_NOTICE],
    }


def render_json(report):
    return json.dumps(report, indent=2, ensure_ascii=False)


def _ul(items):
    return "<ul>" + "".join(f"<li>{esc(str(i))}</li>" for i in items) + "</ul>"


def render_html(r):
    risk, em = r["risk"], r["email"]
    dets = "".join(
        f"<div class='det'><h4>{esc(d['name'])} <span class='b {esc(d['severity'].lower())}'>{esc(d['severity'])}</span> "
        f"<small>+{int(d['points'])} pts</small></h4><p>{esc(d['explanation'])}</p>{_ul(d['evidence'])}"
        f"<p><b>Analyst action:</b> {esc(d['action'])}</p></div>" for d in r["detections"]) or "<p>No detections.</p>"
    iocs = "".join(f"<tr><td>{esc(i['type'])}</td><td class='m'>{esc(i['value_defanged'])}</td><td>{esc(i['context'])}</td></tr>" for i in r["iocs"])
    atts = "".join(f"<tr><td>{esc(a['filename'])}</td><td>{esc(a['mime_type'])}</td><td>{int(a['size'])}</td><td class='m'>{esc(a['sha256'])}</td></tr>"
                   for a in r["attachments"]) or "<tr><td colspan=4>No attachments</td></tr>"
    notes = "".join(f"<li><b>{esc(n['timestamp'])}</b> ({esc(n['actor'])}): {esc(n['note'])}</li>" for n in r["analyst_notes"]) or "<li>No analyst notes.</li>"
    auth = r["relevant_headers"]["Authentication (reported, NOT verified)"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MailSentry report {esc(str(r['case']['case_id'] or ''))}</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1b2430}}
h1{{margin-bottom:0}}table{{border-collapse:collapse;width:100%;margin:.5rem 0}}td,th{{border:1px solid #cfd6df;padding:.35rem .5rem;text-align:left;vertical-align:top}}
.m{{font-family:ui-monospace,monospace;font-size:.85em;word-break:break-all}}.det{{border-left:4px solid #8a94a3;padding:.1rem .8rem;margin:.8rem 0;background:#f5f7fa}}
.b{{font-size:.75em;padding:.1rem .4rem;border-radius:3px;color:#fff;background:#6b7686}}.b.critical{{background:#9b1c31}}.b.high{{background:#c2410c}}.b.medium{{background:#a16207}}.b.low{{background:#1d6f8f}}
.warn{{background:#fff7e6;border:1px solid #f0c36d;padding:.6rem;border-radius:4px}}</style></head><body>
<h1>MailSentry investigation report</h1>
<p>Case: <b>{esc(str(r['case']['case_id'] or 'none opened'))}</b> &middot; Status: {esc(r['case']['status'])} &middot; Analysed: {esc(r['investigation_timestamp'])} &middot; Generated: {esc(r['generated_at'])}</p>
<h2>Risk assessment</h2>
<p><b>Score {int(risk['score'])}/100 &mdash; {esc(risk['severity'])}</b> (confidence: {esc(risk['confidence'])})</p>{_ul(risk['reasons'])}
<p class="warn">{esc(risk['notice'])}</p>
<h2>Email metadata</h2><table>
<tr><th>Subject</th><td>{esc(em['subject'])}</td></tr><tr><th>From</th><td>{esc(em['from'])}</td></tr><tr><th>To</th><td>{esc(em['to'])}</td></tr>
<tr><th>Date</th><td>{esc(em['date'])}</td></tr><tr><th>Message-ID</th><td class="m">{esc(em['message_id'])}</td></tr>
<tr><th>Reply-To</th><td>{esc(r['relevant_headers']['Reply-To'])}</td></tr><tr><th>Return-Path</th><td>{esc(r['relevant_headers']['Return-Path'])}</td></tr>
<tr><th>SHA256 (raw message)</th><td class="m">{esc(em['sha256_of_raw_message'])}</td></tr></table>
<h3>Received headers</h3>{_ul(r['relevant_headers']['Received']) if r['relevant_headers']['Received'] else '<p>None</p>'}
<h3>Authentication (reported in headers, not independently verified)</h3>{_ul(auth['raw_headers']) if auth['raw_headers'] else '<p>No authentication headers present.</p>'}
<h2>Detections</h2>{dets}
<h2>Extracted IOCs (defanged)</h2><p>Extraction does not mean an indicator is malicious.</p>
<table><tr><th>Type</th><th>Value</th><th>Context</th></tr>{iocs or '<tr><td colspan=3>None</td></tr>'}</table>
<h2>Attachments</h2><table><tr><th>Filename</th><th>MIME</th><th>Bytes</th><th>SHA256</th></tr>{atts}</table>
<h2>Analyst findings</h2><p>{esc(r['case']['analyst_findings'] or 'None recorded.')}</p>
<h2>Analyst notes</h2><ul>{notes}</ul>
<h2>Recommended response</h2>{_ul(r['recommended_response'])}
<hr><small>MailSentry v{esc(r['tool_version'])} &middot; educational heuristic tool</small></body></html>"""
