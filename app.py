"""MailSentry Flask application. Run:  python app.py   (binds to 127.0.0.1 by default)."""
import hmac
import json
import os
import re
import secrets
from pathlib import Path

from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, session, url_for

from mailsentry import __version__, analyzer, mailbox, reports, security
from mailsentry.config import ROOT, get_secret_key, load_dotenv
from mailsentry.db import CASE_STATUSES, Database, case_label

NAV = [("overview", "Overview"), ("inbox", "Email Inbox"), ("analyse", "Analyse Email"), ("alerts", "Phishing Alerts"),
       ("cases", "Investigation Cases"), ("iocs", "IOC Explorer"), ("reports_page", "Reports"),
       ("mailbox_config", "Mailbox Configuration"), ("settings", "Settings")]
SEV_OPTIONS = analyzer.SEVERITIES


def create_app(config=None):
    load_dotenv()
    app = Flask(__name__, instance_path=str(ROOT / "instance"), instance_relative_config=True)
    app.config.update(DB_PATH=os.environ.get("MAILSENTRY_DB") or str(Path(app.instance_path) / "mailsentry.db"), MAX_CONTENT_LENGTH=security.MAX_UPLOAD_BYTES + 512 * 1024,
                      START_MONITOR=True, IMAP_FACTORY=None, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
    app.config.update(config or {})
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.secret_key = app.config.get("SECRET_KEY") or get_secret_key(app.instance_path)
    db = app.db = Database(app.config["DB_PATH"])
    app.monitor = mailbox.MailboxMonitor(db, imap_factory=app.config["IMAP_FACTORY"])
    if app.config["START_MONITOR"] and not app.testing:
        app.monitor.start()

    # ------------------------------------------------------------ security plumbing
    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_hex(16)
        return session["_csrf"]

    @app.before_request
    def csrf_protect():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            tok = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
            expected = session.get("_csrf") or ""
            # Both values must be non-empty; otherwise "" == "" would wrongly pass.
            if not tok or not expected or not hmac.compare_digest(tok, expected):
                abort(400, "Invalid or missing CSRF token. Reload the page and try again.")

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                   "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                             "Cache-Control": "no-store"})
        return resp

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(500)
    def err(e):
        code = getattr(e, "code", 500) or 500
        msg = {404: "Page not found.", 413: "Upload too large (5 MB limit).", 500: "Internal error. Details were not exposed; see the server log."}.get(
            code, getattr(e, "description", "Bad request."))
        if code == 500:
            app.logger.error("Unhandled error: %s", type(e).__name__)
        return render_template("error.html", code=code, message=msg), code

    @app.context_processor
    def ctx():
        return {"NAV": NAV, "version": __version__, "csrf_token": csrf_token, "case_label": case_label, "SEV_OPTIONS": SEV_OPTIONS,
                "CASE_STATUSES": CASE_STATUSES}

    @app.template_filter("dt")
    def fmt_dt(s):
        return (s or "").replace("T", " ").replace("Z", " UTC") if s else "never"

    @app.template_filter("defang_text")
    def defang_text_filter(value):
        from mailsentry.iocs import defang_text
        return defang_text(value)

    @app.template_filter("defang")
    def defang_filter(value, kind=None):
        from mailsentry.iocs import defang
        return defang(value, kind)

    # ------------------------------------------------------------ pages
    @app.get("/")
    def overview():
        return render_template("overview.html", s=db.stats(), recent=db.list_emails(limit=8), mb=app.monitor.status())

    @app.get("/inbox")
    def inbox():
        q, sev = request.args.get("q", ""), request.args.get("severity", "")
        return render_template("inbox.html", emails=db.list_emails(q, sev), q=q, sev=sev)

    @app.route("/analyse", methods=["GET", "POST"])
    def analyse():
        if request.method == "GET":
            return render_template("analyse.html")
        f, pasted = request.files.get("eml_file"), request.form.get("raw_email", "")
        try:
            if f and f.filename:
                name, data = security.validate_upload(f.filename, f.mimetype, f.read(security.MAX_UPLOAD_BYTES + 1))
                source = "upload"
            elif pasted.strip():
                data, name, source = security.validate_pasted(pasted), "pasted", "paste"
            else:
                raise ValueError("Choose a .eml file or paste raw email source.")
            result = analyzer.analyze_bytes(data)
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("analyse.html"), 400
        eid, created = db.save_analysis(result, source, name)
        if created:
            db.auto_case_if_needed(eid)
            flash("Email analysed.", "ok")
        else:
            flash("This exact email was already analysed; showing the stored result (no duplicate created).", "info")
        return redirect(url_for("email_detail", email_id=eid))

    @app.get("/email/<int:email_id>")
    def email_detail(email_id):
        e = db.get_email(email_id) or abort(404)
        return render_template("email.html", e=e, a=json.loads(e["analysis_json"]), dets=db.email_detections(email_id), iocs=db.email_iocs(email_id))

    @app.post("/email/<int:email_id>/case")
    def email_case(email_id):
        db.get_email(email_id) or abort(404)
        cid = db.create_case(email_id)
        flash(f"{case_label(cid)} is open for this email.", "ok")
        return redirect(url_for("case_detail", case_id=cid))

    @app.get("/alerts")
    def alerts():
        sev = request.args.get("severity", "")
        return render_template("alerts.html", emails=db.list_emails(severity=sev, min_rank=2), sev=sev)

    @app.get("/cases")
    def cases():
        q, sev, st = request.args.get("q", ""), request.args.get("severity", ""), request.args.get("status", "")
        return render_template("cases.html", cases=db.list_cases(q, sev, st), q=q, sev=sev, st=st)

    @app.get("/case/<int:case_id>")
    def case_detail(case_id):
        c = db.get_case(case_id) or abort(404)
        return render_template("case.html", c=c, history=db.case_history(case_id), iocs=db.email_iocs(c["email_id"]),
                               dets=db.email_detections(c["email_id"]))

    def _case_action(case_id, fn, ok_msg):
        db.get_case(case_id) or abort(404)
        try:
            fn()
            flash(ok_msg, "ok")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("case_detail", case_id=case_id))

    @app.post("/case/<int:case_id>/note")
    def case_note(case_id):
        return _case_action(case_id, lambda: db.add_note(case_id, request.form.get("note", "")), "Note added.")

    @app.post("/case/<int:case_id>/status")
    def case_status(case_id):
        return _case_action(case_id, lambda: db.set_status(case_id, request.form.get("status", "")), "Status updated.")

    @app.post("/case/<int:case_id>/findings")
    def case_findings(case_id):
        return _case_action(case_id, lambda: db.set_findings(case_id, request.form.get("findings", "")), "Findings saved.")

    @app.get("/iocs")
    def iocs():
        kind, q = request.args.get("type", ""), request.args.get("q", "")
        return render_template("iocs.html", rows=db.list_iocs(kind, q), kind=kind, q=q)

    @app.get("/reports")
    def reports_page():
        q = request.args.get("q", "")
        return render_template("reports.html", emails=db.list_emails(q), q=q)

    @app.get("/reports/email/<int:email_id>.<fmt>")
    def report_download(email_id, fmt):
        if fmt not in ("html", "json"):
            abort(404)
        try:
            rep = reports.build_report(db, email_id)
        except LookupError:
            abort(404)
        label = rep["case"]["case_id"] or f"email-{email_id}"
        body = reports.render_html(rep) if fmt == "html" else reports.render_json(rep)
        mime = "text/html; charset=utf-8" if fmt == "html" else "application/json"
        return Response(body, mimetype=mime.split(";")[0], headers={
            "Content-Disposition": f'attachment; filename="mailsentry_{label}.{fmt}"', "Content-Type": mime})

    @app.get("/reports/case/<int:case_id>.<fmt>")
    def report_case(case_id, fmt):
        c = db.get_case(case_id) or abort(404)
        return redirect(url_for("report_download", email_id=c["email_id"], fmt=fmt))

    # ------------------------------------------------------------ mailbox
    @app.route("/mailbox", methods=["GET", "POST"])
    def mailbox_config():
        if request.method == "POST":
            f = request.form
            host, user, folder = f.get("host", "").strip(), f.get("username", "").strip(), f.get("folder", "INBOX").strip() or "INBOX"
            try:
                port, interval = int(f.get("port", "993")), int(f.get("interval", "120"))
                if host and not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
                    raise ValueError("Host may contain only letters, digits, dots and hyphens.")
                if not 1 <= port <= 65535:
                    raise ValueError("Port must be between 1 and 65535.")
                if not 30 <= interval <= 3600:
                    raise ValueError("Polling interval must be between 30 and 3600 seconds.")
                if len(user) > 254 or re.search(r"[\x00-\x1f]", user + folder) or len(folder) > 100:
                    raise ValueError("Username or folder contains invalid characters or is too long.")
            except ValueError as exc:
                flash("Invalid input." if "invalid literal" in str(exc) else str(exc), "error")
                return redirect(url_for("mailbox_config"))
            enabled = "1" if f.get("enabled") else "0"
            db.set_settings(imap_host=host, imap_port=port, imap_user=user, imap_folder=folder, imap_ssl="1" if f.get("ssl") else "0",
                            poll_interval=interval, monitoring_enabled=enabled)
            flash("Mailbox settings saved. Monitoring is " + ("ON." if enabled == "1" else "OFF."), "ok")
            if enabled == "1" and not mailbox.get_password():
                flash(f"Monitoring is enabled but {mailbox.ENV_PASSWORD} is not set, so syncs will fail until you set it and restart.", "error")
            return redirect(url_for("mailbox_config"))
        return render_template("mailbox.html", cfg=mailbox.load_config(db), mb=app.monitor.status(), syncs=db.recent_syncs(10), env=mailbox.ENV_PASSWORD)

    @app.post("/mailbox/test")
    def mailbox_test():
        r = mailbox.test_connection(db, app.config["IMAP_FACTORY"])
        flash(r.get("message") or f"Connection failed: {r.get('error')}", "ok" if r["ok"] else "error")
        return redirect(url_for("mailbox_config"))

    @app.post("/mailbox/sync")
    def mailbox_sync():
        r = mailbox.sync_once(db, app.config["IMAP_FACTORY"])
        if r["ok"]:
            flash(f"Sync complete: {r['new']} new, {r['duplicates']} duplicate, {r['skipped']} skipped.", "ok")
        else:
            flash(f"Sync failed: {r.get('error')}", "error")
        return redirect(url_for("mailbox_config"))

    # ------------------------------------------------------------ settings / api
    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        if request.method == "POST":
            act = request.form.get("action")
            if act == "save":
                v = request.form.get("auto_case_min_severity", "")
                if v in ("None", "Low", "Medium", "High", "Critical"):
                    db.set_settings(auto_case_min_severity=v)
                    flash("Settings saved.", "ok")
                else:
                    flash("Invalid value.", "error")
            elif act == "reset":
                if request.form.get("confirm") == "DELETE":
                    db.reset_all()
                    flash("All emails, cases, IOCs and logs were deleted. Mailbox settings were kept.", "ok")
                else:
                    flash("Type DELETE to confirm.", "error")
            return redirect(url_for("settings"))
        rules = [{"id": k, "name": v[0], "severity": v[1], "points": v[2], "action": v[3]} for k, v in analyzer.RULES.items()]
        return render_template("settings.html", s=db.get_settings(), rules=rules)

    @app.get("/api/stats")
    def api_stats():
        return jsonify(stats=db.stats(), mailbox=app.monitor.status())

    return app


if __name__ == "__main__":
    host = os.environ.get("MAILSENTRY_HOST", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: MailSentry has no authentication. Binding to a non-local address exposes it to your network.")
    create_app().run(host=host, port=int(os.environ.get("MAILSENTRY_PORT", "5000")), debug=False)
