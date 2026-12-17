"""IMAP mailbox monitoring (read-only).

Safety properties:
* Mailbox is opened with select(readonly=True) and messages are fetched with BODY.PEEK[]
  so nothing is marked as read. We never delete, move, flag, forward or reply.
* The password is read ONLY from the MAILSENTRY_IMAP_PASSWORD environment variable.
  It is never stored in the database, logs, reports or error messages.
* Duplicate prevention: per-message key (folder + UIDVALIDITY + UID) AND SHA256 of the raw message.
"""
import imaplib
import logging
import os
import ssl
import threading
import time

from . import analyzer

log = logging.getLogger("mailsentry.mailbox")
ENV_PASSWORD = "MAILSENTRY_IMAP_PASSWORD"
MAX_MESSAGE_BYTES = 10 * 1024 * 1024
BATCH_LIMIT = 50  # newest N unseen messages per cycle
_sync_lock = threading.Lock()


def get_password():
    return os.environ.get(ENV_PASSWORD, "")


def load_config(db):
    s = db.get_settings()
    host = s["imap_host"] or os.environ.get("MAILSENTRY_IMAP_HOST", "")
    user = s["imap_user"] or os.environ.get("MAILSENTRY_IMAP_USER", "")
    try:
        port, interval = int(s["imap_port"]), int(s["poll_interval"])
    except ValueError:
        port, interval = 993, 120
    return {"host": host, "port": port, "username": user, "folder": s["imap_folder"] or "INBOX",
            "use_ssl": s["imap_ssl"] == "1", "interval": max(30, interval), "enabled": s["monitoring_enabled"] == "1"}


def _redact(text, secret):
    text = str(text)
    return text.replace(secret, "[redacted]") if secret else text


def _connect(cfg, factory):
    if factory:
        return factory(cfg["host"], cfg["port"], cfg["use_ssl"])
    if cfg["use_ssl"]:
        return imaplib.IMAP4_SSL(cfg["host"], cfg["port"], ssl_context=ssl.create_default_context(), timeout=20)
    return imaplib.IMAP4(cfg["host"], cfg["port"], timeout=20)


def _precheck(cfg, pw):
    if not cfg["host"] or not cfg["username"]:
        return "Mailbox is not configured (host and username required)."
    if not pw:
        return f"Environment variable {ENV_PASSWORD} is not set."
    return None


def _open(cfg, pw, factory):
    conn = _connect(cfg, factory)
    conn.login(cfg["username"], pw)
    typ, _ = conn.select(cfg["folder"], readonly=True)  # READ-ONLY: server will refuse any modification
    if typ != "OK":
        raise imaplib.IMAP4.error(f"Cannot open folder '{cfg['folder']}' read-only")
    return conn


def _safe_logout(conn):
    try:
        if conn:
            conn.logout()
    except Exception:
        pass


def test_connection(db, imap_factory=None):
    cfg, pw = load_config(db), get_password()
    err = _precheck(cfg, pw)
    if err:
        return {"ok": False, "error": err}
    conn = None
    try:
        conn = _open(cfg, pw, imap_factory)
        typ, data = conn.uid("SEARCH", None, "ALL")
        n = len(data[0].split()) if data and data[0] else 0
        return {"ok": True, "message": f"Connected read-only. Folder '{cfg['folder']}' contains {n} message(s)."}
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as exc:
        return {"ok": False, "error": _redact(f"{type(exc).__name__}: {exc}", pw)}
    finally:
        _safe_logout(conn)


def sync_once(db, imap_factory=None):
    """Fetch new messages, analyse, store, auto-case. Returns a result dict; never raises."""
    if not _sync_lock.acquire(blocking=False):
        return {"ok": False, "error": "A sync is already running."}
    cfg, pw = load_config(db), get_password()
    conn, res = None, {"ok": False, "fetched": 0, "new": 0, "duplicates": 0, "skipped": 0}
    try:
        err = _precheck(cfg, pw)
        if err:
            res["error"] = err
            db.log_sync(False, message=err)
            return res
        conn = _open(cfg, pw, imap_factory)
        typ, v = conn.response("UIDVALIDITY")
        validity = (v[0].decode() if v and isinstance(v[0], bytes) else str(v[0] if v else "0"))
        typ, data = conn.uid("SEARCH", None, "ALL")
        uids = [int(x) for x in data[0].split()] if data and data[0] else []
        keyf = lambda u: f"imap:{cfg['folder']}:{validity}:{u}"
        todo = [u for u in uids if not db.is_processed(keyf(u))][-BATCH_LIMIT:]
        for uid in todo:
            typ, md = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")  # PEEK: does not set \Seen
            raw = next((x[1] for x in (md or []) if isinstance(x, tuple)), b"")
            res["fetched"] += 1
            if not raw or len(raw) > MAX_MESSAGE_BYTES:
                db.mark_processed(keyf(uid))
                res["skipped"] += 1
                continue
            try:
                result = analyzer.analyze_bytes(raw)
            except analyzer.EmailParseError:
                db.mark_processed(keyf(uid))
                res["skipped"] += 1
                continue
            eid, created = db.save_analysis(result, "imap", keyf(uid), processed_key=keyf(uid))
            if created:
                res["new"] += 1
                db.auto_case_if_needed(eid)
            else:
                res["duplicates"] += 1
        res["ok"] = True
        db.log_sync(True, res["fetched"], res["new"], res["duplicates"],
                    f"{res['new']} new, {res['duplicates']} duplicate, {res['skipped']} skipped")
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as exc:
        res["error"] = _redact(f"{type(exc).__name__}: {exc}", pw)
        db.log_sync(False, res["fetched"], res["new"], res["duplicates"], res["error"])
        log.warning("IMAP sync failed: %s", res["error"])
    except Exception as exc:  # last resort - never crash the monitor thread
        res["error"] = f"Unexpected error: {type(exc).__name__}"
        db.log_sync(False, message=res["error"])
        log.exception("Unexpected error during sync")
    finally:
        _safe_logout(conn)
        _sync_lock.release()
    return res


class MailboxMonitor:
    """Background thread: polls every `interval` seconds while monitoring is enabled."""

    def __init__(self, db, imap_factory=None, tick=2.0):
        self.db, self.factory, self.tick = db, imap_factory, tick
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="mailsentry-monitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        last = float("-inf")
        while not self._stop.is_set():
            try:
                cfg = load_config(self.db)
                if cfg["enabled"] and time.monotonic() - last >= cfg["interval"]:
                    last = time.monotonic()
                    sync_once(self.db, self.factory)
            except Exception:
                log.exception("Monitor loop error")
            self._stop.wait(self.tick)

    def status(self):
        cfg = load_config(self.db)
        syncs = self.db.recent_syncs(1)
        return {"enabled": cfg["enabled"], "configured": bool(cfg["host"] and cfg["username"]),
                "password_set": bool(get_password()), "running": bool(self._thread and self._thread.is_alive()),
                "last_success": self.db.last_successful_sync(),
                "last_result": ({"ok": bool(syncs[0]["ok"]), "message": syncs[0]["message"], "ts": syncs[0]["ts"]} if syncs else None),
                "interval": cfg["interval"]}
