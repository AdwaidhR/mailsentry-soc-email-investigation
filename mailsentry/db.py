"""SQLite persistence: emails, detections, IOCs, cases, history, settings, sync log."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from .analyzer import SEVERITIES, SEVERITY_RANK

CASE_STATUSES = ["Open", "In Progress", "Closed"]
DEFAULT_SETTINGS = {
    "imap_host": "", "imap_port": "993", "imap_user": "", "imap_folder": "INBOX", "imap_ssl": "1",
    "poll_interval": "120", "monitoring_enabled": "0", "auto_case_min_severity": "Medium",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS emails(
  id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL UNIQUE, source TEXT NOT NULL, source_ref TEXT,
  subject TEXT, sender TEXT, sender_domain TEXT, recipient TEXT, date_header TEXT, message_id TEXT,
  analysed_at TEXT NOT NULL, risk_score INTEGER NOT NULL, severity TEXT NOT NULL, severity_rank INTEGER NOT NULL,
  confidence TEXT, analysis_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS detections(
  id INTEGER PRIMARY KEY AUTOINCREMENT, email_id INTEGER NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
  rule TEXT, name TEXT, severity TEXT, points INTEGER, explanation TEXT, evidence_json TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS attachments(
  id INTEGER PRIMARY KEY AUTOINCREMENT, email_id INTEGER NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
  filename TEXT, mime_type TEXT, size INTEGER, sha256 TEXT);
CREATE TABLE IF NOT EXISTS iocs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, value TEXT NOT NULL, first_seen TEXT NOT NULL,
  UNIQUE(type, value));
CREATE TABLE IF NOT EXISTS ioc_sources(
  ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE, email_id INTEGER NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
  context TEXT NOT NULL, PRIMARY KEY(ioc_id, email_id, context));
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY AUTOINCREMENT, email_id INTEGER NOT NULL UNIQUE REFERENCES emails(id) ON DELETE CASCADE,
  subject TEXT, sender TEXT, severity TEXT, severity_rank INTEGER, risk_score INTEGER, detected_at TEXT,
  status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open','In Progress','Closed')),
  findings TEXT NOT NULL DEFAULT '', created_by TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS case_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  ts TEXT NOT NULL, actor TEXT, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS processed_ids(key TEXT PRIMARY KEY, email_id INTEGER, ts TEXT);
CREATE TABLE IF NOT EXISTS sync_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, ok INTEGER NOT NULL, fetched INTEGER DEFAULT 0,
  new_count INTEGER DEFAULT 0, duplicates INTEGER DEFAULT 0, message TEXT);
CREATE INDEX IF NOT EXISTS idx_emails_rank ON emails(severity_rank);
"""


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def case_label(case_id):
    return f"CASE-{int(case_id):04d}"


def _like(q):
    q = (q or "").strip()[:100].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{q}%"


class Database:
    def __init__(self, path):
        self.path = str(path)
        self._init()

    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=15)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

    def _init(self):
        with self.conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)

    # ---------------------------------------------------------- settings
    def get_settings(self):
        with self.conn() as c:
            saved = {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM settings")}
        return {**DEFAULT_SETTINGS, **saved}

    def set_settings(self, **kv):
        with self.conn() as c:
            for k, v in kv.items():
                c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, str(v)))

    # ---------------------------------------------------------- emails
    def save_analysis(self, result, source, source_ref="", processed_key=None):
        """Persist an analysis. Returns (email_id, created). Duplicate content (same SHA256) is NOT stored twice."""
        try:
            with self.conn() as c:
                row = c.execute("SELECT id FROM emails WHERE sha256=?", (result["sha256"],)).fetchone()
                if row:
                    if processed_key:
                        c.execute("INSERT OR IGNORE INTO processed_ids VALUES(?,?,?)", (processed_key, row["id"], utcnow()))
                    return row["id"], False
                m, r = result["meta"], result["risk"]
                now = utcnow()
                cur = c.execute(
                    "INSERT INTO emails(sha256,source,source_ref,subject,sender,sender_domain,recipient,date_header,message_id,"
                    "analysed_at,risk_score,severity,severity_rank,confidence,analysis_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (result["sha256"], source, source_ref, m["subject"], m["from_addr"] or m["from"], m["from_domain"], m["to"],
                     m["date"], m["message_id"], now, r["score"], r["severity"], SEVERITY_RANK[r["severity"]], r["confidence"],
                     json.dumps(result)))
                eid = cur.lastrowid
                for d in result["detections"]:
                    c.execute("INSERT INTO detections(email_id,rule,name,severity,points,explanation,evidence_json,action) VALUES(?,?,?,?,?,?,?,?)",
                              (eid, d["rule"], d["name"], d["severity"], d["points"], d["explanation"], json.dumps(d["evidence"]), d["action"]))
                for a in result["attachments"]:
                    c.execute("INSERT INTO attachments(email_id,filename,mime_type,size,sha256) VALUES(?,?,?,?,?)",
                              (eid, a["filename"], a["mime_type"], a["size"], a["sha256"]))
                for i in result["iocs"]:
                    c.execute("INSERT OR IGNORE INTO iocs(type,value,first_seen) VALUES(?,?,?)", (i["type"], i["value"], now))
                    iid = c.execute("SELECT id FROM iocs WHERE type=? AND value=?", (i["type"], i["value"])).fetchone()["id"]
                    c.execute("INSERT OR IGNORE INTO ioc_sources VALUES(?,?,?)", (iid, eid, i["context"]))
                if processed_key:
                    c.execute("INSERT OR IGNORE INTO processed_ids VALUES(?,?,?)", (processed_key, eid, now))
                return eid, True
        except sqlite3.IntegrityError:  # concurrent insert of the same email
            with self.conn() as c:
                row = c.execute("SELECT id FROM emails WHERE sha256=?", (result["sha256"],)).fetchone()
            if row:
                return row["id"], False
            raise

    def is_processed(self, key):
        with self.conn() as c:
            return c.execute("SELECT 1 FROM processed_ids WHERE key=?", (key,)).fetchone() is not None

    def mark_processed(self, key):
        with self.conn() as c:
            c.execute("INSERT OR IGNORE INTO processed_ids VALUES(?,NULL,?)", (key, utcnow()))

    def get_email(self, email_id):
        with self.conn() as c:
            return c.execute("SELECT e.*, cs.id AS case_id, cs.status AS case_status FROM emails e "
                             "LEFT JOIN cases cs ON cs.email_id=e.id WHERE e.id=?", (email_id,)).fetchone()

    def list_emails(self, q="", severity="", min_rank=0, limit=200):
        sql = ("SELECT e.id,e.subject,e.sender,e.source,e.analysed_at,e.risk_score,e.severity,e.confidence,"
               "cs.id AS case_id, cs.status AS case_status FROM emails e LEFT JOIN cases cs ON cs.email_id=e.id WHERE e.severity_rank>=?")
        args = [min_rank]
        if q:
            sql += " AND (e.subject LIKE ? ESCAPE '\\' OR e.sender LIKE ? ESCAPE '\\' OR e.message_id LIKE ? ESCAPE '\\' OR e.sha256 LIKE ? ESCAPE '\\')"
            args += [_like(q)] * 4
        if severity in SEVERITIES:
            sql += " AND e.severity=?"
            args.append(severity)
        sql += " ORDER BY e.id DESC LIMIT ?"
        args.append(int(limit))
        with self.conn() as c:
            return c.execute(sql, args).fetchall()

    def email_detections(self, email_id):
        with self.conn() as c:
            rows = c.execute("SELECT * FROM detections WHERE email_id=? ORDER BY points DESC", (email_id,)).fetchall()
        return [{**dict(r), "evidence": json.loads(r["evidence_json"])} for r in rows]

    def email_iocs(self, email_id):
        with self.conn() as c:
            return c.execute("SELECT i.type,i.value,s.context FROM ioc_sources s JOIN iocs i ON i.id=s.ioc_id "
                             "WHERE s.email_id=? ORDER BY i.type,i.value", (email_id,)).fetchall()

    def stats(self):
        with self.conn() as c:
            one = lambda sql: c.execute(sql).fetchone()[0]
            by = {s: 0 for s in SEVERITIES}
            for r in c.execute("SELECT severity, COUNT(*) n FROM emails GROUP BY severity"):
                by[r["severity"]] = r["n"]
            cases = {s: 0 for s in CASE_STATUSES}
            for r in c.execute("SELECT status, COUNT(*) n FROM cases GROUP BY status"):
                cases[r["status"]] = r["n"]
            uncased = one("SELECT COUNT(*) FROM emails e WHERE severity_rank>=2 AND NOT EXISTS (SELECT 1 FROM cases c WHERE c.email_id=e.id)")
            return {"total": one("SELECT COUNT(*) FROM emails"), "suspicious": one("SELECT COUNT(*) FROM emails WHERE severity_rank>=2"),
                    "high_critical": one("SELECT COUNT(*) FROM emails WHERE severity_rank>=3"),
                    "awaiting": cases["Open"] + uncased, "by_severity": by, "cases": cases, "uncased_alerts": uncased,
                    "iocs": one("SELECT COUNT(*) FROM iocs")}

    # ---------------------------------------------------------- cases
    def _history(self, c, case_id, action, detail="", actor="system"):
        c.execute("INSERT INTO case_history(case_id,ts,actor,action,detail) VALUES(?,?,?,?,?)", (case_id, utcnow(), actor, action, detail))

    def create_case(self, email_id, actor="analyst"):
        """Open a case for an email (idempotent: one case per email). Returns case id."""
        with self.conn() as c:
            row = c.execute("SELECT id FROM cases WHERE email_id=?", (email_id,)).fetchone()
            if row:
                return row["id"]
            e = c.execute("SELECT * FROM emails WHERE id=?", (email_id,)).fetchone()
            if not e:
                raise ValueError("Email not found")
            now = utcnow()
            cur = c.execute("INSERT INTO cases(email_id,subject,sender,severity,severity_rank,risk_score,detected_at,status,created_by,created_at,updated_at) "
                            "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (email_id, e["subject"], e["sender"], e["severity"], e["severity_rank"],
                                                              e["risk_score"], e["analysed_at"], "Open", actor, now, now))
            self._history(c, cur.lastrowid, "Case opened", f"Created by {actor} from email #{email_id}", actor)
            return cur.lastrowid

    def auto_case_if_needed(self, email_id):
        thr = self.get_settings()["auto_case_min_severity"]
        e = self.get_email(email_id)
        if thr in SEVERITY_RANK and thr != "Informational" and e and e["severity_rank"] >= SEVERITY_RANK[thr]:
            return self.create_case(email_id, actor="auto-monitor")
        return None

    def get_case(self, case_id):
        with self.conn() as c:
            return c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()

    def case_for_email(self, email_id):
        with self.conn() as c:
            return c.execute("SELECT * FROM cases WHERE email_id=?", (email_id,)).fetchone()

    def list_cases(self, q="", severity="", status=""):
        sql, args = "SELECT * FROM cases WHERE 1=1", []
        if q:
            sql += " AND (subject LIKE ? ESCAPE '\\' OR sender LIKE ? ESCAPE '\\' OR findings LIKE ? ESCAPE '\\' OR ('CASE-' || printf('%04d', id)) LIKE ? ESCAPE '\\')"
            args += [_like(q)] * 4
        if severity in SEVERITIES:
            sql += " AND severity=?"
            args.append(severity)
        if status in CASE_STATUSES:
            sql += " AND status=?"
            args.append(status)
        with self.conn() as c:
            return c.execute(sql + " ORDER BY id DESC LIMIT 500", args).fetchall()

    def case_history(self, case_id):
        with self.conn() as c:
            return c.execute("SELECT * FROM case_history WHERE case_id=? ORDER BY id", (case_id,)).fetchall()

    def add_note(self, case_id, note, actor="analyst"):
        note = (note or "").strip()
        if not note:
            raise ValueError("Note cannot be empty.")
        if len(note) > 5000:
            raise ValueError("Note is longer than 5000 characters.")
        with self.conn() as c:
            if not c.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
                raise ValueError("Case not found")
            self._history(c, case_id, "Note", note, actor)
            c.execute("UPDATE cases SET updated_at=? WHERE id=?", (utcnow(), case_id))

    def set_status(self, case_id, status, actor="analyst"):
        if status not in CASE_STATUSES:
            raise ValueError("Invalid status.")
        with self.conn() as c:
            row = c.execute("SELECT status FROM cases WHERE id=?", (case_id,)).fetchone()
            if not row:
                raise ValueError("Case not found")
            old = row["status"]
            if old == status:
                return
            c.execute("UPDATE cases SET status=?, updated_at=? WHERE id=?", (status, utcnow(), case_id))
            self._history(c, case_id, "Reopened" if old == "Closed" else "Status changed", f"{old} -> {status}", actor)

    def set_findings(self, case_id, text, actor="analyst"):
        text = (text or "").strip()
        if len(text) > 10000:
            raise ValueError("Findings are longer than 10000 characters.")
        with self.conn() as c:
            if not c.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
                raise ValueError("Case not found")
            c.execute("UPDATE cases SET findings=?, updated_at=? WHERE id=?", (text, utcnow(), case_id))
            self._history(c, case_id, "Findings updated", f"{len(text)} characters", actor)

    # ---------------------------------------------------------- IOCs
    def list_iocs(self, kind="", q=""):
        sql = ("SELECT i.id,i.type,i.value,i.first_seen,COUNT(DISTINCT s.email_id) AS email_count,"
               "group_concat(DISTINCT s.email_id) AS email_ids, group_concat(DISTINCT cs.id) AS case_ids "
               "FROM iocs i JOIN ioc_sources s ON s.ioc_id=i.id LEFT JOIN cases cs ON cs.email_id=s.email_id WHERE 1=1")
        args = []
        if kind in ("ipv4", "ipv6", "domain", "url", "sha256"):
            sql += " AND i.type=?"
            args.append(kind)
        if q:
            sql += " AND i.value LIKE ? ESCAPE '\\'"
            args.append(_like(q))
        sql += " GROUP BY i.id ORDER BY email_count DESC, i.id DESC LIMIT 500"
        with self.conn() as c:
            rows = c.execute(sql, args).fetchall()
        ints = lambda s: [int(x) for x in s.split(",")] if s else []
        return [{**dict(r), "email_ids": ints(r["email_ids"]), "case_ids": ints(r["case_ids"])} for r in rows]

    # ---------------------------------------------------------- sync log
    def log_sync(self, ok, fetched=0, new=0, dup=0, message=""):
        with self.conn() as c:
            c.execute("INSERT INTO sync_log(ts,ok,fetched,new_count,duplicates,message) VALUES(?,?,?,?,?,?)", (utcnow(), int(ok), fetched, new, dup, message[:500]))

    def recent_syncs(self, n=10):
        with self.conn() as c:
            return c.execute("SELECT * FROM sync_log ORDER BY id DESC LIMIT ?", (n,)).fetchall()

    def last_successful_sync(self):
        with self.conn() as c:
            r = c.execute("SELECT ts FROM sync_log WHERE ok=1 ORDER BY id DESC LIMIT 1").fetchone()
        return r["ts"] if r else None

    def reset_all(self):
        """Delete analysis data (settings are kept)."""
        with self.conn() as c:
            for t in ("case_history", "cases", "ioc_sources", "iocs", "attachments", "detections", "processed_ids", "sync_log", "emails"):
                c.execute(f"DELETE FROM {t}")
