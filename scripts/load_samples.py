"""Analyse every file in ./samples with the real engine and store it in the app database.
Usage: python scripts/load_samples.py      (honours MAILSENTRY_DB; auto-case rules from Settings apply)"""
import os, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mailsentry import analyzer
from mailsentry.db import Database

db = Database(os.environ.get("MAILSENTRY_DB") or ROOT / "instance" / "mailsentry.db")
for f in sorted((ROOT / "samples").glob("*.eml")):
    res = analyzer.analyze_bytes(f.read_bytes())
    eid, created = db.save_analysis(res, "upload", f.name)
    if created:
        db.auto_case_if_needed(eid)
    print(f"{f.name}: {res['risk']['severity']} ({res['risk']['score']}) {'stored' if created else 'already present'}")
