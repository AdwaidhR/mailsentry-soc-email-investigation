# MailSentry – SOC Email Investigation & Phishing Triage

A lightweight, working email-investigation platform for SOC Analyst L1 training and portfolio use.
Python 3 · Flask · SQLite · no Docker, no paid APIs, no ML. Runs on a 4 GB laptop.

> **Educational tool.** The risk score is a transparent *heuristic*, not a validated phishing classifier.
> SPF/DKIM/DMARC values are *reported by headers*, never independently verified. See [Known limitations](#known-limitations).

## 1. What it does
Two modes share one analysis engine:
- **Manual:** upload a `.eml` or paste raw source → parsed, scored, IOCs extracted, report generated.
- **Automatic:** poll a dedicated test mailbox over IMAP (read-only) → new mail is analysed, alerts and cases created, duplicates skipped.

Dashboard pages: Overview, Email Inbox, Analyse Email, Phishing Alerts, Investigation Cases, IOC Explorer, Reports, Mailbox Configuration, Settings. Every control is wired to real code.

## 2. Why SOC teams need this workflow
Phishing is a leading intrusion path. Analysts repeatedly do the same steps: read headers, compare sender identities, inspect links and attachments, extract indicators, decide severity, document, escalate. A consistent workflow makes triage faster, evidence-based and auditable.

## 3. Architecture
```mermaid
flowchart LR
  A[.eml upload / paste] --> E[Analysis engine<br/>parse → detect → score → IOCs]
  B[IMAP monitor thread<br/>read-only, BODY.PEEK] --> E
  E --> D[(SQLite<br/>emails · detections · IOCs · cases · history)]
  D --> W[Flask dashboard]
  D --> R[HTML / JSON reports<br/>defanged IOCs]
  W --> C[Case management<br/>notes · status · findings]
```
| File | Role |
|---|---|
| `mailsentry/analyzer.py` | parsing, 19 detection rules, scoring (single source of truth: `RULES`) |
| `mailsentry/iocs.py` | URL/IP/domain extraction, defanging (never resolves or visits anything) |
| `mailsentry/mailbox.py` | IMAP sync + background monitor |
| `mailsentry/db.py` | SQLite persistence, dedup, cases, history |
| `mailsentry/reports.py` | HTML/JSON reports |
| `mailsentry/security.py` | upload validation |
| `app.py` | Flask routes, CSRF, security headers |

## 4. Manual analysis
Analyse Email → upload `samples/phish_01_credential_harvest.eml`. You get score, severity, confidence, each triggered rule with evidence and recommended action, headers, attachment hashes, defanged IOCs, and one-click case creation and reports. Re-uploading identical content shows the stored result (no duplicate).

## 5. Automatic monitoring
A daemon thread wakes every *interval* seconds (30–3600) while monitoring is enabled: login → `select(readonly=True)` → list UIDs → skip ones already recorded (`folder:UIDVALIDITY:UID`) → `FETCH BODY.PEEK[]` → analyse → store → auto-case if severity ≥ threshold (Settings, default Medium). Content is also de-duplicated by SHA256. Failures are logged (password redacted) in the sync log and shown in the UI; the loop never crashes. Up to 50 newest unseen messages per cycle.

## 6. Install on Kali Linux
```bash
sudo apt update && sudo apt install -y python3 python3-venv git
git clone <your-repo-url> mailsentry-soc-email-investigation && cd mailsentry-soc-email-investigation
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/load_samples.py     # optional: load the 5 synthetic samples
python app.py                      # http://127.0.0.1:5000  (local only)
```

## 7. Connect a dedicated test mailbox
See [docs/MAILBOX_SETUP.md](docs/MAILBOX_SETUP.md). Short version: create a throw-away Gmail account, enable 2-step verification, create an app password, then
```bash
cp .env.example .env     # set MAILSENTRY_IMAP_USER; put the app password in MAILSENTRY_IMAP_PASSWORD
python app.py            # Mailbox Configuration → Save → Test connection → Sync now
```
Never use your personal mailbox. **Mailbox mode has NOT been tested against a real server in the development environment** (only against an in-memory fake IMAP) – see Testing.

## 8. Tests
```bash
pip install -r requirements-dev.txt
python -m pytest -q          # 84 automated tests
python scripts/smoke_check.py   # starts the real server, drives it over HTTP
```

## 9. Interpreting findings
Severity bands: 0–9 Informational · 10–24 Low · 25–49 Medium · 50–74 High · 75–100 Critical. Confidence = how many independent indicators agree (or one very heavy one). Informational ≠ safe. A high score is a lead for investigation, not proof. Indicators are never "malicious" merely because they were extracted. Evidence strings show exactly what triggered each rule.

## 10. Explaining it in a SOC interview
See [docs/INTERVIEW.md](docs/INTERVIEW.md).

## Example end-to-end investigation
1. Upload `phish_01_credential_harvest.eml` → **Critical, 100**.
2. Read evidence: display name says “PayPal” but domain is `paypa1-secure.example` (look-alike); Reply-To goes elsewhere; link text shows `paypal.com` but points to a raw IP; form with password field; headers *report* `spf=fail`.
3. Case `CASE-0001` opens automatically. Add note “recipient did not click”, set *In Progress*.
4. IOC Explorer: defanged domain/IP/URL ready for a block-request ticket (validate first).
5. Write findings, close (or reopen later), download the HTML/JSON report.

## Screenshots
Real captures of the running app (synthetic sample data) are in [`docs/screenshots/`](docs/screenshots): overview, inbox, analyse, email analysis, alerts, cases, case detail, IOC explorer, reports, mailbox, settings.
![Overview](docs/screenshots/01-overview.png)
![Email analysis](docs/screenshots/04-email-analysis.png)

## Sample data
`samples/` holds 3 phishing + 2 legitimate **synthetic educational** emails (reserved `.example` domains, TEST-NET IPs, harmless placeholder attachment). Regenerate with `python scripts/generate_samples.py`.

| Sample | Result |
|---|---|
| phish_01_credential_harvest | Critical (100) |
| phish_02_bec_giftcards | High (72) |
| phish_03_macro_invoice | Medium (45) |
| legit_01_team_meeting | Informational (0) |
| legit_02_order_receipt | Informational (0) |

## Known limitations
- Heuristic rules; false positives/negatives expected. Brand list and TLD list are small and static.
- "Registrable domain" is approximated (last two labels + a few multi-part TLDs), not the Public Suffix List.
- No SPF/DKIM/DMARC verification, no threat-intel/reputation lookups, no URL detonation, no attachment sandboxing (by design).
- Nested attachments inside forwarded messages are walked, but archives are not unpacked.
- IMAP password auth only; Microsoft consumer mailboxes require OAuth2 (not implemented).
- Raw emails are not stored (only parsed results and hash), so re-analysis needs the original file.
- Single-user, no login: keep it bound to localhost.

## Future improvements
OAuth2 IMAP, Public Suffix List, YARA/attachment static analysis, optional reputation lookups (opt-in), user accounts, STIX export, per-rule tuning in the UI.

## Security
See [SECURITY.md](SECURITY.md).
