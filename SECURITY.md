# Security design
Every email is untrusted input.
| Risk | Mitigation (tested in `tests/test_security.py`) |
|---|---|
| Huge uploads | 5 MB cap (`MAX_CONTENT_LENGTH`, validator) → clean 413 |
| Malicious file types | extension allow-list (.eml/.txt), MIME allow-list, magic-byte reject (PE/ELF/ZIP/PDF…), header sniff |
| Path traversal | uploads are never written to disk; names passed through `secure_filename`; report names built from integer IDs |
| XSS (stored/reflected) | Jinja autoescape everywhere, report renderer uses `html.escape`, emails shown as escaped text only, never rendered; JS uses `textContent` |
| Content injection | CSP `default-src 'none'; script-src 'self'; style-src 'self'`, no inline scripts/styles, `frame-ancestors 'none'`, nosniff |
| CSRF | per-session token required on every POST |
| Attachment/URL execution | never executed, never fetched; analyzer has no network code (test asserts it) |
| Credentials | IMAP password only from `MAILSENTRY_IMAP_PASSWORD`; never stored, logged, reported or shown; errors are redacted; `.env`, `instance/`, `*.db` git-ignored |
| Mailbox integrity | read-only `select`, `BODY.PEEK[]`; only SEARCH/FETCH commands used |
| Exposure | binds to 127.0.0.1; warning if overridden. **No authentication** – do not expose to a network |
| Error leakage | generic error pages, no tracebacks |
Report indicators are defanged (`hxxp[://]evil[.]example`).
Found a bug? Open an issue.
