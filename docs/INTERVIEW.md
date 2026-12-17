# Explaining MailSentry in a SOC interview
**30-second pitch.** "I built a local phishing-triage tool. It parses emails with Python's email library, applies 19 transparent rules, scores risk, extracts defanged IOCs, stores everything in SQLite, and supports case management and reports. It can also poll a test mailbox read-only over IMAP. I documented its limits honestly: it's heuristic, and it doesn't verify SPF/DKIM."

**Q: How do you decide an email is phishing?** I don't from one signal. Rules add points: identity (Reply-To mismatch, display-name spoofing, look-alike domain), content (urgency, credential/payment requests), links (text≠destination, raw IP, shortener, forms), attachments (exe/script/macro/HTML). Evidence is shown for each; analyst judgement decides.
**Q: Reply-To mismatch – why does it matter?** The victim sees a trusted sender but replies go to the attacker (classic BEC). I compare registrable domains to reduce false positives from subdomains.
**Q: SPF/DKIM/DMARC?** I only display what headers *report*. Anyone can forge an Authentication-Results header; real verification must happen at your MTA/gateway. I flag reported failures as leads, and say so in the UI.
**Q: What's defanging?** Rewriting `http://evil.com` as `hxxp[://]evil[.]com` so it can't be clicked or auto-linked in tickets.
**Q: Why not visit the URLs?** Visiting can alert the attacker, trigger tracking, or infect the analyst. Use a sandbox/reputation tools under your procedure.
**Q: False positives?** Bulk senders use different Return-Path domains; shorteners are used legitimately. That's why those rules carry low points and the confidence field exists.
**Q: How do you avoid processing the same mail twice?** IMAP key (folder+UIDVALIDITY+UID) and SHA256 of the raw message; both stored in SQLite.
**Q: How is the mailbox kept safe?** Read-only `select`, `BODY.PEEK`, only SEARCH/FETCH; password from an environment variable only, redacted from errors.
**Q: Biggest security risk in the tool itself?** Rendering hostile content. Emails are shown as escaped text, CSP forbids inline script, CSRF tokens on POST. I found and fixed a CSRF bug (empty token equalled empty session) via my own tests.
**Q: What would you improve?** OAuth2 IMAP, Public Suffix List, opt-in reputation lookups, attachment static analysis, authentication, tuning from real labelled data.
**Q: Walk me through an incident.** Alert → open case → read evidence → check who else received it → extract IOCs (defanged) → recommend block/quarantine (validated) → notes/findings → close/report.
