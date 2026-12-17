# Dedicated test mailbox setup
**Use a throw-away account created only for this project. Never your personal or work mailbox.**
## Gmail (app password)
1. Create a new Google account for testing.
2. Turn on 2-Step Verification (Google Account → Security).
3. Security → App passwords → create one named "MailSentry" (16 characters).
4. Gmail settings → Forwarding and POP/IMAP → Enable IMAP.
5. In `.env`: `MAILSENTRY_IMAP_HOST=imap.gmail.com`, `MAILSENTRY_IMAP_USER=<account>`, `MAILSENTRY_IMAP_PASSWORD=<app password>`.
6. Start the app → Mailbox Configuration → port 993, SSL on, folder INBOX → tick *Enable monitoring* → Save → **Test connection** → **Sync now**.
7. From another account, send the test mailbox one of the files in `samples/` as plain text or forward-as-attachment; it appears after the next poll.
Provider settings and policies change; check Google's current documentation if a step differs.
## Other providers
Any IMAP server accepting password/app-password login works (Yahoo app password, Proton Bridge, self-hosted Dovecot). Microsoft Outlook.com/Microsoft 365 generally need OAuth2, which MailSentry does not implement.
## Troubleshooting
`AUTHENTICATIONFAILED` → wrong app password or IMAP disabled. "Environment variable … not set" → export it in the same shell that runs `python app.py`, then restart. The sync log on the Mailbox page shows each attempt.
