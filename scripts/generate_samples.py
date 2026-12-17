"""Generate the SYNTHETIC educational sample emails in ./samples (all domains use the reserved .example TLD,
all IPs are from TEST-NET-3 203.0.113.0/24). Nothing here is real malware or a real brand message."""
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
NOTE = "[SYNTHETIC EDUCATIONAL SAMPLE - not a real message]"


def base(frm, to, subject, n, reply_to=None, return_path=None, auth=None, received=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = frm, to, subject
    m["Date"] = format_datetime(datetime(2026, 3, 2, 9, n, tzinfo=timezone.utc))
    m["Message-ID"] = f"<sample{n}.{n * 7919}@mailsentry-lab.example>"
    m["X-MailSentry-Sample"] = "synthetic educational example"
    if reply_to: m["Reply-To"] = reply_to
    if return_path: m["Return-Path"] = return_path
    if auth: m["Authentication-Results"] = auth
    if received: m["Received"] = received
    return m


def save(name, m):
    (OUT / name).write_bytes(m.as_bytes())


OUT.mkdir(exist_ok=True)

# 1) Credential-harvesting phish: expected CRITICAL
m = base('"PayPal Security Team" <security-alert@paypa1-secure.example>', "victim@mailsentry-lab.example",
         "URGENT: Your account has been suspended - verify immediately", 1,
         reply_to="support-desk@account-verify.example", return_path="<bounce@mailer.account-verify.example>",
         auth="mx.mailsentry-lab.example; spf=fail smtp.mailfrom=paypa1-secure.example; dkim=none; dmarc=fail header.from=paypa1-secure.example",
         received="from mail.paypa1-secure.example ([203.0.113.45]) by mx.mailsentry-lab.example with ESMTP; Mon, 02 Mar 2026 09:01:00 +0000")
m.set_content(f"{NOTE}\nWe detected unauthorized activity. Confirm your password within 24 hours or your account will be suspended.\nhttp://203.0.113.45/paypal/login.php")
m.add_alternative(f"""<html><body><p>{NOTE}</p><p>We detected <b>unauthorized activity</b> on your account.</p>
<p>Visit <a href="http://203.0.113.45/paypal/login.php">https://www.paypal.com/signin</a> to restore access.</p>
<form action="http://203.0.113.45/collect.php" method="post"><input type="text" name="user"><input type="password" name="pw"><input type="submit" value="Verify"></form></body></html>""", subtype="html")
save("phish_01_credential_harvest.eml", m)

# 2) BEC gift-card scam, plain text: expected HIGH
m = base('"Dr. Elena Marsh (CEO)" <elena.marsh@acme-corp-mail.example>', "finance.assistant@acme-corp.example",
         "Quick favour - urgent", 2, reply_to="elena.marsh.ceo@freemail-inbox.example",
         return_path="<bounce@bulk-sender.example>", auth="mx.acme-corp.example; spf=softfail; dkim=none; dmarc=none")
m.set_content(f"""{NOTE}
Hi, I'm in a meeting and can't talk. I need you to purchase 5 gift cards for a client today - this is urgent.
Details and the amounts are here: https://bit.ly/synthetic-demo
Reply to me only by email and keep this confidential.""")
save("phish_02_bec_giftcards.eml", m)

# 3) Macro invoice: expected MEDIUM
m = base('"Accounts Receivable" <billing@northwind-invoices.example>', "ap@mailsentry-lab.example",
         "Invoice 88231 is overdue - payment required", 3)
m.set_content(f"{NOTE}\nYour invoice is overdue. Please review the attached document and arrange payment. Act now to avoid late fees.")
m.add_attachment(b"SYNTHETIC SAMPLE - harmless placeholder bytes, not a real Office file.", maintype="application",
                 subtype="vnd.ms-word.document.macroEnabled.12", filename="Invoice_88231.docm")
save("phish_03_macro_invoice.eml", m)

# 4) Legitimate internal mail: expected INFORMATIONAL
m = base('"Priya Nair" <priya.nair@acme-corp.example>', "team@acme-corp.example", "Q1 planning meeting - agenda", 4,
         auth="mx.acme-corp.example; spf=pass smtp.mailfrom=acme-corp.example; dkim=pass header.d=acme-corp.example; dmarc=pass header.from=acme-corp.example")
m.set_content(f"""{NOTE}
Hi team,
Agenda for Thursday's planning meeting: roadmap review, hiring plan, budget check-in.
Notes live on the wiki: https://wiki.acme-corp.example/q1-planning
Thanks, Priya""")
save("legit_01_team_meeting.eml", m)

# 5) Legitimate order receipt (HTML, matching link text): expected INFORMATIONAL / low
m = base('"Northwind Books" <orders@northwind-books.example>', "reader@mailsentry-lab.example", "Your order #10482 has shipped", 5,
         return_path="<bounce@northwind-books.example>",
         auth="mx.mailsentry-lab.example; spf=pass smtp.mailfrom=northwind-books.example; dkim=pass header.d=northwind-books.example; dmarc=pass")
m.set_content(f"{NOTE}\nYour order has shipped. Track it at https://northwind-books.example/track?id=10482")
m.add_alternative(f"""<html><body><p>{NOTE}</p><p>Thanks for your order! It has shipped.</p>
<p><a href="https://northwind-books.example/track?id=10482">Track your order</a></p></body></html>""", subtype="html")
save("legit_02_order_receipt.eml", m)
print("samples written:", sorted(p.name for p in OUT.glob("*.eml")))
