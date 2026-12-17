from email.message import EmailMessage

SAMPLES = __import__("pathlib").Path(__file__).resolve().parent.parent / "samples"


def make_eml(frm="Alice <alice@acme.example>", to="bob@acme.example", subject="Hello", body="Plain body", html=None,
             reply_to=None, return_path=None, auth=None, received=None, attachments=(), message_id="<id1@acme.example>", date="Mon, 02 Mar 2026 09:00:00 +0000"):
    m = EmailMessage()
    if frm: m["From"] = frm
    m["To"], m["Subject"] = to, subject
    if date: m["Date"] = date
    if message_id: m["Message-ID"] = message_id
    if reply_to: m["Reply-To"] = reply_to
    if return_path: m["Return-Path"] = return_path
    if auth: m["Authentication-Results"] = auth
    if received: m["Received"] = received
    m.set_content(body)
    if html: m.add_alternative(html, subtype="html")
    for fn, mime, data in attachments:
        mt, st = mime.split("/")
        m.add_attachment(data, maintype=mt, subtype=st, filename=fn)
    return m.as_bytes()


def sample(name):
    return (SAMPLES / name).read_bytes()
