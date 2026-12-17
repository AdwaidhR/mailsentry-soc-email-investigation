"""MailSentry analysis engine (shared by manual upload AND mailbox monitoring).

Pipeline:  raw bytes -> parse_email() -> run_detections() -> score -> result dict

The score is a transparent, additive, rule-based HEURISTIC. It is NOT a validated
phishing classifier. Every rule has a fixed weight listed in RULES, and every
detection carries the evidence that triggered it.
"""
import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from . import iocs as ioc_utils

SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

HEURISTIC_NOTICE = (
    "The risk score is a heuristic, rule-based estimate produced for training and triage. "
    "It is not a validated commercial phishing classifier and can produce false positives "
    "and false negatives. Authentication results shown are values REPORTED in email headers; "
    "MailSentry does not independently verify SPF, DKIM or DMARC."
)

MAX_TEXT_STORED = 30000


class EmailParseError(ValueError):
    """Raised when input cannot be treated as an RFC 5322 email message."""


def severity_for_score(score):
    """Score bands: 0-9 Informational, 10-24 Low, 25-49 Medium, 50-74 High, 75-100 Critical."""
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Informational"


# rule_id: (name, default severity, default points, recommended analyst action)
RULES = {
    "reply_to_mismatch": ("Sender / Reply-To mismatch", "Medium", 15,
        "Do not reply. Verify the request with the purported sender through a known-good channel; review the Reply-To domain."),
    "return_path_mismatch": ("Return-Path differs from sender domain", "Low", 8,
        "Check whether the Return-Path belongs to a legitimate mail service; common with bulk senders, suspicious otherwise."),
    "display_name_spoofing": ("Display-name spoofing indicator", "Medium", 20,
        "Compare the display name with the real sending address; treat the message as impersonation until verified."),
    "suspicious_sender_domain": ("Suspicious sender domain", "Medium", 20,
        "Review domain age/registration in your approved tooling; consider blocking the sender domain."),
    "urgent_language": ("Urgent or threatening language", "Low", 10,
        "Treat pressure tactics as a social-engineering signal; do not act on the deadline."),
    "credential_request": ("Credential / sensitive-data request", "High", 25,
        "Do not enter credentials. If anyone did, reset the password and review sign-in activity."),
    "payment_request": ("Financial payment request", "Medium", 15,
        "Verify any payment or bank-detail change out-of-band with the finance contact."),
    "suspicious_url_destination": ("Suspicious URL destination", "Medium", 15,
        "Do not visit the URL. Check it in a sandbox or URL-reputation tool per your SOC procedure."),
    "url_text_mismatch": ("Link text does not match link destination", "High", 25,
        "Do not click. The visible link text hides a different destination - a classic phishing technique."),
    "ip_in_url": ("IP address used directly in URL", "Medium", 20,
        "Legitimate services rarely link to raw IPs. Treat as suspicious; block/monitor the IP if confirmed."),
    "url_shortener": ("URL shortener used", "Low", 10,
        "Expand the link safely (e.g. in a sandbox) before judging it; shorteners hide the destination."),
    "html_form": ("HTML form embedded in email", "Medium", 15,
        "Forms inside emails can submit data to attackers. Do not interact with them."),
    "attachment_executable": ("Executable / script attachment", "Critical", 40,
        "Do not open. Quarantine the message, search for other recipients, hash-check the file in your approved tooling."),
    "attachment_macro_or_html": ("Macro-enabled Office or HTML attachment", "Medium", 20,
        "Do not open. Macro documents and HTML attachments are common malware / credential-phishing carriers."),
    "attachment_archive": ("Archive / disk-image attachment", "Low", 10,
        "Archives can conceal payloads. Inspect in a sandbox only, never on a production workstation."),
    "auth_failure_reported": ("Authentication failure reported in headers", "Medium", 12,
        "Header-reported failure is a useful lead. Confirm in your mail gateway logs; headers can be forged."),
    "auth_reported_pass": ("Authentication pass reported (not verified)", "Informational", 0,
        "A reported pass does not prove legitimacy; headers added by other servers can be forged."),
    "auth_headers_absent": ("No authentication results in headers", "Informational", 0,
        "Cannot assess SPF/DKIM/DMARC from this message; check mail-gateway logs."),
    "missing_core_headers": ("Missing core headers (From/Date/Message-ID)", "Low", 5,
        "Malformed or hand-crafted messages often omit standard headers; inspect the raw source."),
}

RESPONSE_BY_SEVERITY = {
    "Critical": ["Do not interact with links or attachments.", "Quarantine the message and search for other recipients of the same sender / subject / hashes.",
                 "Block the sender and extracted IOCs via your approved controls after validation.", "If any user interacted, reset credentials and escalate to L2 / incident response."],
    "High": ["Do not interact with links or attachments.", "Quarantine the message and check for other recipients.",
             "Validate indicators with approved tooling before blocking.", "Escalate per SOC runbook if user interaction is suspected."],
    "Medium": ["Review the evidence and confirm with the recipient whether the email was expected.",
               "Open an investigation case and track IOCs.", "Consider user awareness feedback."],
    "Low": ["Review the flagged indicators; likely benign but verify the sender if unexpected."],
    "Informational": ["No suspicious indicators triggered. This does not prove the email is safe; apply normal judgement."],
}

BRAND_KEYS = ["paypal", "microsoft", "office365", "google", "apple", "amazon", "netflix", "fedex", "docusign",
              "dropbox", "linkedin", "facebook", "instagram", "whatsapp", "adobe", "hdfcbank", "icicibank", "hmrc"]
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
                   "support", "rest", "icu", "buzz", "cam", "loan", "men", "bid", "monster"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "bit.do", "v.gd"}
MULTI_TLDS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "co.jp", "co.nz", "com.br", "com.sg"}

EXEC_EXT = {".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".msi", ".dll", ".jar", ".vbs", ".vbe", ".js", ".jse",
            ".wsf", ".wsh", ".ps1", ".psm1", ".hta", ".lnk", ".reg", ".cpl", ".sh"}
MACRO_HTML_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlsb", ".xlam", ".html", ".htm", ".shtml", ".svg"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img", ".gz", ".tar", ".ace", ".cab"}
DOUBLE_EXT_RE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt)\.(exe|scr|bat|cmd|js|vbs|com|pif|lnk|hta)$", re.I)
BENIGN_MIME_PREFIXES = ("image/", "text/plain", "application/pdf")

URGENT_PATTERNS = [r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bact now\b", r"\bwithin 24 hours\b",
    r"account (will be |has been )?(suspended|locked|closed|disabled|terminated|limited)", r"\bfinal (notice|warning)\b",
    r"\bunauthori[sz]ed (login|access|activity)\b", r"\blegal action\b", r"\bfailure to (comply|respond)\b",
    r"\bexpires? (today|soon|in \d+)", r"\blast chance\b", r"\byour account has been compromised\b"]
CREDENTIAL_PATTERNS = [
    r"(enter|confirm|verify|provide|send|reply with|update|re-?enter) (your )?(current )?(password|passcode|credentials|login details|one-time (code|password)|otp|pin|ssn|social security( number)?|card number|cvv)",
    r"sign[- ]?in (to|here) (verify|confirm|restore|unlock)", r"log ?in to (verify|confirm|restore|unlock)",
    r"click (the )?(link|button)? ?below to (verify|confirm|log ?in|sign ?in|restore)"]
PAYMENT_PATTERNS = [r"wire transfer", r"bank (account|details|transfer)", r"gift ?cards?", r"routing number",
    r"(payment|invoice|remittance) (is |are )?(overdue|past due|due|pending|required|outstanding)", r"unpaid invoice",
    r"update (your )?(billing|payment) (information|details|method)", r"\b(bitcoin|btc)\b", r"change (of|in) (bank|account) details"]
_URGENT, _CRED, _PAY = ([re.compile(p, re.I) for p in ps] for ps in (URGENT_PATTERNS, CREDENTIAL_PATTERNS, PAYMENT_PATTERNS))

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
AUTH_BAD = {"fail": 12, "permerror": 12, "temperror": 12, "softfail": 6, "neutral": 6, "none": 4}
AUTH_ORDER = ["fail", "permerror", "temperror", "softfail", "neutral", "none", "pass"]
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a"})
EMAIL_IN_TEXT = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


# ---------------------------------------------------------------- helpers
def _clip(s, n=300):
    s = str(s)
    return s if len(s) <= n else s[:n] + "..."


def _det(rule, explanation, evidence, points=None, severity=None):
    name, sev, pts, action = RULES[rule]
    return {"rule": rule, "name": name, "severity": severity or sev,
            "points": pts if points is None else points,
            "explanation": explanation, "evidence": [_clip(e) for e in evidence][:10], "action": action}


def registrable(domain):
    """Approximate registrable domain (last two labels, or three for known multi-part TLDs)."""
    parts = (domain or "").lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else (domain or "").lower()


def _variants(label):
    return {label.translate(LEET), label.replace("rn", "m"), label.replace("1", "i"), label.replace("vv", "w")} - {label}


def domain_flags(domain):
    """Return (reasons, strong). 'strong' = impersonation-style indicator; TLD-only is weak."""
    labels = domain.lower().strip(".").split(".")
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    subs, tld = labels[:-2], labels[-1]
    reasons, strong = [], False
    if any(l.startswith("xn--") for l in labels):
        reasons.append("punycode (xn--) label: possible look-alike / homograph domain")
        strong = True
    tokens = re.split(r"-+", sld) + [re.sub(r"\d+$", "", sld)]
    for brand in BRAND_KEYS:
        if sld == brand:
            break  # exact brand name: ownership cannot be verified here, so no flag
        if brand in tokens:
            reasons.append(f"brand '{brand}' embedded in unrelated domain '{registrable(domain)}'")
            strong = True
        elif brand not in sld and any(brand in v for v in _variants(sld)):
            reasons.append(f"'{sld}' looks like a character-substitution look-alike of '{brand}'")
            strong = True
        if any(brand in s for s in subs):
            reasons.append(f"brand '{brand}' used as sub-domain of '{registrable(domain)}'")
            strong = True
    if tld in SUSPICIOUS_TLDS:
        reasons.append(f"TLD '.{tld}' is frequently abused (weak signal)")
    if sld.count("-") >= 3:
        reasons.append("many hyphens in domain name")
    return reasons, strong


def _hdr(msg, name):
    try:
        v = msg.get(name)
        return CTRL_RE.sub("", " ".join(str(v).split())) if v is not None else ""
    except Exception:  # malformed header: treat as absent rather than crash
        return ""


def _addr(value):
    name, addr = parseaddr(value or "")
    addr = addr.strip().lower()
    return name.strip(), addr, (addr.rsplit("@", 1)[1] if "@" in addr else "")


def _part_text(part):
    try:
        return part.get_content()
    except Exception:
        try:
            return (part.get_payload(decode=True) or b"").decode(part.get_content_charset() or "utf-8", "replace")
        except Exception:
            return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


class _HtmlScan(HTMLParser):
    """Collects links, forms and visible text from an HTML body. Never renders or fetches anything."""

    def __init__(self):
        super().__init__()
        self.anchors, self.forms, self.text, self.password_inputs = [], [], [], 0
        self._cur = self._form = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._cur = {"href": (a.get("href") or "").strip(), "text": ""}
        elif tag == "form":
            self._form = {"action": (a.get("action") or "").strip(), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input":
            t = (a.get("type") or "text").lower()
            if t == "password":
                self.password_inputs += 1
            if self._form is not None:
                self._form["inputs"].append(t)

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._cur is not None:
            self.anchors.append(self._cur)
            self._cur = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._cur is not None:
            self._cur["text"] += data


# ---------------------------------------------------------------- parsing
def parse_email(raw):
    """Parse raw RFC 5322 bytes into a plain dict. Raises EmailParseError on unusable input."""
    if not raw or not raw.strip():
        raise EmailParseError("Empty input: nothing to analyse.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:
        raise EmailParseError(f"Could not parse message: {type(exc).__name__}") from exc
    if not msg.keys():
        raise EmailParseError("No email headers found. Provide a raw RFC 5322 message (.eml).")

    from_name, from_addr, from_dom = _addr(_hdr(msg, "From"))
    rp_name, rp_addr, rp_dom = _addr(_hdr(msg, "Return-Path"))
    try:
        reply_list = [(n, a.lower()) for n, a in getaddresses([_hdr(msg, "Reply-To")]) if a]
    except Exception:
        reply_list = []
    try:
        received = [" ".join(str(h).split()) for h in (msg.get_all("Received") or [])]
    except Exception:
        received = []

    auth = {"spf": [], "dkim": [], "dmarc": []}
    auth_raw = []
    for h in msg.get_all("Authentication-Results") or []:
        h = " ".join(str(h).split())
        auth_raw.append(h)
        for m in AUTH_RE.finditer(h):
            auth[m.group(1).lower()].append(m.group(2).lower())
    for h in msg.get_all("Received-SPF") or []:
        h = " ".join(str(h).split())
        auth_raw.append(h)
        m = re.match(r"\s*([a-z]+)", h, re.I)
        if m:
            auth["spf"].append(m.group(1).lower())

    plain, html_src, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        try:
            fname = part.get_filename()
        except Exception:
            fname = None
        disp = part.get_content_disposition()
        if fname or disp == "attachment" or not ctype.startswith("text/"):
            data = part.get_payload(decode=True) or b""
            fn = CTRL_RE.sub("", (fname or "(unnamed)").replace("\\", "/").split("/")[-1])[:255]
            ext = ("." + fn.rsplit(".", 1)[1].lower()) if "." in fn else ""
            attachments.append({"filename": fn, "mime_type": ctype, "size": len(data), "extension": ext,
                                "sha256": hashlib.sha256(data).hexdigest(),
                                "bidi_or_control_chars": bool(CTRL_RE.search(fname or ""))})
        elif ctype == "text/html":
            html_src.append(_part_text(part))
        else:
            plain.append(_part_text(part))

    plain_text, html_text_src = "\n".join(plain), "\n".join(html_src)
    scan = _HtmlScan()
    try:
        scan.feed(html_text_src)
        scan.close()
    except Exception:
        pass  # malformed HTML must never crash analysis
    html_visible = " ".join(" ".join(scan.text).split())

    return {
        "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
        "defects": [type(d).__name__ for d in getattr(msg, "defects", [])][:10],
        "headers": {
            "from": _hdr(msg, "From"), "from_name": from_name, "from_addr": from_addr, "from_domain": from_dom,
            "to": _hdr(msg, "To"), "subject": _hdr(msg, "Subject"), "date": _hdr(msg, "Date"),
            "reply_to": _hdr(msg, "Reply-To"), "reply_to_list": reply_list,
            "return_path": _hdr(msg, "Return-Path"), "return_path_addr": rp_addr, "return_path_domain": rp_dom,
            "message_id": _hdr(msg, "Message-ID"), "received": received,
        },
        "auth_raw": auth_raw, "auth": auth,
        "plain_text": plain_text, "html_source": html_text_src, "html_text": html_visible,
        "anchors": scan.anchors, "forms": scan.forms, "password_inputs": scan.password_inputs,
        "attachments": attachments,
    }


# ---------------------------------------------------------------- URLs & IOCs
def collect_urls(p):
    urls = {}
    for u in ioc_utils.extract_urls(p["plain_text"]):
        urls.setdefault(u, "body text")
    for u in ioc_utils.extract_urls(p["html_text"]):
        urls.setdefault(u, "html text")
    for a in p["anchors"]:
        if re.match(r"(?i)(https?|ftp)://", a["href"]):
            urls.setdefault(a["href"], "html link")
    for f in p["forms"]:
        if re.match(r"(?i)(https?|ftp)://", f["action"]):
            urls.setdefault(f["action"], "form action")
    return [{"url": u, "host": ioc_utils.host_of(u), "source": s} for u, s in urls.items()]


def collect_iocs(p, urls):
    out = {}

    def add(kind, value, ctx):
        out.setdefault((kind, value), ctx)

    for u in urls:
        add("url", u["url"], f"url ({u['source']})")
        h = u["host"]
        if h:
            k = ioc_utils.ip_kind(h)
            if k:
                add(k, h, "url host")
            elif ioc_utils.is_domain(h):
                add("domain", h, "url host")
    hd = p["headers"]
    for d, ctx in ((hd["from_domain"], "sender domain"), (hd["return_path_domain"], "return-path domain")):
        if ioc_utils.is_domain(d):
            add("domain", d, ctx)
    for _, a in hd["reply_to_list"]:
        d = a.rsplit("@", 1)[-1]
        if ioc_utils.is_domain(d):
            add("domain", d, "reply-to domain")
    for r in hd["received"]:
        for kind, ip in ioc_utils.extract_ips(r):
            add(kind, ip, "received header")
    for a in p["attachments"]:
        add("sha256", a["sha256"], f"attachment hash ({a['filename']})")
    return [{"type": k, "value": v, "context": c} for (k, v), c in out.items()]


# ---------------------------------------------------------------- detections
def _hits(patterns, text, limit=4):
    ev = []
    for pat in patterns:
        for m in pat.finditer(text):
            snip = text[max(0, m.start() - 25): m.end() + 25].replace("\n", " ")
            ev.append(f'"...{snip.strip()}..."')
            break
        if len(ev) >= limit:
            break
    return ev


def run_detections(p, urls):
    d, hd = [], p["headers"]
    fdom = hd["from_domain"]
    text = "\n".join([hd["subject"], p["plain_text"], p["html_text"]])

    if not hd["from_addr"] or not hd["date"] or not hd["message_id"]:
        miss = [n for n, v in (("From", hd["from_addr"]), ("Date", hd["date"]), ("Message-ID", hd["message_id"])) if not v]
        d.append(_det("missing_core_headers", "One or more standard headers are absent or unparseable.", [", ".join(miss) + " missing"]))

    # --- sender identity rules
    other = [a for _, a in hd["reply_to_list"] if registrable(a.rsplit("@", 1)[-1]) != registrable(fdom)]
    if other and fdom:
        d.append(_det("reply_to_mismatch", "Replies would go to a different domain than the sender, a common BEC / phishing trick.",
                      [f"From: {hd['from_addr']}", f"Reply-To: {', '.join(other)}"]))
    if hd["return_path_domain"] and fdom and registrable(hd["return_path_domain"]) != registrable(fdom):
        d.append(_det("return_path_mismatch", "The envelope sender domain differs from the visible From domain.",
                      [f"From domain: {fdom}", f"Return-Path domain: {hd['return_path_domain']}"]))

    spoof = []
    nm = hd["from_name"]
    m = EMAIL_IN_TEXT.search(nm)
    if m and m.group(0).rsplit("@", 1)[-1].lower() != fdom:
        spoof.append(f"display name contains address '{m.group(0)}' but real sender is '{hd['from_addr']}'")
    spaced = re.sub(r"[^a-z0-9]+", " ", nm.lower())
    for brand in BRAND_KEYS:
        if re.search(rf"\b{brand}\b", spaced) and brand not in fdom.replace("-", ""):
            spoof.append(f"display name '{nm}' invokes '{brand}' but sender domain is '{fdom}'")
            break
    if spoof:
        d.append(_det("display_name_spoofing", "The friendly name suggests a trusted identity that the real address does not match.", spoof))

    if fdom:
        reasons, strong = domain_flags(fdom)
        if reasons:
            d.append(_det("suspicious_sender_domain", "Sender domain shows impersonation or abuse-prone characteristics (heuristic).",
                          [f"{fdom}: {r}" for r in reasons], points=20 if strong else 8, severity="Medium" if strong else "Low"))

    # --- language rules
    for rule, pats, expl in (("urgent_language", _URGENT, "Pressure / threat wording is used to rush the recipient."),
                             ("credential_request", _CRED, "The message asks the recipient to supply or confirm credentials or sensitive data."),
                             ("payment_request", _PAY, "The message mentions payment, banking or gift-card actions.")):
        ev = _hits(pats, text)
        if ev:
            d.append(_det(rule, expl, ev))

    # --- URL rules
    ip_urls = [u for u in urls if u["host"] and ioc_utils.ip_kind(u["host"])]
    if ip_urls:
        d.append(_det("ip_in_url", "URL points to a raw IP address instead of a domain name.", [u["url"] for u in ip_urls]))
    short = [u for u in urls if u["host"] and any(u["host"] == s or u["host"].endswith("." + s) for s in SHORTENERS)]
    if short:
        d.append(_det("url_shortener", "A URL shortener hides the real destination.", [u["url"] for u in short]))
    sus = []
    for u in urls:
        h = u["host"]
        if not h or ioc_utils.ip_kind(h) or u in short:
            continue
        reasons, _ = domain_flags(h)
        if "@" in u["url"].split("//", 1)[-1].split("/", 1)[0]:
            reasons.append("user-info ('@') in URL authority can disguise the real host")
        if reasons:
            sus.append(f"{u['url']} -> " + "; ".join(reasons))
    for a in p["anchors"]:
        if re.match(r"(?i)\s*(javascript|data):", a["href"]):
            sus.append(f"link uses non-web scheme: {a['href'][:60]}")
    if sus:
        d.append(_det("suspicious_url_destination", "One or more URLs have characteristics associated with phishing infrastructure (heuristic).", sus))
    mism = []
    for a in p["anchors"]:
        host = ioc_utils.host_of(a["href"])
        m = re.search(r"(?i)(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/\s:?#]|$)", a["text"].strip())
        if host and m and registrable(m.group(1)) != registrable(host):
            mism.append(f'Link text "{a["text"].strip()[:80]}" actually points to {a["href"][:120]}')
    if mism:
        d.append(_det("url_text_mismatch", "The visible link text shows one site but the link goes to another.", mism))

    if p["forms"]:
        pw = p["password_inputs"] > 0
        ev = [f"form action='{f['action'] or '(none)'}' method={f['method']} inputs={','.join(f['inputs']) or 'none'}" for f in p["forms"]]
        d.append(_det("html_form", "HTML form embedded in the email" + (" including a password field." if pw else "."), ev,
                      points=30 if pw else 15, severity="High" if pw else "Medium"))

    # --- attachment rules
    ex, mh, ar = [], [], []
    for a in p["attachments"]:
        ext, fn = a["extension"], a["filename"]
        notes = []
        if DOUBLE_EXT_RE.search(fn):
            notes.append("double extension")
        if a["bidi_or_control_chars"]:
            notes.append("control/bidi characters in filename")
        if ext in EXEC_EXT or "double extension" in notes:
            if a["mime_type"].startswith(BENIGN_MIME_PREFIXES):
                notes.append(f"declared MIME '{a['mime_type']}' does not match extension")
            ex.append(f"{fn} ({a['mime_type']}, sha256 {a['sha256'][:16]}...)" + (f" [{'; '.join(notes)}]" if notes else ""))
        elif ext in MACRO_HTML_EXT:
            mh.append(f"{fn} ({a['mime_type']})")
        elif ext in ARCHIVE_EXT:
            ar.append(f"{fn} ({a['mime_type']})")
    if ex:
        d.append(_det("attachment_executable", "Executable or script-type attachment present.", ex))
    if mh:
        d.append(_det("attachment_macro_or_html", "Macro-capable Office file or HTML/SVG attachment present.", mh))
    if ar:
        d.append(_det("attachment_archive", "Archive or disk-image attachment present.", ar))

    # --- authentication (REPORTED only)
    reported = {k: v for k, v in p["auth"].items() if v}
    if not reported:
        d.append(_det("auth_headers_absent", "No Authentication-Results or Received-SPF header found, so nothing can be said about SPF/DKIM/DMARC.", ["(no authentication headers)"]))
    else:
        pts, bad = 0, []
        for mech, vals in reported.items():
            worst = min(vals, key=lambda v: AUTH_ORDER.index(v) if v in AUTH_ORDER else 99)
            if worst in AUTH_BAD:
                pts += AUTH_BAD[worst]
                bad.append(f"{mech}={worst} (reported in header)")
        if bad:
            d.append(_det("auth_failure_reported", "Headers REPORT authentication problems. MailSentry did not verify them itself.", bad, points=min(30, pts)))
        passes = [f"{k}=pass" for k, v in reported.items() if "pass" in v]
        if passes and not bad:
            d.append(_det("auth_reported_pass", "Headers REPORT a pass. This is not independent verification and can be forged if added by an untrusted hop.", passes))
    return d


def analyze_bytes(raw):
    """Full analysis. Returns a JSON-serialisable dict."""
    p = parse_email(raw)
    urls = collect_urls(p)
    iocs = collect_iocs(p, urls)
    dets = run_detections(p, urls)
    score = min(100, sum(x["points"] for x in dets))
    sev = severity_for_score(score)
    scoring = [x for x in dets if x["points"] > 0]
    # Confidence = how many independent indicators agree, or one very heavy indicator.
    if len(scoring) >= 3 or any(x["points"] >= 40 for x in scoring):
        conf = "High"
    elif len(scoring) == 2:
        conf = "Medium"
    else:
        conf = "Low"
    reasons = [f"+{x['points']} {x['name']}" for x in scoring] or ["No scoring rules triggered (absence of indicators does not prove safety)."]
    hd = p["headers"]
    return {
        "sha256": p["sha256"], "size": p["size"], "parse_defects": p["defects"],
        "meta": {k: hd[k] for k in ("from", "from_addr", "from_domain", "to", "subject", "date", "reply_to", "return_path", "message_id")},
        "received": hd["received"],
        "authentication": {"reported": p["auth"], "raw_headers": p["auth_raw"], "independently_verified": False,
                           "note": "Values are copied from headers. MailSentry does not verify SPF/DKIM/DMARC."},
        "body_text": p["plain_text"][:MAX_TEXT_STORED] or p["html_text"][:MAX_TEXT_STORED],
        "body_html_source": p["html_source"][:MAX_TEXT_STORED],
        "urls": urls, "forms": p["forms"],
        "attachments": [{k: a[k] for k in ("filename", "mime_type", "size", "sha256")} for a in p["attachments"]],
        "iocs": iocs, "detections": dets,
        "risk": {"score": score, "severity": sev, "confidence": conf, "reasons": reasons, "notice": HEURISTIC_NOTICE},
        "recommended_response": RESPONSE_BY_SEVERITY[sev],
    }
