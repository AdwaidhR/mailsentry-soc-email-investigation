"""IOC helpers: extraction, validation and defanging.

IMPORTANT: nothing in this module ever opens, resolves or fetches an indicator.
Extraction only means "this string appeared in the email" - it does NOT mean the
indicator is malicious.
"""
import ipaddress
import re
from urllib.parse import urlsplit

URL_RE = re.compile(r"""(?i)\b(?:https?|ftp)://[^\s<>"'\]\)]+""")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# IPv6 in Received headers is normally written in brackets: [2001:db8::1] or [IPv6:2001:db8::1]
IPV6_BRACKET_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{2,45})\]")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def extract_urls(text):
    """Return de-duplicated http/https/ftp URLs found in free text."""
    seen = []
    for m in URL_RE.finditer(text or ""):
        url = m.group(0).rstrip(".,;:!?")
        if url not in seen:
            seen.append(url)
    return seen


def host_of(url):
    """Hostname of a URL (lower-case) or None if it cannot be parsed."""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def ip_kind(value):
    """'ipv4' / 'ipv6' / None."""
    try:
        return "ipv4" if ipaddress.ip_address(value).version == 4 else "ipv6"
    except ValueError:
        return None


def is_domain(value):
    return bool(value) and ip_kind(value) is None and bool(DOMAIN_RE.match(value.lower()))


def extract_ips(text):
    """Valid IPv4 (anywhere) and bracketed IPv6 addresses; loopback/unspecified skipped."""
    found = []
    for m in IPV4_RE.finditer(text or ""):
        if ip_kind(m.group(0)) == "ipv4":
            found.append(("ipv4", m.group(0)))
    for m in IPV6_BRACKET_RE.finditer(text or ""):
        if ip_kind(m.group(1)) == "ipv6":
            found.append(("ipv6", m.group(1).lower()))
    out = []
    for kind, val in found:
        ip = ipaddress.ip_address(val)
        if ip.is_loopback or ip.is_unspecified:
            continue
        if (kind, val) not in out:
            out.append((kind, val))
    return out


def defang(value, kind=None):
    """Make an indicator safe to paste into tickets/reports (hxxp, [.]).

    Defanging prevents accidental clicks and auto-linking; analysts "refang" manually.
    """
    v = str(value)
    if "://" in v or kind == "url":
        scheme, sep, rest = v.partition("://")
        if not sep:
            scheme, rest = "", v
        m = re.match(r"([^/?#]*)(.*)", rest, re.S)
        host, tail = m.group(1).replace(".", "[.]"), m.group(2)
        scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(scheme.lower(), scheme)
        return f"{scheme}[://]{host}{tail}" if sep else f"{host}{tail}"
    if kind == "ipv6" or (":" in v and kind is None and ip_kind(v) == "ipv6"):
        return v.replace(":", "[:]")
    if kind in ("ipv4", "domain") or (kind is None and ("." in v)):
        return v.replace(".", "[.]")
    return v


def defang_text(text):
    """Defang every URL and IPv4 address inside free text (evidence strings, headers, analyst notes). Idempotent."""
    text = URL_RE.sub(lambda m: defang(m.group(0), "url"), str(text or ""))
    return IPV4_RE.sub(lambda m: m.group(0).replace(".", "[.]") if ip_kind(m.group(0)) == "ipv4" else m.group(0), text)
