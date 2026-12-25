"""The checks. Each returns a list of evidence; an empty list means nothing was found."""
import ipaddress
import re

from .domains import decode, lookalike, site

SHORTENERS = {"bit.ly", "cutt.ly", "goo.gl", "is.gd", "ow.ly", "rebrand.ly", "t.co", "t.ly", "tinyurl.com"}
RISKY_TYPES = {
    "bat", "chm", "cmd", "com", "cpl", "docm", "dotm", "exe", "hta", "htm", "html", "img", "iso",
    "jar", "js", "jse", "lnk", "msi", "one", "ps1", "pptm", "reg", "scr", "shtml", "svg", "url",
    "vbe", "vbs", "vhd", "vhdx", "wsf", "xlam", "xll", "xlsm", "xltm",
}
DOCUMENT_TYPES = {"csv", "doc", "docx", "jpeg", "jpg", "pdf", "png", "ppt", "pptx", "txt", "xls", "xlsx"}
DIRECTION_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069]")
DOMAIN = r"(?:[\w-]+\.)+[^\W\d_]{2,}"
SHOWN_ADDRESS = re.compile(rf"(?:https?://|www\.)?({DOMAIN})(?:[/:?#]\S*)?", re.IGNORECASE)
PHRASES = {
    "pressure": ["urgent", "immediately", "within 24 hours", "final notice", "will be suspended",
                 "will be closed", "act now", "expires today"],
    "sign-in request": ["verify your account", "confirm your password", "reset your password",
                        "sign in to", "log in to", "update your password"],
    "payment request": ["wire transfer", "gift card", "bank details", "payment details", "overdue invoice"],
}


class NotChecked(Exception):
    """The check could not reach a conclusion."""


class NotApplicable(Exception):
    """The email has nothing for this check to look at."""


def _sender(message):
    senders = message.addresses("From")
    if len(senders) != 1 or not senders[0].domain:
        raise NotChecked(f"expected one valid From address, found {len(senders)}")
    return senders[0]


def _authentication_results(value):
    """Split an Authentication-Results header into its server and its results."""
    value = re.sub(r'"[^"]*"', "", value)
    for _ in range(20):  # remove comments, which can be nested
        shorter = re.sub(r"\([^()]*\)", "", value)
        if shorter == value:
            break
        value = shorter
    else:
        raise NotChecked("the authentication results are too deeply nested to read")
    server, _, rest = value.partition(";")
    results = {}
    for item in rest.split(";"):
        match = re.match(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", item, re.IGNORECASE)
        if match:
            results.setdefault(match[1].lower(), []).append(match[2].lower())
    return (server.split() or [""])[0].lower(), results


def authentication(message, settings):
    headers = [_authentication_results(h) for h in message.headers("Authentication-Results")]
    if not headers:
        raise NotChecked("the email has no authentication results")
    if not settings.mail_server:
        raise NotChecked("results are present but could be forged; name your mail server with --mail-server")
    # Servers add headers at the top, so only the first match can be the latest.
    results = next((r for server, r in headers if server == settings.mail_server.lower()), None)
    if results is None:
        raise NotChecked(f"no results were added by {settings.mail_server}")
    if "pass" in results.get("dmarc", []):
        return []
    failed = [f"{method.upper()} result: {', '.join(values)}" for method, values in results.items()
              if "pass" not in values and set(values) & {"fail", "softfail", "permerror"}]
    if not failed:
        raise NotChecked("DMARC did not pass, and no check clearly failed")
    return failed


def reply_to(message, settings):
    sender = _sender(message)
    replies = message.addresses("Reply-To")
    if not replies:
        raise NotApplicable("no separate reply address")
    return [f"From {sender.address}, but replies go to {r.address}"
            for r in replies if site(r.domain) != site(sender.domain)]


def display_name(message, settings):
    sender = _sender(message)
    if not sender.name:
        raise NotApplicable("no display name")
    evidence = []
    shown = re.search(rf"@({DOMAIN})", sender.name)
    if shown and site(shown[1]) != site(sender.domain):
        evidence.append(f"Name shows {shown[0]}, but the address is {sender.address}")
    if site(sender.domain) not in {site(p) for p in settings.protect}:
        words = re.findall(r"\w+", sender.name.lower())
        for domain in settings.protect:
            if site(domain).split(".")[0] in words:
                evidence.append(f"Name mentions {domain}, but the address is {sender.address}")
    return evidence


def lookalike_domain(message, settings):
    if not settings.protect:
        raise NotChecked("no domains to compare with; list yours with --protect")
    seen = {}
    for header in ("From", "Reply-To"):
        for address in message.addresses(header):
            seen.setdefault(address.domain, header)
    for link in message.links:
        seen.setdefault(link.host, "Link")
    evidence = []
    for domain, place in seen.items():
        reason = lookalike(domain, settings.protect) if domain else None
        if reason:
            evidence.append(f"{place} uses {decode(domain)}: {reason}")
    return evidence


def link_text(message, settings):
    if not message.links:
        raise NotApplicable("no links")
    evidence = []
    for link in message.links:
        shown = SHOWN_ADDRESS.fullmatch(link.text)
        if not shown or shown[1].rsplit(".", 1)[-1].lower() in RISKY_TYPES - {"com"} | DOCUMENT_TYPES:
            continue  # ordinary words or a file name
        if site(shown[1]) != site(link.host):
            evidence.append(f"Text shows {shown[1]}, but the link goes to {link.host or link.url}")
    return evidence


def link_destination(message, settings):
    if not message.links:
        raise NotApplicable("no links")
    evidence = []
    for link in message.links:
        scheme = link.url.partition(":")[0].lower()
        if scheme not in ("http", "https"):
            evidence.append(f"Not a normal web address: {link.url}")
            continue
        if not link.host:
            evidence.append(f"Address cannot be read: {link.url}")
            continue
        try:
            ipaddress.ip_address(link.host)
            evidence.append(f"Uses a number instead of a name: {link.host}")
        except ValueError:
            pass
        if "@" in re.split(r"[/?#]", link.url.split("://", 1)[1])[0]:
            evidence.append(f"Text before @ hides the real site: {link.host}")
        if link.host in SHORTENERS:
            evidence.append(f"Shortened link: {link.url}")
        if not link.host.isascii() or "xn--" in link.host:
            evidence.append(f"International characters: {decode(link.host)} ({link.host})")
    return evidence


def attachments(message, settings):
    if not message.attachments:
        raise NotApplicable("no attachments")
    evidence = []
    for item in message.attachments:
        types = [t.strip().lower() for t in item.name.split(".")[1:]]
        kind = types[-1] if types else ""
        if kind in RISKY_TYPES:
            evidence.append(f"{item.name}: .{kind} files can run code or show a fake page")
            if len(types) > 1 and types[-2] in DOCUMENT_TYPES:
                evidence.append(f"{item.name}: named to look like a .{types[-2]} file")
        if DIRECTION_CONTROLS.search(item.name):
            evidence.append(f"{item.name}: hidden characters change how the name is displayed")
        if item.data.startswith(b"MZ") and kind not in ("exe", "scr", "cpl", "com", "xll"):
            evidence.append(f"{item.name}: content is a Windows program")
    return evidence


def pressure(message, settings):
    text = f"{' '.join(message.headers('Subject'))} {message.text}".lower()
    if not text.strip():
        raise NotApplicable("no text")
    found = {kind: [p for p in phrases if re.search(rf"\b{re.escape(p)}\b", text)]
             for kind, phrases in PHRASES.items()}
    if found["pressure"] and (found["sign-in request"] or found["payment request"]):
        return [f"{kind.capitalize()}: {', '.join(phrases)}" for kind, phrases in found.items() if phrases]
    return []


CHECKS = {
    "AUTH-01": authentication,
    "SND-01": reply_to,
    "SND-02": display_name,
    "DOM-01": lookalike_domain,
    "LNK-01": link_text,
    "LNK-02": link_destination,
    "ATT-01": attachments,
    "TXT-01": pressure,
}
