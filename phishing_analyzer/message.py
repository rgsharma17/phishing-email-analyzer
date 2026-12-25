"""Read a saved email. Nothing here opens a link or runs an attachment."""
import hashlib
import re
from collections import namedtuple
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

Link = namedtuple("Link", "url text host")
Attachment = namedtuple("Attachment", "name data sha256")
Address = namedtuple("Address", "name address domain")

URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
MICROSOFT_WRAPPER = ".safelinks.protection.outlook.com"


class InputError(Exception):
    """The file is not an email this tool can read."""


class _Html(HTMLParser):
    """Collects links and visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.text = [], []
        self._href, self._label, self._hidden = None, [], 0

    def _finish_link(self):
        if self._href is not None:
            self.links.append((self._href, " ".join("".join(self._label).split())))
        self._href, self._label = None, []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "area"):
            self._finish_link()
            self._href = attrs.get("href")
        elif tag == "form" and attrs.get("action"):
            self.links.append((attrs["action"], "(form)"))
        elif tag in ("style", "script"):
            self._hidden += 1

    def handle_endtag(self, tag):
        if tag == "a":
            self._finish_link()
        elif tag in ("style", "script") and self._hidden:
            self._hidden -= 1

    def handle_data(self, data):
        if not self._hidden:
            self.text.append(data)
            if self._href is not None:
                self._label.append(data)

    def close(self):
        rest = self.rawdata
        if rest.startswith("<"):
            # An unfinished tag. The library rescans it many times, which a hostile
            # email could use to stall us, so keep its text and addresses and stop.
            self._finish_link()
            self.text.append(rest)
            self.links.extend((url, "") for url in URL.findall(rest))
        else:
            super().close()
            self._finish_link()


def make_link(url, text=""):
    """Clean a link the way a browser would, and find the host it points to."""
    url = re.sub(r"[\t\r\n]", "", url).strip().replace("\\", "/")
    if url.startswith("//"):
        url = "https:" + url
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        if host.endswith(MICROSOFT_WRAPPER):
            original = parse_qs(parts.query).get("url")
            if original and MICROSOFT_WRAPPER not in original[0]:
                return make_link(original[0], text)
    except ValueError:
        host = ""
    return Link(url, text, host)


class Message:
    def __init__(self, raw):
        if raw.startswith(b"\xd0\xcf\x11\xe0"):
            raise InputError("this is an Outlook .msg file; save the email as .eml instead")
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.email = BytesParser(policy=policy.default).parsebytes(raw)
        if "From" not in self.email:
            raise InputError("no From header found, so this does not look like a saved email")
        self.has_nested_email = False
        self.attachments, links, words = [], {}, []
        for part in self._parts(self.email):
            data = part.get_payload(decode=True) or b""
            name = part.get_filename()
            if name or part.get_content_disposition() == "attachment":
                self.attachments.append(
                    Attachment(name or "(no name)", data, hashlib.sha256(data).hexdigest()))
            # A body can be given a file name, so read any text shown in the message.
            if part.get_content_maintype() == "text" and part.get_content_disposition() != "attachment":
                self._read_text(part, data, words, links)
        self.links = list(links)
        self.text = " ".join(" ".join(words).split())

    def _parts(self, part):
        """Every part of this email, without going inside an attached email."""
        if part.get_content_type() == "message/rfc822":
            self.has_nested_email = True
        elif part.is_multipart():
            for child in part.iter_parts():
                yield from self._parts(child)
        else:
            yield part

    def _read_text(self, part, data, words, links):
        try:
            text = data.decode(part.get_content_charset() or "utf-8", "replace")
        except (LookupError, ValueError):  # unknown or damaged character set
            text = data.decode("utf-8", "replace")
        if part.get_content_subtype() == "html":
            html = _Html()
            html.feed(text)
            html.close()
            words.extend(html.text)
            found = html.links
        else:
            words.append(text)
            found = [(url.rstrip(".,;:!?)]"), "") for url in URL.findall(text)]
        for url, label in found:
            if url and not url.lower().startswith(("mailto:", "tel:", "#", "cid:")):
                links[make_link(url, label)] = True  # a dict drops repeats and keeps order

    def addresses(self, header):
        return [Address(a.display_name, a.addr_spec, a.domain.lower())
                for value in self.email.get_all(header, []) for a in value.addresses]

    def headers(self, name):
        try:
            return [str(value) for value in self.email.get_all(name, [])]
        except Exception:  # the email library can fail on malformed headers
            return ["(unreadable)"]
