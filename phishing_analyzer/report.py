"""Write a Markdown triage report that is safe to open and share."""
import re
import unicodedata

from .evaluate import FLAGGED, NOT_CHECKED, priority

LEVELS = ["High", "Medium", "Low"]


def safe(value, limit=300):
    """Make text from the email harmless: no live links, markup or hidden characters."""
    text = "".join(f"<U+{ord(c):04X}>" if unicodedata.category(c) in ("Cf", "Cs", "Co") else c
                   for c in str(value))
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in text)
    text = re.sub("http", "hxxp", text, flags=re.IGNORECASE).replace("://", "[:]//")
    text = re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)
    text = " ".join(text.replace("`", "'").replace("|", "¦").split())
    if len(text) > limit:
        text = text[:limit] + "..."
    return f"`{text}`" if text else "(none)"


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines + [""]


def render(message, results):
    lines = ["# Phishing triage report", "", f"**Review priority: {priority(results)}**", "",
             "This report lists warning signs. It does not prove that an email is phishing or safe. "
             "Links and names below are altered so they cannot be clicked.", ""]
    if message.has_nested_email:
        lines += ["> **Another email is attached.** If this message was forwarded to report it, "
                  "save the attached email and analyze that one instead.", ""]
    lines += ["## Email", ""]
    lines += _table(["Field", "Value"],
                    [(name, safe(", ".join(message.headers(name))))
                     for name in ("From", "Reply-To", "To", "Subject", "Date")]
                    + [("File SHA-256", f"`{message.sha256}`")])
    lines += ["## Checks", ""]
    lines += _table(["ID", "Check", "Severity", "Result"],
                    [(r["indicator"]["id"], r["indicator"]["title"], r["indicator"]["severity"], r["status"])
                     for r in results])

    flagged = sorted((r for r in results if r["status"] == FLAGGED),
                     key=lambda r: LEVELS.index(r["indicator"]["severity"]))
    if flagged:
        lines += ["## Warning signs", ""]
    for r in flagged:
        i = r["indicator"]
        lines += [f"### {i['id']}: {i['title']} ({i['severity']})", "", "**Evidence**", ""]
        lines += [f"- {safe(item)}" for item in r["evidence"]]
        lines += ["", f"**Why it matters:** {i['why']}", "", f"**Next step:** {i['next_step']}", "",
                  f"**References:** MITRE ATT&CK {', '.join(i['attack'])}; "
                  f"NIST 800-53 {', '.join(i['nist_800_53'])}", ""]

    gaps = [(r["indicator"]["id"], safe(r["note"])) for r in results if r["status"] == NOT_CHECKED]
    if gaps:
        lines += ["## Not checked", "", "These checks have no conclusion. Do not read them as clear.", ""]
        lines += _table(["ID", "Reason"], gaps)
    if message.links:
        lines += ["## Links", ""]
        lines += _table(["Text", "Destination"], [(safe(l.text), safe(l.url)) for l in message.links])
    if message.attachments:
        lines += ["## Attachments", ""]
        lines += _table(["Name", "Bytes", "SHA-256"],
                        [(safe(a.name), len(a.data), f"`{a.sha256}`") for a in message.attachments])
    lines += ["## Reviewer decision", ""]
    lines += _table(["Decision", "Reviewer", "Date", "Reason"],
                    [("Phishing / Suspicious / Legitimate", " ", " ", " ")])
    return "\n".join(lines).rstrip() + "\n"
