"""Compare domain names without looking anything up."""
import re
import unicodedata

# In names like example.co.uk, the last two parts are shared by many owners.
SHARED_SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}
LOOKALIKE_CHARACTERS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s", "i": "l",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "l", "ѕ": "s",  # Cyrillic
})


def site(domain):
    """The part of a domain that one owner controls: mail.example.com -> example.com."""
    domain = domain.lower().strip(".")
    if re.fullmatch(r"[\d.]+|.*:.*", domain):  # an IP address has no owner part
        return domain
    parts = domain.split(".")
    shared = len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SHARED_SECOND_LEVEL
    return ".".join(parts[-3:] if shared else parts[-2:])


def decode(domain):
    """Show an international (xn--) domain as a reader would see it."""
    labels = []
    for label in domain.lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def skeleton(label):
    """Reduce a name to its rough visual shape, so b1uepeak equals bluepeak."""
    plain = unicodedata.normalize("NFKD", label.lower())
    plain = "".join(c for c in plain if not unicodedata.combining(c))
    return plain.translate(LOOKALIKE_CHARACTERS).replace("rn", "m").replace("vv", "w")


def one_edit_apart(a, b):
    """True if one added, removed, changed or swapped character separates a and b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    if len(a) < len(b):
        return a[i:] == b[i + 1:]
    swapped = a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
    return a[i + 1:] == b[i + 1:] or swapped


def lookalike(domain, protected):
    """Explain how domain imitates a protected domain, or return None."""
    shown = decode(domain)
    if site(domain) in {site(p) for p in protected}:
        return None
    name = site(shown).split(".")[0]
    for real in protected:
        real_name = site(real).split(".")[0]
        if name == real_name:
            return f"same name as {real} with a different ending"
        if skeleton(name) == skeleton(real_name):
            return f"looks like {real}"
        if len(real_name) >= 5 and one_edit_apart(name, real_name):
            return f"one character away from {real}"
        if real_name in re.split(r"[.-]", shown):
            return f"contains the name of {real}"
    return None
