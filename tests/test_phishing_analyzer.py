import json
import random
import socket
import tempfile
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from phishing_analyzer.__main__ import main
from phishing_analyzer.checks import CHECKS
from phishing_analyzer.domains import lookalike, site
from phishing_analyzer.evaluate import evaluate, priority
from phishing_analyzer.message import InputError, Message, make_link
from phishing_analyzer.report import render, safe

ROOT = Path(__file__).resolve().parent.parent
INDICATORS = json.loads((ROOT / "indicators.json").read_text())
SETTINGS = Namespace(protect=["bluepeak.example"], mail_server="mx.bluepeak.example")
OPTIONS = ["--protect", "bluepeak.example", "--mail-server", "mx.bluepeak.example"]
PASSED = "mx.bluepeak.example; spf=pass; dkim=pass; dmarc=pass"


def build(body="Hello", kind="text/plain", sender="Sam <sam@bluepeak.example>", **headers):
    lines = [f"From: {sender}"]
    lines += [f"{name.replace('_', '-')}: {value}" for name, value in headers.items()]
    lines += [f'Content-Type: {kind}; charset="utf-8"', "", body]
    return Message("\r\n".join(lines).encode())


def with_attachment(name, data="harmless", kind="application/octet-stream", disposition="attachment"):
    return build(f"--b\r\nContent-Type: {kind}\r\nContent-Disposition: {disposition}; "
                 f'filename="{name}"\r\n\r\n{data}\r\n--b--', "multipart/mixed; boundary=b")


def check(check_id, message, settings=SETTINGS):
    result, = evaluate([i for i in INDICATORS if i["id"] == check_id], message, settings)
    return result


def run_cli(*args):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class AuthenticationTest(unittest.TestCase):
    def status(self, *values, settings=SETTINGS):
        headers = "".join(f"Authentication-Results: {v}\r\n" for v in values)
        message = Message(f"{headers}From: sam@bluepeak.example\r\n\r\nHello".encode())
        return check("AUTH-01", message, settings)["status"]

    def test_results(self):
        self.assertEqual(self.status(PASSED), "CLEAR")
        self.assertEqual(self.status("mx.bluepeak.example; spf=pass; dmarc=fail"), "FLAGGED")
        self.assertEqual(self.status("mx.bluepeak.example; dmarc=none; spf=fail"), "FLAGGED")
        self.assertEqual(self.status("mx.bluepeak.example; dmarc=none; spf=pass"), "NOT CHECKED")

    def test_missing_or_untrusted_results_are_not_clear(self):
        self.assertEqual(self.status(), "NOT CHECKED")
        self.assertEqual(self.status("attacker.invalid; dmarc=pass"), "NOT CHECKED")
        unnamed = Namespace(protect=[], mail_server=None)
        self.assertEqual(self.status(PASSED, settings=unnamed), "NOT CHECKED")

    def test_sender_cannot_forge_a_pass(self):
        self.assertEqual(self.status("mx.bluepeak.example; dmarc=fail", PASSED), "FLAGGED")
        for trick in ('(dmarc=pass) dmarc=fail', 'dmarc=fail reason="x; dmarc=pass"',
                      'dmarc=fail (a (b; dmarc=pass) c)'):
            self.assertEqual(self.status(f"mx.bluepeak.example; {trick}"), "FLAGGED", trick)


class SenderTest(unittest.TestCase):
    def test_reply_to(self):
        self.assertEqual(check("SND-01", build(Reply_To="a@mail.bluepeak.example"))["status"], "CLEAR")
        self.assertEqual(check("SND-01", build(Reply_To="a@other.invalid"))["status"], "FLAGGED")

    def test_display_name(self):
        def status(sender):
            return check("SND-02", build(sender=sender))["status"]
        self.assertEqual(status('"ceo@bluepeak.example" <x@other.invalid>'), "FLAGGED")
        self.assertEqual(status("Bluepeak Payroll <x@other.invalid>"), "FLAGGED")
        self.assertEqual(status("Bluepeak Payroll <x@bluepeak.example>"), "CLEAR")
        self.assertEqual(status("Jane Doe <jane@other.invalid>"), "CLEAR")

    def test_lookalikes(self):
        for domain in ("b1uepeak.example", "bluepaek.example", "bluepeaks.example", "bluepeak.invalid",
                       "bluepeak-login.invalid", "bluepeak.example.evil.invalid",
                       "xn--blupeak-9gg.example", "blu\u0435peak.example"):
            self.assertIsNotNone(lookalike(domain, ["bluepeak.example"]), domain)
        for domain in ("bluepeak.example", "mail.bluepeak.example", "unrelated.example"):
            self.assertIsNone(lookalike(domain, ["bluepeak.example"]), domain)
        unlisted = Namespace(protect=[], mail_server=None)
        self.assertEqual(check("DOM-01", build(), unlisted)["status"], "NOT CHECKED")

    def test_site(self):
        self.assertEqual(site("a.b.example.com"), "example.com")
        self.assertEqual(site("a.example.co.uk"), "example.co.uk")
        self.assertEqual(site("203.0.113.5"), "203.0.113.5")


class LinkTest(unittest.TestCase):
    def status(self, check_id, html):
        return check(check_id, build(html, "text/html"))["status"]

    def test_text_that_shows_another_site(self):
        for html in ('<a href="https://evil.invalid">https://bluepeak.example</a>',
                     '<a href="https://evil.invalid"><b>www.bluepeak</b>.example/login</a>',
                     '<a href="https://evil.invalid">bluepeak.example',
                     '<A HREF=" https:\\\\evil.invalid/x">bluepeak.example</A>'):
            self.assertEqual(self.status("LNK-01", html), "FLAGGED", html)
        for html in ('<a href="https://www.bluepeak.example/a">bluepeak.example</a>',
                     '<a href="https://evil.invalid">Click here</a>',
                     '<a href="https://files.example/1">report.pdf</a>'):
            self.assertEqual(self.status("LNK-01", html), "CLEAR", html)

    def test_disguised_destinations(self):
        for url in ("http://203.0.113.9/a", "https://bluepeak.example@evil.invalid/", "https://bit.ly/x",
                    "https://xn--blupeak-9gg.example", "javascript:alert(1)", "https://[bad"):
            self.assertEqual(self.status("LNK-02", f'<a href="{url}">x</a>'), "FLAGGED", url)
        self.assertEqual(self.status("LNK-02", '<a href="https://docs.example/a@b">x</a>'), "CLEAR")
        self.assertEqual(self.status("LNK-02", "<p>No links</p>"), "NOT APPLICABLE")

    def test_microsoft_wrapped_link_is_unwrapped(self):
        link = make_link("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.invalid%2Fa&data=1")
        self.assertEqual(link.host, "evil.invalid")

    def test_unfinished_html_is_read_quickly(self):
        started = time.monotonic()
        message = build("<a " * 20000 + "href='http://203.0.113.9/x'", "text/html")
        self.assertEqual(check("LNK-02", message)["status"], "FLAGGED")
        self.assertLess(time.monotonic() - started, 5)

    def test_body_with_a_file_name_is_still_read(self):
        message = with_attachment("body.html", '<a href="http://203.0.113.9">x</a>', "text/html", "inline")
        self.assertEqual(check("LNK-02", message)["status"], "FLAGGED")


class AttachmentTest(unittest.TestCase):
    def test_attachments(self):
        def status(*args):
            return check("ATT-01", with_attachment(*args))["status"]
        self.assertEqual(status("report.pdf"), "CLEAR")
        self.assertEqual(status("invoice.pdf.exe"), "FLAGGED")
        self.assertEqual(status("budget.XLSM"), "FLAGGED")
        self.assertEqual(status("report.pdf", "MZ made-up content"), "FLAGGED")
        self.assertEqual(status("report\u202efdp.txt"), "FLAGGED")


class TextTest(unittest.TestCase):
    def test_needs_pressure_and_a_sensitive_request(self):
        self.assertEqual(check("TXT-01", build("Urgent: verify your account"))["status"], "FLAGGED")
        self.assertEqual(check("TXT-01", build("Urgent: lunch has moved"))["status"], "CLEAR")
        self.assertEqual(check("TXT-01", build("Sign in to see the notes"))["status"], "CLEAR")


class ReportTest(unittest.TestCase):
    def test_every_indicator_has_a_check(self):
        self.assertEqual({i["id"] for i in INDICATORS}, set(CHECKS))

    def test_email_text_cannot_become_links_or_markup(self):
        self.assertEqual(safe("https://evil.invalid/a"), "`hxxps[:]//evil[.]invalid/a`")
        self.assertEqual(safe("a` | [x](http://e.invalid)\n# Hi"), "`a' ¦ [x](hxxp[:]//e[.]invalid) # Hi`")
        self.assertIn("<U+202E>", safe("a\u202eb"))

    def test_forwarded_email_is_pointed_out(self):
        message = build("--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: x@evil.invalid\r\n\r\nhi\r\n--b--",
                        "multipart/mixed; boundary=b")
        self.assertIn("Another email is attached", render(message, evaluate(INDICATORS, message, SETTINGS)))

    def test_gaps_are_not_reported_as_safe(self):
        results = evaluate(INDICATORS, build(), SETTINGS)
        self.assertEqual(priority(results), "Undetermined")


class CommandLineTest(unittest.TestCase):
    def test_samples(self):
        for name, code in (("fake_signin", 1), ("fake_invoice", 1), ("legitimate", 0)):
            self.assertEqual(run_cli(ROOT / "sample_emails" / f"{name}.eml", *OPTIONS)[0], code, name)

    def test_sample_report_is_current(self):
        _, out, _ = run_cli(ROOT / "sample_emails" / "fake_signin.eml", *OPTIONS)
        self.assertEqual(out, (ROOT / "sample_report.md").read_text(encoding="utf-8"))

    def test_files_that_are_not_emails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "file"
            for content in (b"just text", b"", b"\xd0\xcf\x11\xe0 outlook"):
                path.write_bytes(content)
                self.assertEqual(run_cli(path)[0], 2)

    def test_never_uses_the_network(self):
        blocked = mock.Mock(side_effect=AssertionError("network used"))
        with mock.patch.object(socket, "socket", blocked), mock.patch.object(socket, "getaddrinfo", blocked):
            run_cli(ROOT / "sample_emails" / "fake_signin.eml", *OPTIONS)
        blocked.assert_not_called()

    def test_damaged_emails_do_not_crash(self):
        """Damages the samples at random; every result must be a report or a clear error."""
        rng = random.Random(1)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "damaged.eml"
            for sample in sorted((ROOT / "sample_emails").glob("*.eml")):
                original = sample.read_bytes()
                for _ in range(300):
                    data = bytearray(original)
                    for _ in range(rng.randint(1, 12)):
                        data[rng.randrange(len(data))] = rng.choice(b'\x00\xff<>@"();:=[]\\\n %.')
                    path.write_bytes(data)
                    code, out, err = run_cli(path, *OPTIONS)
                    self.assertTrue(out if code < 2 else out or err)


if __name__ == "__main__":
    unittest.main()
