# Phishing Email Analyzer

Reads a saved email and explains its phishing warning signs. Each one comes with the exact evidence, a next step, and references to MITRE ATT&CK and NIST 800-53. A person makes the final decision.

See a [sample report](sample_report.md) built from a made-up email.

## Why it works this way

- **Evidence, not just a score.** Every warning shows what triggered it.
- **Gaps are visible.** If something could not be checked, the report says `NOT CHECKED`, never "safe".
- **It doesn't trust the email's own claims.** A sender can add a fake "DMARC passed" line, so results count only from the mail server you name.
- **It works offline.** It never opens links, runs attachments or looks anything up.
- **Reports are safe to share.** Links are altered so they cannot be clicked, and hidden characters are made visible.

## Try it

You need Python 3.9 or later. There is nothing to install.

```bash
python3 -m phishing_analyzer sample_emails/fake_signin.eml --protect bluepeak.example --mail-server mx.bluepeak.example
```

| Option | Purpose |
| --- | --- |
| `--protect DOMAIN` | A real domain to compare senders and links with. Repeat it for more than one. |
| `--mail-server NAME` | Your receiving mail server: the first name in the email's `Authentication-Results` header. |
| `--output FILE` | Save the report to a file. |

Without the first two options, the lookalike and authentication checks are marked `NOT CHECKED`.

To analyze a real email, save the original as `.eml`. A forwarded copy has the forwarder's details instead of the sender's. Real emails contain personal data, so only analyze ones you are allowed to handle. `.gitignore` excludes `.eml` files outside `sample_emails`.

| Exit code | Meaning |
| --- | --- |
| 0 | No warning signs, and every relevant check ran |
| 1 | At least one warning sign |
| 2 | No warning signs, but a check could not be completed, or the file could not be read |

## Checks

| ID | Check | Severity | MITRE ATT&CK | NIST 800-53 |
| --- | --- | --- | --- | --- |
| AUTH-01 | Sender authentication (SPF, DKIM, DMARC) | High | T1684.002 | SI-8 |
| SND-01 | Replies go to a different domain | Low | T1684.001 | SI-8, AT-2 |
| SND-02 | Display name does not match the sender | High | T1684.001 | SI-8, AT-2 |
| DOM-01 | Lookalike of a protected domain | High | T1583.001, T1684.001 | SI-8, AT-2 |
| LNK-01 | Link text shows a different site | High | T1566.002 | SI-8, AT-2 |
| LNK-02 | Link hides or disguises its destination | Medium | T1566.002 | SI-8, AT-2 |
| ATT-01 | Risky or disguised attachment | High | T1566.001, T1036.007 | SI-3, SI-8 |
| TXT-01 | Pressure combined with a sensitive request | Low | T1566 | AT-2 |

The review priority is the highest severity among the warning signs. Severities and mappings are my judgment. They are in [indicators.json](indicators.json), and the logic is in [checks.py](phishing_analyzer/checks.py).

## Limits

- An email with no warning signs can still be phishing, for example when it comes from a hacked account.
- Legitimate email can raise warnings. Newsletters often use tracking links and separate reply addresses.
- It does not read images or QR codes, or look inside documents and archives.
- The pressure check looks for a short list of English phrases.
- It relies on your mail server to remove fake results that use its own name.
- It has been tested on made-up emails only, so its accuracy on real email is unknown.

## Run the tests

```bash
python3 -m unittest
```
