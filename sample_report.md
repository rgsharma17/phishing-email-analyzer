# Phishing triage report

**Review priority: High**

This report lists warning signs. It does not prove that an email is phishing or safe. Links and names below are altered so they cannot be clicked.

## Email

| Field | Value |
| --- | --- |
| From | `Bluepeak IT Support <support@b1uepeak[.]example>` |
| Reply-To | `helpdesk@mailbox[.]invalid` |
| To | `sam@bluepeak[.]example` |
| Subject | `Urgent: your mailbox will be suspended` |
| Date | `Tue, 01 Dec 2026 08:13:52 +0000` |
| File SHA-256 | `363fe5ce9a7d12c591eff8ba2b82769daf4346ab4a4209b84a624cc79815a64f` |

## Checks

| ID | Check | Severity | Result |
| --- | --- | --- | --- |
| AUTH-01 | Sender authentication (SPF, DKIM, DMARC) | High | FLAGGED |
| SND-01 | Replies go to a different domain | Low | FLAGGED |
| SND-02 | Display name does not match the sender | High | FLAGGED |
| DOM-01 | Lookalike of a protected domain | High | FLAGGED |
| LNK-01 | Link text shows a different site | High | FLAGGED |
| LNK-02 | Link hides or disguises its destination | Medium | FLAGGED |
| ATT-01 | Risky or disguised attachment | High | NOT APPLICABLE |
| TXT-01 | Pressure combined with a sensitive request | Low | FLAGGED |

## Warning signs

### AUTH-01: Sender authentication (SPF, DKIM, DMARC) (High)

**Evidence**

- `SPF result: softfail`
- `DMARC result: fail`

**Why it matters:** The message failed a check that shows whether the sender was allowed to use the domain.

**Next step:** Contact the supposed sender through a known channel. Do not reply to the email.

**References:** MITRE ATT&CK T1684.002; NIST 800-53 SI-8

### SND-02: Display name does not match the sender (High)

**Evidence**

- `Name mentions bluepeak[.]example, but the address is support@b1uepeak[.]example`

**Why it matters:** Many mail apps show only the display name, so a misleading one can hide the real sender.

**Next step:** Judge the message by the actual address, not the display name.

**References:** MITRE ATT&CK T1684.001; NIST 800-53 SI-8, AT-2

### DOM-01: Lookalike of a protected domain (High)

**Evidence**

- `From uses b1uepeak[.]example: looks like bluepeak[.]example`

**Why it matters:** Attackers register domains that are easy to mistake for real ones.

**Next step:** Confirm who owns the domain. If it is hostile, block it and search for other recipients.

**References:** MITRE ATT&CK T1583.001, T1684.001; NIST 800-53 SI-8, AT-2

### LNK-01: Link text shows a different site (High)

**Evidence**

- `Text shows portal[.]bluepeak[.]example, but the link goes to 203[.]0[.]113[.]45`

**Why it matters:** The reader sees one address, but the link goes to another.

**Next step:** Do not open the link. Look up its domain in an approved reputation or sandbox tool.

**References:** MITRE ATT&CK T1566.002; NIST 800-53 SI-8, AT-2

### LNK-02: Link hides or disguises its destination (Medium)

**Evidence**

- `Uses a number instead of a name: 203[.]0[.]113[.]45`

**Why it matters:** The form of the address makes it hard to see where the link goes.

**Next step:** Find the final destination with an approved tool, not a normal browser.

**References:** MITRE ATT&CK T1566.002; NIST 800-53 SI-8, AT-2

### SND-01: Replies go to a different domain (Low)

**Evidence**

- `From support@b1uepeak[.]example, but replies go to helpdesk@mailbox[.]invalid`

**Why it matters:** A different reply address can send the conversation to an attacker. Mailing services also do this.

**Next step:** Check whether the reply domain belongs to the sender or a service they use.

**References:** MITRE ATT&CK T1684.001; NIST 800-53 SI-8, AT-2

### TXT-01: Pressure combined with a sensitive request (Low)

**Evidence**

- `Pressure: urgent, within 24 hours, will be suspended`
- `Sign-in request: verify your account`

**Why it matters:** Urgency discourages people from checking a request for sign-in details or money.

**Next step:** Verify the request with the supposed sender through a known channel.

**References:** MITRE ATT&CK T1566; NIST 800-53 AT-2

## Links

| Text | Destination |
| --- | --- |
| `hxxps[:]//portal[.]bluepeak[.]example/login` | `hxxp[:]//203[.]0[.]113[.]45/login` |

## Reviewer decision

| Decision | Reviewer | Date | Reason |
| --- | --- | --- | --- |
| Phishing / Suspicious / Legitimate |   |   |   |
