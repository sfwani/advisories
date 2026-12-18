# GHSA-2q47-86pq-2x4w

*Canonical version: <https://sfwani.github.io/advisories/ghsa-2q47-86pq-2x4w/>*

**Stored XSS through trace attachments with an attacker-chosen MIME type**

| | |
|:--|:--|
| Advisory | [GHSA-2q47-86pq-2x4w](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-2q47-86pq-2x4w) |
| CVE | not assigned |
| Severity | High (7.3) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:N` |
| CWE | CWE-79 (Improper Neutralization of Input During Web Page Generation) |
| Published | 2026-12-16 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `agenta` | pip | <= 0.133.1 | n/a |

## Details

## Summary
The trace drawer converts base64 `data:` URIs found in span attachments into `blob:` URLs using the MIME type written in the URI, then renders them as links. A `data:text/html` attachment therefore opens as an HTML page in the Agenta web app's origin.

## Impact
A user who can write spans can store a script that runs in the browser session of anyone who opens the trace and clicks the attachment. The script can call the API as that user. When the viewer has a higher role, this is a privilege escalation.

## Affected versions
Agenta web app up to and including v0.133.1. Patched version: 0.133.2.

## Workarounds
Do not open attachments in traces written by users you do not trust.

## Credit
Reported by sfwani.
