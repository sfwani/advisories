# GHSA-75mw-h354-ch76

*Canonical version: <https://sfwani.github.io/advisories/ghsa-75mw-h354-ch76/>*

**Account takeover: email/password sign-up links to an existing account by unverified email**

| | |
|:--|:--|
| Advisory | [GHSA-75mw-h354-ch76](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-75mw-h354-ch76) |
| CVE | not assigned |
| Severity | High (8.1) |
| CVSS vector | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-287 (Improper Authentication), CWE-345 (Insufficient Verification of Data Authenticity) |
| Published | 2026-12-16 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `agenta` | pip | <= 0.133.1 | n/a |

## Details

## Summary
On self-hosted Agenta with email/password sign-up enabled (the default when no email provider is configured), signing up with an email that already belongs to an Agenta user who has no password login creates a new, unverified login and links it to that existing user. The session is accepted at once. The same email-based linking applies when a user later signs in through a third-party provider for an email someone already registered.

## Impact
An unauthenticated attacker who knows a victim's email can take over accounts created through the admin API, or through OAuth/OIDC on instances that also allow password sign-up, and gets the victim's organizations, projects and roles.

## Affected versions
Self-hosted Agenta up to and including v0.133.1. Agenta Cloud uses email OTP sign-in and is not affected. Patched version: 0.133.2.

## Workarounds
Configure an email provider (SMTP or SendGrid) so sign-in uses one-time codes, or set `AGENTA_ACCESS_EMAIL_DISABLED=true` if you only use OIDC.

## Credit
Reported independently by sfwani and Aleksandr Tynianov (tynianov1).
