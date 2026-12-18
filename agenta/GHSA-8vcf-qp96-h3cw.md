# GHSA-8vcf-qp96-h3cw

*Canonical version: <https://sfwani.github.io/advisories/ghsa-8vcf-qp96-h3cw/>*

**Default AGENTA_AUTH_KEY "replace-me" grants unauthenticated access to the platform admin API**

| | |
|:--|:--|
| Advisory | [GHSA-8vcf-qp96-h3cw](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-8vcf-qp96-h3cw) |
| CVE | not assigned |
| Severity | Critical (9.8) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-1188 (Initialization of a Resource with an Insecure Default), CWE-1392 (Use of Default Credentials) |
| Published | 2026-12-16 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `agenta` | pip | <= 0.133.1 | n/a |

## Details

## Summary
When `AGENTA_AUTH_KEY` is unset, or set to the `replace-me` placeholder shipped in the self-hosting example env files, the Agenta API accepts `Authorization: Access replace-me` as the platform administrator credential. The same value is the signing key for `Secret` tokens.

## Impact
An unauthenticated attacker who can reach a self-hosted instance that kept the placeholder can call every `/admin/` route: reset any user's password, create accounts and API keys for any project, delete accounts and transfer organization ownership. The attacker can also sign `Secret` tokens for any user. Instances that set a strong, unique `AGENTA_AUTH_KEY` are not affected.

Helm installs are not affected unless `secrets.existingSecret` is set, because the chart refuses the placeholder.

## Affected versions
Self-hosted Agenta up to and including v0.133.1. Patched version: 0.133.2.

## Workarounds
Set `AGENTA_AUTH_KEY` (and `AGENTA_CRYPT_KEY`) to strong random values, for example `openssl rand -hex 32`, and restart. Block `/api/admin/` at your reverse proxy if you do not use it.

## Credit
Reported independently by therawdev and shukla304, kta1kri, apvxlab (AppViewX), morgan-coded, sfwani, Maurice Ng and team (University of Sydney) and Prem Lingayat.
