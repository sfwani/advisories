# GHSA-gp9p-w5q7-vx83

*Canonical version: <https://sfwani.github.io/advisories/ghsa-gp9p-w5q7-vx83/>*

**Non-admin users, including the read-only viewer role, can read plaintext SSH Node Pool passwords**

| | |
|:--|:--|
| Advisory | [GHSA-gp9p-w5q7-vx83](https://github.com/skypilot-org/skypilot/security/advisories/GHSA-gp9p-w5q7-vx83) |
| CVE | not assigned |
| Severity | Medium (6.5) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| CWE | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor), CWE-522 (Insufficiently Protected Credentials) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `skypilot` | pip | >= 0.10.0, < 0.14.2 | n/a |
| `skypilot-nightly` | pip | < 1.0.0.dev20261028 | n/a |

## Details

## Summary
`GET /ssh_node_pools` returns the stored pool records verbatim, including plaintext `password` (sudo/SSH) and `identity_file` path fields, to non-admin callers. The `user` role can call it since 0.10.0, because the route is not on its blocklist. The read-only `viewer` role can call it since 0.13.0, because the route is on its allowlist. Non-admin users can therefore read infrastructure credentials they should never see.

## Patches
Fixed in 0.14.2: `GET /ssh_node_pools` omits `password` for non-admin callers. From 0.14.3 it also omits `identity_file` paths.

## Workarounds
Use SSH keys instead of passwords in SSH Node Pool configs.

## Affected
Versions `>= 0.10.0, < 0.14.2` (the `user` role from 0.10.0, the `viewer` role from 0.13.0). Fixed in 0.14.2. `sky/users/rbac.py`, `sky/ssh_node_pools/core.py`.

## Steps to Reproduce

### Setup
As admin, create a pool config with a `password` and `identity_file` set. Create a `viewer`-role account:
```
curl -su skypilot:skypilot -X POST http://127.0.0.1:46580/users/create \
  -H 'Content-Type: application/json' -d '{"username":"vic","password":"vicpass","role":"viewer"}'
```

### Attack
```
curl -su vic:vicpass http://127.0.0.1:46580/ssh_node_pools
```

### Observed (captured)
Returned 200 with the configured `password` and `identity_file` values in the body. Negative control: the same viewer got 403 on `POST /ssh_node_pools` and on `/ssh_node_pools/keys`.

## Root cause
`sky/users/rbac.py:208` to 211 allowlists `GET /ssh_node_pools` for the viewer role. `sky/ssh_node_pools/core.py:24` to 34 `get_all_pools()` returns the stored YAML verbatim with no redaction of secret fields.

## Impact
Disclosure of infrastructure sudo/SSH passwords and private-key paths to the lowest-privilege authenticated role, enabling off-platform access to the managed hosts.

## Suggested fix
Redact `password`, key material and `identity_file` from the pool records returned by `get_all_pools()` for any read, and/or restrict `GET /ssh_node_pools` to admins. Secrets should be write-only through the API and never returned.

## CVSS and CWE
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5 Medium.
CWE-522 (Insufficiently Protected Credentials); contributing CWE-200 (Exposure of Sensitive Information).
