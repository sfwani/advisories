# GHSA-pc25-mw6j-g6gg

*Canonical version: <https://sfwani.github.io/advisories/ghsa-pc25-mw6j-g6gg/>*

**Missing creator check on SkyServe service and pool operations lets any authenticated user read details of, modify, and tear down other users' services**

| | |
|:--|:--|
| Advisory | [GHSA-pc25-mw6j-g6gg](https://github.com/skypilot-org/skypilot/security/advisories/GHSA-pc25-mw6j-g6gg) |
| CVE | not assigned |
| Severity | High (8.8) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-862 (Missing Authorization) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `skypilot` | pip | >= 0.9.0, < 0.14.3 | n/a |
| `skypilot-nightly` | pip | < 1.0.0.dev20261113 | n/a |

## Details

## Summary
SkyServe service operations (`status`, `down`, `terminate-replica`, `update`, logs) resolve a service by name with no ownership or workspace check, although the services table records the owner (`user_hash`). The resolver ignores that column, and the routes schedule work with only `auth_user` and no per-resource authorization. Any authenticated lowest-privilege `user`-role account can read another user's service status and issue a terminate that writes the real teardown signal for a service it does not own. One shared, server-wide controller holds all tenants' services, so there is no workspace boundary to fall back on.

## Patches
Fixed in 0.14.3. Service and pool operations require the caller to be the creator of the service or an admin.

## Affected
Versions 0.9.0 through 0.14.2. Fixed in 0.14.3. `sky/serve/serve_utils.py`, `sky/serve/serve_state.py`, `sky/serve/server/server.py`.

## Steps to Reproduce

### Setup
Multi-user server; two `user`-role accounts alice and mallory. Alice owns a service `alice-svc`.

### Attack (as mallory, role=user)
```
curl -su mallory:mallorypass -X POST http://127.0.0.1:46580/serve/status  -d '{"service_names":["alice-svc"]}'
curl -su mallory:mallorypass -X POST http://127.0.0.1:46580/serve/down    -d '{"service_names":["alice-svc"]}'
curl -su mallory:mallorypass -X POST http://127.0.0.1:46580/serve/terminate-replica -d '{"service_name":"alice-svc", ...}'
```

### Observed (captured)
`mallory`'s status/down/terminate on alice's service were all accepted at the boundary (200, no 403); the controller-side `terminate_services(['alice-svc'])` returned "Service 'alice-svc' is scheduled to be terminated." and wrote the real TERMINATE signal file for alice's service. Negative control: the cluster sibling's workspace gate returned 403 for a cross-workspace `/down`, proving the gate exists and is absent on serve.

Honest scope of proof: the proof exercised the cross-owner status read and the terminate-signal write. The actual replica-VM teardown is performed later by the live controller consuming that signal; it was not fired end to end here (no running controller/cloud creds in the test).

## Root cause
`sky/serve/serve_state.py:73` the services table has a `user_hash` column, but `get_glob_service_names` (`:658`) selects by name and ignores it. `sky/serve/serve_utils.py:1387` / 1459 to 1468 `terminate_services` writes the terminate signal unconditionally. The serve routes (`sky/serve/server/server.py:54` onward) schedule on only `auth_user` with no ownership/workspace gate, and none are in `_DEFAULT_USER_BLOCKLIST`. The controller is a single server-wide instance (`sky/utils/common.py:53` to 55, `SERVER_ID`), so all tenants' services coexist on it.

## Impact
Cross-user disclosure of service configuration/status (`status` returned the full task YAML, including env vars and secrets, the entrypoint and replica handles), replacement of another user's service through `update`, and availability destruction of another user's SkyServe services (and their replica VMs once the controller consumes the signal). No owner or admin undo.

## Suggested fix
Enforce the recorded `user_hash` (and workspace) in `get_glob_service_names` and in every serve mutator (`down`, `terminate_services`, `terminate-replica`, `update`), mirroring the cluster `check_*_permission` pattern, before the terminate signal is written.

## CVSS and CWE
Assuming a live controller and existing service (replica-VM teardown): `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:H` = 8.3 High.
Strictly the live-proven impact (cross-owner read plus terminate-signal write): somewhat lower.
Not Scope:Changed: one shared controller under a single SkyPilot authority; cross-tenant but not cross-authority.
Maintainer assessment: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. Confidentiality is High because `status` returns the stored task YAML, which holds the service's env vars and inline secrets in plain text.
CWE-862 (Missing Authorization); CWE-639 (Authorization Bypass Through User-Controlled Key).

## Upgrading

Services with no recorded creator can only be managed by an admin. Other users' services still appear in `sky serve status` with their name, status and endpoint; their task YAML, entrypoint and replica handles are withheld.
