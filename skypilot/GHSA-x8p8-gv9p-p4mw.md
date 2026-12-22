# GHSA-x8p8-gv9p-p4mw

*Canonical version: <https://sfwani.github.io/advisories/ghsa-x8p8-gv9p-p4mw/>*

**Remote code execution on the API server via client-supplied request environment variables (KUBECONFIG exec credential plugin)**

| | |
|:--|:--|
| Advisory | [GHSA-x8p8-gv9p-p4mw](https://github.com/skypilot-org/skypilot/security/advisories/GHSA-x8p8-gv9p-p4mw) |
| CVE | not assigned |
| Severity | High (8.8) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-15 (External Control of System or Configuration Setting), CWE-94 (Improper Control of Generation of Code), CWE-284 (Improper Access Control) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `skypilot` | pip | >= 0.9.0, < 0.14.2 | n/a |
| `skypilot-nightly` | pip | < 1.0.0.dev20261028 | n/a |

## Details

## Summary
The SkyPilot API server merges client-supplied `env_vars` from the request body into its own process environment using a 4-key denylist. Security-relevant variables such as `KUBECONFIG`, `SKYPILOT_CONFIG` and `LD_PRELOAD` are not stripped. A caller uploads a Kubernetes config whose `users[].user.exec` credential plugin runs an arbitrary command (via the self-service `/upload` endpoint, which writes into a path the caller controls), then issues any ordinary request with `env_vars.KUBECONFIG` pointing at it. When the server builds a Kubernetes client, the exec plugin runs the attacker command as the API server process (root in the shipped image), on the shared control-plane host. This yields full control-plane compromise: the attacker reads the server state database containing every user's bcrypt password hash and all service-account token records, plus the pod's mounted cloud and Kubernetes credentials.

It is reachable by any lowest-privilege `user`-role account. A server running without authentication accepts the same requests from any caller.

## Patches
Fixed in 0.14.2. A request from a non-loopback client may set only an allowlist of identity and logging variables; credential and config overrides such as `KUBECONFIG` and `SKYPILOT_CONFIG` are ignored.

## Workarounds
Run the API server with per-user authentication and give accounts only to trusted users. Do not expose a server without authentication.

## Affected
Versions `>= 0.9.0, < 0.14.2`. Fixed in 0.14.2. `sky/server/requests/executor.py`.

## Steps to Reproduce

Upload a Kubernetes config whose `users[].user.exec` credential plugin runs a command, using `POST /upload` (it writes under the caller's client directory). Then send any request that goes through `override_request_env_and_config` (for example `POST /check` for Kubernetes) with `env_vars.KUBECONFIG` pointing at that file. The exec plugin runs as the API server process. The reporter confirmed this on a server without authentication and with a `user`-role account, and read the server state database (user password hashes, service account token records) from the second.

## Root cause
`sky/server/requests/executor.py`, `override_request_env_and_config` (lines 712 to 743): the request body `env_vars` dict is stripped of only `ENV_VAR_DB_CONNECTION_URI`, `ENV_VAR_AUTH_DB_TIMEOUT_SECONDS`, the in-cluster context name, and any `SKYPILOT_SERVER_`-prefixed key, then applied wholesale:
```python
os.environ.update(request_body.env_vars)   # line 743
```
`KUBECONFIG`, `SKYPILOT_CONFIG`, `SKYPILOT_GLOBAL_CONFIG`, `SKYPILOT_PROJECT_CONFIG` and process-loader variables (`LD_PRELOAD`, `PATH`) are not in the denylist. The client-side SDK only forwards `KUBECONFIG` for a local server (`sky/server/requests/payloads.py`), but `RequestBody.env_vars` is a free `Dict[str, str]`, so a raw HTTP request sets it directly and the server never re-strips it. When Kubernetes is subsequently queried, the Python client executes the `exec` credential plugin named by `KUBECONFIG`.

The `/upload` and `/check` routes are not in `_DEFAULT_USER_BLOCKLIST` (`sky/users/rbac.py`), so the lowest `user` role reaches both. Without authentication no auth middleware is registered, `BearerTokenMiddleware` passes through, `RBACMiddleware` returns early when `auth_user is None`, and `executor.py:749` takes the caller-supplied `SKYPILOT_USER_ID`, so the chain needs no account at all.

## Impact
Arbitrary code execution as the API server process (root in the shipped image) on the shared control-plane host, leading to theft of every user's password hash and service-account tokens and of the server's cloud and Kubernetes credentials. This is a complete multi-tenant compromise of the SkyPilot deployment and the infrastructure it manages.

## Suggested fix
Apply an allowlist, not a denylist, to request `env_vars`. Only a small set of known-safe task variables should be accepted from the request body; everything else (any `KUBECONFIG`, `SKYPILOT_CONFIG*`, `LD_*`, `PATH`, and anything not explicitly listed) must be dropped before `os.environ.update`. Never derive the worker identity from `env_vars` when an authenticated user is present; require authentication for `/upload` and `/check` in all deployment modes.

## CVSS and CWE
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. Scored for a deployment with per-user authentication, where any `user`-role account can reach it. Scope is Unchanged: the API server is already authorized to use its cloud and Kubernetes credentials, so taking it over does not cross into another authority (CVSS 3.1 User Guide, section 3.5, example 10).
CWE-94 (Code Injection); contributing CWE-284 (Improper Access Control).
