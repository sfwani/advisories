# GHSA-jc26-22qp-cgqj

*Canonical version: <https://sfwani.github.io/advisories/ghsa-jc26-22qp-cgqj/>*

**Missing authorization in the workload API allows interference with other deployments' runs**

| | |
|:--|:--|
| Advisory | [GHSA-jc26-22qp-cgqj](https://github.com/triggerdotdev/trigger.dev/security/advisories/GHSA-jc26-22qp-cgqj) |
| CVE | not assigned |
| Severity | High (7.9) |
| CVSS vector | `CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:L` |
| CWE | CWE-306 (Missing Authentication for Critical Functionality) |
| Published | 2026-09-14 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `Trigger.dev Self-Hosted` | other | < 4.9.0 | n/a |

## Details

### Impact

A high severity vulnerability was reported in the workload API used by deployed tasks. An attacker who could reach the workload API and knew another deployment's run ID could interfere with that run. Some requests could also disclose that run's environment variables or credentials.

For self-hosted users, you are only vulnerable if all of the following are true:

- You run deployed tasks.
- An untrusted workload or network client can reach the workload API.
- Workload token enforcement is not configured as described below.

### Patches

- [Trigger.dev Cloud](https://cloud.trigger.dev): No action is required.
- [Self-Hosted Trigger.dev](https://trigger.dev/docs/self-hosting/overview): Fixed in version 4.9.0, released on 2026-12-01. Workload authorization is off by default. After you upgrade, enable it:
  - On the supervisor, set `WORKLOAD_TOKEN_SECRET` and `WORKLOAD_TOKEN_ENFORCEMENT=enforce`.
  - On the webapp, set `WORKLOAD_CREATED_AT_GATE_ENABLED=1` and set `WORKLOAD_TOKEN_CUTOFF` to the time you enabled enforcement. Runs created after the cutoff are rejected unless the request carries a valid workload token.

### Workarounds

Make the workload API reachable only by your own task workloads. Do not run untrusted code on the same network as the workload API.

### References

- https://github.com/triggerdotdev/trigger.dev/commit/6997aeb05e27d2db47f9eda01fdc8a17c81a1ae0
- https://github.com/triggerdotdev/trigger.dev/commit/e7537b559cebd6f355e889ffe9f6bc58d677fd34
- https://github.com/triggerdotdev/trigger.dev/commit/4ff36d103fe5b7e3ad6737ea893e2da20182bfa2
- https://github.com/triggerdotdev/trigger.dev/commit/505e3ddf410fe2d90c76486e501dd627dd5a5e43
