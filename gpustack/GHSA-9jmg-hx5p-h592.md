# GHSA-9jmg-hx5p-h592

*Canonical version: <https://sfwani.github.io/advisories/ghsa-9jmg-hx5p-h592/>*

**Cross-tenant model secret disclosure via POST /v2/benchmarks (missing visibility check on model_id)**

| | |
|:--|:--|
| Advisory | [GHSA-9jmg-hx5p-h592](https://github.com/gpustack/gpustack/security/advisories/GHSA-9jmg-hx5p-h592) |
| CVE | not assigned |
| Severity | High (7.7) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` |
| CWE | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor), CWE-639 (Authorization Bypass Through User-Controlled Key) |
| Published | 2026-11-11 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `gpustack` | pip | <= 2.2.3 | n/a |

## Details

### Summary

A missing authorization check in `POST /v2/benchmarks` allows an authenticated organization OWNER to access another organization's sensitive model deployment configuration through benchmark snapshots.

### Impact

An attacker can reference a model outside their organization when creating a benchmark, causing that model's configuration to be included in the snapshot returned by the API.

Exposed fields include `env`, `run_command`, and `backend_parameters`, which may contain access tokens, API keys, and other credentials. The vulnerability breaks confidentiality between organizations.

This vulnerability is confirmed in GPUStack 2.2.3 and is fixed in GPUStack 2.3.0.

### Patches

Upgrade to GPUStack 2.3.0 or above.

The patched implementation checks the caller's visibility of the target model before generating a snapshot and restricts instance selection to instances belonging to that model.

### Workarounds

If an immediate upgrade is not possible, temporarily block access to `POST /v2/benchmarks` at the reverse proxy or another access-control layer. This prevents new benchmark creation.

This workaround does not remove sensitive information from existing benchmark snapshots.

### Additional remediation

Upgrading prevents new exploitation but does not automatically remove sensitive information already stored in benchmark snapshots.

Administrators should review existing benchmark records for unauthorized cross-organization references. If affected records are identified, remove or sanitize the snapshots and revoke or rotate any credentials they contain. Previously exposed credentials should be treated as compromised even after the snapshots are removed.
