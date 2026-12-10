# GHSA-7345-vjfr-2hcx

*Canonical version: <https://sfwani.github.io/advisories/ghsa-7345-vjfr-2hcx/>*

**Cluster read endpoint discloses huggingface_token and registry passwords to any authenticated user**

| | |
|:--|:--|
| Advisory | [GHSA-7345-vjfr-2hcx](https://github.com/gpustack/gpustack/security/advisories/GHSA-7345-vjfr-2hcx) |
| CVE | not assigned |
| Severity | High (7.7) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` |
| CWE | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor), CWE-522 (Insufficiently Protected Credentials) |
| Published | 2026-11-11 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `gpustack` | pip | <= 2.2.3, < 2.3.1 | n/a |

## Details

## Summary

GPUStack's cluster read APIs expose configured Hugging Face access tokens and container registry passwords in plaintext to authenticated users who can view the cluster.

Cluster visibility does not imply permission to retrieve these credentials. However, the public cluster response includes sensitive fields without masking them.

Affected surfaces include cluster list and detail responses and cluster watch events.

## Affected configurations

Exploitation requires:
- An authenticated account with permission to view a cluster.
- A Hugging Face token or container registry password stored in that cluster's configuration.

Platform-default clusters are shared with authenticated users by default unless that access grant has been revoked. As a result, a non-administrator account can meet the visibility requirement without any additional organization membership.

The issue does not grant access to clusters the caller cannot otherwise view.

## Impact

An attacker can obtain the values of `worker_config.huggingface_token` and passwords in `k8s_options.imageCredentials` for a visible cluster.

These credentials may allow access to private models or container images. Credentials with broader permissions may also permit changes to external repositories or other resources. Subsequent access depends on the credential's scope and the external service's access controls.

Cluster watch events may also expose sensitive values through configuration change history.

## Affected versions

GPUStack versions >= 2.2.0 and < 2.3.1.

## Patches

GPUStack 2.3.1 masks Hugging Face tokens and container registry passwords in public cluster responses, including list, detail, and watch responses.

Sensitive configuration history is removed from cluster watch events. Authorized configuration updates preserve existing credentials when masked values are submitted and continue to support explicit credential replacement.

Upgrading prevents further disclosure through these responses but does not invalidate credentials that may already have been exposed. Revoke or rotate potentially exposed Hugging Face tokens and registry credentials after securing the affected deployment.

## Workarounds

Until upgrading, restrict cluster read access to trusted users who are authorized to hold the configured credentials, including access through list, detail, and watch endpoints.

Alternatively, remove the affected credentials from cluster configuration where they are not required. Restrict access or remove the credentials before rotating them to avoid exposing replacement values.
