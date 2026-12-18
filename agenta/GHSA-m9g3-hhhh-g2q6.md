# GHSA-m9g3-hhhh-g2q6

*Canonical version: <https://sfwani.github.io/advisories/ghsa-m9g3-hhhh-g2q6/>*

**Read-only Viewer can execute arbitrary Python in the services container through inline evaluator code**

| | |
|:--|:--|
| Advisory | [GHSA-m9g3-hhhh-g2q6](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-m9g3-hhhh-g2q6) |
| CVE | not assigned |
| Severity | High (8.8) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-94 (Improper Control of Generation of Code), CWE-862 (Missing Authorization) |
| Published | 2026-12-16 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `agenta` | pip | <= 0.133.1 | n/a |

## Details

## Summary
`POST /services/code/v0/invoke` runs Python passed inline in `parameters.code`, and the other custom-code evaluator routes accept code from the request in the same way. The services boundary only checks the `run_service` permission, which the read-only Viewer and Annotator roles hold. These roles cannot create or edit evaluators, but they can still run arbitrary code through these endpoints.

## Impact
Any project member, including a Viewer, can execute code in the services container. With the default `local` runner the code runs unsandboxed in that process, which has access to platform secrets such as the internal service key, database connection strings and the encryption key. This leads to full compromise of the deployment.

## Affected versions
Self-hosted Agenta up to and including v0.133.1. Patched version: 0.133.2.

## Workarounds
Do not give Viewer or Annotator access to people you do not fully trust. Run custom code with `AGENTA_SERVICES_CODE_SANDBOX_RUNNER=daytona`, which executes code outside the services container.

## Credit
Found by sfwani. Fray García reported the related Editor code-runner behaviour that led us to this finding.
