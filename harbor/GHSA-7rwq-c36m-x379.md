# GHSA-7rwq-c36m-x379

*Canonical version: <https://sfwani.github.io/advisories/ghsa-7rwq-c36m-x379/>*

**harbor view on a non-loopback host allows unauthenticated job launch**

| | |
|:--|:--|
| Advisory | [GHSA-7rwq-c36m-x379](https://github.com/harbor-framework/harbor/security/advisories/GHSA-7rwq-c36m-x379) |
| CVE | not assigned |
| Severity | Medium (no CVSS score published) |
| CVSS vector | `not published` |
| CWE | CWE-306 (Missing Authentication for Critical Functionality) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `harbor` | pip | <= 0.30.0 | n/a |

## Details

`harbor view` has no authentication. Started with a non-loopback `--host`, anyone who could reach the port could launch jobs and delete results as the operator. The default bind, 127.0.0.1, is not affected. From 0.31.0 a non-loopback host requires `--dangerously-allow-remote`.

Fixed in 0.31.0.
