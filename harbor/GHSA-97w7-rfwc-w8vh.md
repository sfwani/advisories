# GHSA-97w7-rfwc-w8vh

*Canonical version: <https://sfwani.github.io/advisories/ghsa-97w7-rfwc-w8vh/>*

**harbor trial handoff passes a session file name to claude as an option**

| | |
|:--|:--|
| Advisory | [GHSA-97w7-rfwc-w8vh](https://github.com/harbor-framework/harbor/security/advisories/GHSA-97w7-rfwc-w8vh) |
| CVE | not assigned |
| Severity | High (no CVSS score published) |
| CVSS vector | `not published` |
| CWE | CWE-88 (Improper Neutralization of Argument Delimiters in a Command) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `harbor` | pip | <= 0.30.0 | n/a |

## Details

`harbor trial handoff` used the name of the session file in a trial directory as the `claude --resume` argument without checking it. A name starting with `--` was read as an option and could run commands as the operator. This requires running handoff on an untrusted trial.

Fixed in 0.31.0.
