# GHSA-gqr9-vvw9-268m

*Canonical version: <https://sfwani.github.io/advisories/ghsa-gqr9-vvw9-268m/>*

**Git option injection through a task's git_commit_id**

| | |
|:--|:--|
| Advisory | [GHSA-gqr9-vvw9-268m](https://github.com/harbor-framework/harbor/security/advisories/GHSA-gqr9-vvw9-268m) |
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

A registry file or job config could set `git_commit_id` or `git_url` to a value Git reads as an option, such as `--upload-pack=...`, and run a command on the host when the task was downloaded. This requires running a dataset or config from an untrusted source.

Fixed in 0.31.0.
