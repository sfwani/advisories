# GHSA-phq3-cjxc-56h7

*Canonical version: <https://sfwani.github.io/advisories/ghsa-phq3-cjxc-56h7/>*

**Singularity: symlinks in the staging directory let a container read and overwrite host files**

| | |
|:--|:--|
| Advisory | [GHSA-phq3-cjxc-56h7](https://github.com/harbor-framework/harbor/security/advisories/GHSA-phq3-cjxc-56h7) |
| CVE | not assigned |
| Severity | High (no CVSS score published) |
| CVSS vector | `not published` |
| CWE | CWE-59 (Improper Link Resolution Before File Access) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `harbor` | pip | <= 0.30.0 | n/a |

## Details

The Singularity environment moved files through a staging directory the container could write to, and followed symlinks there. A container could make Harbor read host files, including Harbor's own environment, or overwrite them.

Fixed in 0.31.0.
