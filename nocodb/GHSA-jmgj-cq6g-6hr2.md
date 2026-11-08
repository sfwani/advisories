# GHSA-jmgj-cq6g-6hr2

*Canonical version: <https://sfwani.github.io/advisories/ghsa-jmgj-cq6g-6hr2/>*

**Incorrect Authorization via Base Member Removal**

| | |
|:--|:--|
| Advisory | [GHSA-jmgj-cq6g-6hr2](https://github.com/nocodb/nocodb/security/advisories/GHSA-jmgj-cq6g-6hr2) |
| CVE | not assigned |
| Severity | Low (2.7) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:L/A:N` |
| CWE | CWE-863 (Incorrect Authorization) |
| Published | 2026-11-02 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `nocodb` | other | >= 0.253.0, < 2026.09.1 | n/a |

## Details

### Summary

The check meant to stop a base member from removing someone with a higher base role never took effect, so a base Creator could remove an Owner of the base.

### Details

`baseUserDelete` in `base-users.service.ts`, in both the Community and Enterprise services, compared the target's role power with the caller's through `getProjectRolePower`, which expects a user and reads its `base_roles`. The target side was given `baseUser.base_roles`, the roles themselves, so the helper found no roles on it and returned -1, and the comparison could never refuse the request. Base Creators hold the member removal permission, so a Creator could remove a member with the higher Owner role. The separate checks that keep the last Owner of a base and protect super admins were unaffected. The target user is now passed to the comparison, so removing a member whose role outranks the caller's is refused.

### Impact

An attacker needs an account with the Creator role on the base. They could remove another Owner of the base, a role above their own, as long as at least one Owner remained. Super admins and the base's last Owner could not be removed this way.

### Credit

This issue was reported by [@sfwani](https://github.com/sfwani).
