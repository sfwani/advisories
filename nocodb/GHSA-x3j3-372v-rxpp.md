# GHSA-x3j3-372v-rxpp

*Canonical version: <https://sfwani.github.io/advisories/ghsa-x3j3-372v-rxpp/>*

**Locked View Protection Bypass via Internal Batch API**

| | |
|:--|:--|
| Advisory | [GHSA-x3j3-372v-rxpp](https://github.com/nocodb/nocodb/security/advisories/GHSA-x3j3-372v-rxpp) |
| CVE | not assigned |
| Severity | Medium (4.3) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| CWE | CWE-863 (Incorrect Authorization) |
| Published | 2026-11-25 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `nocodb` | other | >= 2026.06.2, < 2026.10.1 | n/a |

## Details

### Summary

The internal API's batch envelope ran its sub-operations without resolving the view each one targeted, so the server-side check that stops base editors from changing locked views did not apply to several view operations sent inside a batch.

### Details

The ID-extraction middleware runs once, on the envelope request, whose query names no view, so no view is attached to it. `runBatchedOp` in `internal.controller.ts` derives each sub-request from the envelope through the prototype chain and only then overlays the sub-operation's query. `checkAcl` resolves the view again only for a hardcoded list of filter, sort, column and view-update operations, so any other view operation reached the editor locked-view gate in the ACL middleware with no view attached, and the gate did not fire. Form view updates are outside that list, and `formViewUpdate` in `forms.service.ts` has no lock check of its own, so a batched update changed a locked form view's settings. The bulk column visibility and filter logic updates were missing from the list as well. In the Enterprise build, `viewDelete` in `ee/services/views.service.ts` moves the view to the trash without the lock and ownership checks that the Community Edition service applies, so a batched delete also removed a locked view. Each batched sub-operation now has its view resolved from its own ids before the gate runs, and the services behind these operations, including the Enterprise view delete, now check the lock themselves, on the view each change applies to.

### Impact

An attacker needs an account with the Editor role on the base. They could change the settings of a form view its owner had locked, such as its headings, success message, redirect URL, notification email and open and close dates, and in the Enterprise build delete a locked view. No record data beyond what an editor can already read was exposed.

### Credit

This issue was reported by [@sfwani](https://github.com/sfwani).
