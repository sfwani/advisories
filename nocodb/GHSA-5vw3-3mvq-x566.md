# GHSA-5vw3-3mvq-x566

*Canonical version: <https://sfwani.github.io/advisories/ghsa-5vw3-3mvq-x566/>*

**Locked View Protection Bypass via Bulk View Updates**

| | |
|:--|:--|
| Advisory | [GHSA-5vw3-3mvq-x566](https://github.com/nocodb/nocodb/security/advisories/GHSA-5vw3-3mvq-x566) |
| CVE | not assigned |
| Severity | Medium (4.3) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| CWE | CWE-863 (Incorrect Authorization) |
| Published | 2026-11-25 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `nocodb` | other | >= 2026.04.2, < 2026.10.2 | n/a |

## Details

### Summary

Two view operations granted to base editors, setting column visibility in bulk and changing the logical operator of a filter group, were missing from the server-side check that stops editors from changing locked views, so an editor could change a view its owner had locked.

### Details

`acl.ts` grants editors filter, sort and view-column operations on the understanding that the ID-extraction middleware stops them on locked views and on other users' personal views. That gate, in `extract-ids.middleware.ts`, fires only for operations listed in `editorPersonalViewOnlyPermissions` (`extract-ids.helpers.ts`). `viewColumnsBulkSetVisibility` and `filterBulkLogicalOpUpdate` were not in that list, while their single-item counterparts were. Neither service checked the lock itself: `viewColumnsBulkSetVisibility` in `views.service.ts` updates each view column directly, and `filterBulkLogicalOpUpdate` in `filters.service.ts` loads the filters' view only to build webhook events. Both operations were therefore accepted on a locked view when called directly, without a batch. Both operations are now in `editorPersonalViewOnlyPermissions`, and the services that change a view's settings now check the lock themselves, on the view each change applies to. The share link operations, which editors may use on collaborative views, did not check the lock either, and a share update could overwrite other stored view settings such as row colouring. They now check the lock, and a share update changes only share settings.

The Enterprise AI assistant's tools that clear or set a grid view's grouping cleared it without checking the lock, so an editor could remove a locked view's grouping through them. Clearing a view's grouping now checks the lock before anything changes.

### Impact

An attacker needs an account with the Editor role on the base. They could show or hide columns and change how a filter group combines its conditions on a view its owner had locked, including a view published through a share link, which changes what that view presents. No record data beyond what an editor can already read, and share in a view of their own, was exposed.

### Credit

This issue was reported by [@sfwani](https://github.com/sfwani) and independently by [@rexpository](https://github.com/rexpository).
