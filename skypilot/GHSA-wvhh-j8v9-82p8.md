# GHSA-wvhh-j8v9-82p8

*Canonical version: <https://sfwani.github.io/advisories/ghsa-wvhh-j8v9-82p8/>*

**Storage operations are not scoped to workspaces, letting a user list, delete, or reuse sky-managed storage in workspaces they cannot access**

| | |
|:--|:--|
| Advisory | [GHSA-wvhh-j8v9-82p8](https://github.com/skypilot-org/skypilot/security/advisories/GHSA-wvhh-j8v9-82p8) |
| CVE | not assigned |
| Severity | High (8.3) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:H` |
| CWE | CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-862 (Missing Authorization) |
| Published | 2026-12-21 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `skypilot` | pip | >= 0.10.0, < 0.14.3 | n/a |
| `skypilot-nightly` | pip | < 1.0.0.dev20261113 | n/a |

## Details

## Summary
The storage table has no owner or workspace column, and `storage_delete` resolves its target by name with no ownership or workspace check (the code carries an acknowledged TODO). `GET /storage/ls` lists every tenant's storage and `POST /storage/delete` deletes any entry by name. Any authenticated lowest-privilege `user`-role account can therefore enumerate and delete storage belonging to other users. This is a missing-authorization flaw whose sibling (clusters/volumes) is correctly gated, which makes the gap unambiguous.

## Affected
Versions 0.10.0 through 0.14.2. Fixed in 0.14.3. `sky/core.py`, `sky/global_user_state.py`, `sky/server/server.py`.

## Steps to Reproduce

### Setup
Multi-user server; two `user`-role accounts alice and mallory. Alice owns a storage entry `alice-prod-bucket`.

### Attack (as mallory, role=user)
```
curl -su mallory:mallorypass http://127.0.0.1:46580/storage/ls        # sees alice-prod-bucket
curl -su mallory:mallorypass -X POST http://127.0.0.1:46580/storage/delete \
  -H 'Content-Type: application/json' -d '{"names":["alice-prod-bucket"]}'
```

### Observed (captured)
`mallory` saw alice's entry via `/storage/ls` and the delete was accepted; the admin-observed storage list went from `['alice-prod-bucket']` to `[]`. Negative control: the cluster sibling's workspace gate returned 403 for mallory's cross-workspace `/down` while allowing a same-workspace `/down`, proving the gate exists and is specifically absent on storage.

Honest scope of proof: in the test the victim entry had no sky-managed backing store populated, so the destructive step exercised the database-record deletion and the authorization acceptance (no 403). The subsequent real cloud-bucket/object deletion path (`Storage.delete` to `store.delete`, which uses the server's own cloud credentials) is code-reachable for a storage entry with backing stores but was not fired end to end here.

## Root cause
`sky/global_user_state.py:166` the `storage_table` has no owner/workspace column (the adjacent `volume_table` has both `user_hash` and `workspace`). `get_storage()` queries all rows unfiltered. `sky/core.py:1745` `storage_delete` carries `# TODO(zhwu): check the storage owner` and performs no check. The route (`sky/server/server.py`, `/storage/delete` and `/storage/ls`) is not in `_DEFAULT_USER_BLOCKLIST`.

## Impact
Cross-user disclosure of all storage names and destruction of another user's sky-managed storage records (and, for entries with backing stores, the backing cloud buckets/objects, deleted with the server's cloud credentials). A task or managed job could also mount another user's storage by name. No owner or admin undo.

## Suggested fix
Add an owner (and workspace) column to the storage table, populate it on creation, and enforce it in `storage_delete`, `get_storage`/`storage_ls`, and any other storage mutator, mirroring the cluster/volume `check_*_permission` pattern.

## CVSS and CWE
Assuming a real sky-managed backing bucket (full destruction): `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:H` = 8.3 High.
Strictly the live-proven impact (cross-user enumeration plus DB-record deletion / orphaning): roughly 6 to 7.
Not Scope:Changed: the server deletes with its own cloud credentials that the cloud IAM already authorizes, so the only boundary crossed is SkyPilot's internal per-user authorization (a single authority).
CWE-862 (Missing Authorization); CWE-639 (Authorization Bypass Through User-Controlled Key).

## Patches
Fixed in 0.14.3; see Upgrading below. As with clusters, users who share a workspace can still manage each other's storage.

## Upgrading

Fixed in 0.14.3. Storage now belongs to a workspace: `sky storage ls` and `sky storage delete` only reach storage in workspaces the caller can read, deleting requires write access to that workspace, and a task or managed job can only reuse a storage by name (or by its bucket URL) from a workspace that can use it.

Storage registered before the upgrade has no recorded workspace, so the upgrade places it in the `default` workspace. If you have workspaces other than `default`, review it after upgrading:

- Every user with write access to `default` can list and delete that storage.
- Its owner can no longer reuse it from the workspace it was created in. `sky launch` and `sky jobs launch` fail with `StorageWorkspaceError`.
- A managed job that was already running before the upgrade and mounts such storage cannot recover after a preemption. It stays in `RECOVERING` and retries every 60 seconds.

To move a storage back to the workspace it belongs to, run this against the API server database:

```sql
UPDATE storage SET workspace = '<workspace>' WHERE name = '<storage name>';
```

`sky storage ls` (as an admin) lists the affected storage. The `workspace` column of the `cluster_history` table, and of the `job_info` table in the managed jobs database, shows which workspace launched each cluster or job that used it. Changes take effect immediately, and a stuck managed job recovers on its next retry.
