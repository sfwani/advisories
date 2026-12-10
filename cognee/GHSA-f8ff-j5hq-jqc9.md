# GHSA-f8ff-j5hq-jqc9

*Canonical version: <https://sfwani.github.io/advisories/ghsa-f8ff-j5hq-jqc9/>*

**Authenticated remote code execution via CYPHER / NATURAL_LANGUAGE search on the embedded Ladybug graph engine**

| | |
|:--|:--|
| Advisory | [GHSA-f8ff-j5hq-jqc9](https://github.com/topoteretes/cognee/security/advisories/GHSA-f8ff-j5hq-jqc9) |
| CVE | not assigned |
| Severity | High (8.8) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-73 (External Control of File Name or Path), CWE-94 (Improper Control of Generation of Code), CWE-862 (Missing Authorization) |
| Published | 2026-12-05 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `cognee` | pip | <= 1.6.4 | n/a |

## Details

## Summary

Before cognee 1.6.5, the `CYPHER` and `NATURAL_LANGUAGE` search types were enabled by default. `POST /api/v1/search` (and the SDK's `search()` / `recall()` with an explicit `query_type`) passed the caller's Cypher string verbatim to the graph engine. The default engine, Ladybug (Kuzu), is embedded in the API server process and its query language includes host file I/O (`LOAD FROM`, `COPY ... TO`) and native extension loading. An authenticated user with read access to any dataset, including a dataset they created themselves, could therefore read and write files on the server host and load native code into the API process: an authenticated remote code execution.

The only guard was the `ALLOW_CYPHER_QUERY` setting, which defaulted to enabled; no role, superuser or per-dataset write permission was checked, and the per-dataset graph isolation does not apply because the clauses act on the host filesystem, not on graph data.

## Affected versions

- `cognee` <= 1.6.4 in the default configuration (`GRAPH_DATABASE_PROVIDER=ladybug`, `ALLOW_CYPHER_QUERY` unset).
- Patched in 1.6.5.

Deployments that set `ALLOW_CYPHER_QUERY=false` were not affected.

## Impact

- Arbitrary host file read.
- Host file write through `COPY ... TO`.
- Native code execution in the API server process by loading an attacker-supplied extension library, as demonstrated in the reporter's proof of concept against 1.6.3.

CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8, High). The privilege required is an ordinary account with read access to one dataset. Code runs with the API server process's own authority, so Scope is Unchanged.

Before 1.6.5 the flag was documented as a feature toggle ("disable this to limit users to higher-level semantic search"), with no indication that leaving the default on exposed the host; the security wording arrived with the fix.

## Root cause

`cognee/modules/retrieval/cypher_search_retriever.py` ran `graph_engine.query(query)` on the raw caller string, and `get_search_type_retriever_instance` admitted the `CYPHER` and `NATURAL_LANGUAGE` search types unless `ALLOW_CYPHER_QUERY` was explicitly `"false"`. The search authorization layer only verified read permission on the targeted dataset.

## Fix

cognee 1.6.5 (PR #5844) makes both search types opt-in:

- `ALLOW_CYPHER_QUERY` defaults to false; only `true`, `1` or `yes` enables it.
- A request for either search type while disabled is rejected with HTTP 400 (`UnsupportedSearchTypeError`) and logged.
- 1.6.6 additionally keeps `recall()`'s automatic routing from ever selecting a Cypher type; they are reachable only through an explicit `query_type`.

With the flag enabled, raw Cypher still runs with the full capabilities of the graph engine. The documentation now states that this must only be turned on when every user of the deployment is trusted.

## Workarounds

On versions before 1.6.5, set `ALLOW_CYPHER_QUERY=false` in the server environment. Alternatively, run the API with a non-embedded graph backend and a database user without file-system privileges, which removes the file I/O and extension clauses but not the ability to run arbitrary graph queries.

## References

- Fix: https://github.com/topoteretes/cognee/pull/5844
- Routing hardening in 1.6.6: https://github.com/topoteretes/cognee/pull/6283

## Credits

Reported independently by Nelson Spence (Project Navi, @Fieldnote-Echo) to security@cognee.ai with a PGP-signed disclosure package against 1.6.3, and by Sanaan Fayaz Wani (@sfwani) through GitHub private vulnerability reporting.
