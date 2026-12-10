# GHSA-x8j9-8fmf-r3p7

*Canonical version: <https://sfwani.github.io/advisories/ghsa-x8j9-8fmf-r3p7/>*

**Unbounded response decompression (gzip bomb) in FastGPT's shared axios client allows authenticated memory-exhaustion DoS**

| | |
|:--|:--|
| Advisory | [GHSA-x8j9-8fmf-r3p7](https://github.com/labring/FastGPT/security/advisories/GHSA-x8j9-8fmf-r3p7) |
| CVE | not assigned |
| Severity | Medium (6.5) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` |
| CWE | CWE-400 (Uncontrolled Resource Consumption), CWE-409 (Improper Handling of Highly Compressed Data (Data Amplification)) |
| Published | 2026-12-07 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `fastgpt` | other | <= 4.17.2 | n/a |

## Details

## Summary

FastGPT's shared server-side axios client (`packages/service/common/api/axios.ts:417`) sets no `maxContentLength` or `maxBodyLength`, so axios fully decompresses and buffers any HTTP response body. Two authenticated endpoints fetch an attacker-chosen public URL through this client. A logged-in user who points either at a server returning a small gzip bomb (about 1 MB compressed) makes the FastGPT process allocate over 1 GB; a 4 MB bomb allocates over 4 GB. Concurrent requests multiply the effect, so the process can be driven to OOM.

## Severity

Medium, CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H = 6.5

PR:L is deliberate. Both endpoints require a logged-in user, and endpoint 1 additionally requires dataset write permission. No unauthenticated path was found. If a deployment's container memory cap absorbs a single request without taking the service down, availability impact could be scored A:L (4.3). The memory spike itself is measured below; a full process OOM kill depends on the deployment's memory limit and on the code running in the main Next.js process, which was not observed on a live instance.

## Affected Versions

All releases up to and including v4.17.2 (latest release per the GitHub releases page at time of writing), and main at commit 5b5cabb (package.json reports 4.17.4). Earlier versions were not bisected; the shared client pattern is long-standing, so the affected range likely starts earlier.

## CWE

CWE-409: Improper Handling of Highly Compressed Data (Data Amplification). Related: CWE-400 (Uncontrolled Resource Consumption).

## Description

`packages/service/common/api/axios.ts:417` exports `axios = createProxyAxios()`. The factory (around line 403) builds the instance with only `proxy`, `httpAgent` and `httpsAgent` options. No `maxContentLength`, `maxBodyLength` or `decompress` setting exists anywhere in the file, so axios 1.18.1 (`pnpm-workspace.yaml:60`, `^1.18.0`) uses its default `maxContentLength = -1` (unlimited) and transparently inflates `Content-Encoding: gzip` responses into memory.

Reachable sinks:

1. `packages/service/common/string/cheerio.ts:101`: `axios.get(url, { timeout: 30000 })`, then `cheerio.load(fetchRes.data)`. Reached when creating a link-type dataset collection via `packages/service/core/dataset/read.ts:178` (`urlsFetch`), guarded by `authDatasetCollectionCreate` (dataset write permission).
2. `projects/app/src/pages/api/core/app/httpTools/getApiSchemaByUrl.ts:30`: `axios.get(url, { responseType: 'text', maxRedirects: 0, timeout: 30000, transformResponse: v => v })`. Guarded by `authCert` (any logged-in user).

The URL is fully attacker-chosen. The only URL control on these paths is the internal-address check (`isInternalAddress` at `cheerio.ts:88`, `checkUrlSafety` in endpoint 2), which rejects private and loopback hosts but not response size. An attacker simply hosts the bomb on a public server.

Other limits do not help:
- `timeout: 30000` is applied by the axios http adapter as a socket idle timer (`req.setTimeout`), not a total deadline. A steadily streaming bomb never idles, and the 4 GiB case below completed well inside 30 s anyway.
- No Content-Length check applies: the compressed length is small and honest, and the decompressed size is never compared to anything.
- The V8 string cap (about 512M chars) only raises `ERR_STRING_TOO_LONG` after the whole body is already buffered, so the memory spike happens before it triggers.

Codebase inconsistency: `packages/service/common/file/read/external.ts:39` sets `maxContentLength: maxSizeBytes` on its download, and `packages/service/common/file/image/utils.ts` and `core/workflow/dispatch/tools/http468.ts` also reference `maxContentLength`. The omission on the shared client and these two paths is an oversight, not a design choice.

## Proof of Concept

Standalone harness (`poc/F8_gzip_bomb/poc.mjs`, axios 1.18.1) using the same request configs as endpoints 1 and 2. A local server streams a gzip response that inflates to N bytes of zeros. Case C is a control using the same request as A with `maxContentLength: 50MB`.

Real output (`output.txt`):

| Case | Request config | Compressed | Decompressed | Peak RSS (base 73 MB) | Result |
| :- | :- | :- | :- | :- | :- |
| A 1 GiB | endpoint 1 config | 1019 KiB | 1024 MiB (1029x) | 1119 MB | buffered fully, then ERR_STRING_TOO_LONG |
| B 1 GiB | endpoint 2 config | 1019 KiB | 1024 MiB (1029x) | 1119 MB | buffered fully, then ERR_STRING_TOO_LONG |
| C 1 GiB | control, maxContentLength 50MB | n/a | aborted | 126 MB | ERR_BAD_RESPONSE in 200 ms |
| A 4 GiB | endpoint 1 config | 4077 KiB | 4096 MiB | 4269 MB | completed OK in 25 s |
| B 4 GiB | endpoint 2 config | 4077 KiB | 4096 MiB | 4272 MB | completed OK in 13.6 s |

RSS tracks decompressed size roughly 1:1 at about 1000x amplification. The control (C) bounds memory at 126 MB, which shows the missing limit is the defect. Server and client shared one process in the harness, so timings are pessimistic.

Reproduction against a FastGPT instance:
1. On a public host, serve a gzip response (for example 4 MB compressed, 4 GB of zeros) with `Content-Encoding: gzip`.
2. Endpoint 2: as any logged-in user, POST `/api/core/app/httpTools/getApiSchemaByUrl` with body `{"url":"https://attacker.example/bomb"}`.
3. Endpoint 1: as a user with dataset write permission, create a link collection whose `sourceId` is the same URL.
4. Observe the FastGPT process RSS rise by the decompressed size; repeat concurrently to exhaust memory.

Not yet run: step 2 to 4 against a live instance (RSS observation of the full FastGPT process). The mechanism and both request configurations are proven in the harness.

## Remediation

Set response and body limits on the shared client so every caller inherits them, mirroring `external.ts:39`:

```diff
 // packages/service/common/api/axios.ts (createProxyAxios)
   : _.create({
       proxy: false,
       httpAgent: agent,
       httpsAgent: agent,
+      maxContentLength: 20 * 1024 * 1024, // decompressed bytes
+      maxBodyLength: 20 * 1024 * 1024,
       ...config
     });
```

Callers that legitimately need larger bodies can override per request, as `external.ts` does. For stronger protection, also consider a total-request deadline (an `AbortSignal.timeout`) since `timeout` is only an idle timer, and enforce the same cap when streaming.

## References

- https://cwe.mitre.org/data/definitions/409.html
- https://github.com/axios/axios#request-config (`maxContentLength`)
- Source @5b5cabb: `packages/service/common/api/axios.ts:417`, `packages/service/common/string/cheerio.ts:101`, `projects/app/src/pages/api/core/app/httpTools/getApiSchemaByUrl.ts:30`, `packages/service/common/file/read/external.ts:39`

## Disclosure

I work to a 90 day coordinated disclosure timeline, the Project Zero norm: 90 days from this
report, or 30 days after a fix is available, whichever comes first. Nothing is needed from you in
the meantime, and I will extend it on request.

When you publish, GitHub shows a **Request CVE** button on the advisory form. It is worth the
click: it is what lets dependency scanners and distribution trackers tell the people already
running an affected version that they need to update. Without one, most operators find out only
if they happen to read the release notes.

Credit is entirely your call, including none.
