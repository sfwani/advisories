# GHSA-gjf9-3p3r-9h9c

*Canonical version: <https://sfwani.github.io/advisories/ghsa-gjf9-3p3r-9h9c/>*

**GPUStack model configuration evaluation executes repository Python in the server**

| | |
|:--|:--|
| Advisory | [GHSA-gjf9-3p3r-9h9c](https://github.com/gpustack/gpustack/security/advisories/GHSA-gjf9-3p3r-9h9c) |
| CVE | not assigned |
| Severity | Critical (9.1) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H` |
| CWE | CWE-94 (Improper Control of Generation of Code) |
| Published | 2026-11-11 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `gpustack` | pip | >= 2.0.0, < 2.3.1 | n/a |

## Details

### Summary

GPUStack could execute Python code supplied by a model repository while inspecting model configuration during evaluation or scheduling.

The server used configuration loaders that could enable `trust_remote_code`, either through model backend parameters or directly within scheduling code. A malicious repository could therefore execute code in the GPUStack server process when its configuration was inspected.

### Impact

Successful exploitation allows arbitrary code execution with the permissions of the GPUStack server process. An attacker could access server-side credentials and application data, modify platform state, or disrupt the service.

Direct exploitation requires permission to submit models for evaluation or deployment and the ability to supply malicious model repository content. In versions 2.2.0 and later, an organization owner can meet this requirement without platform administrator privileges. Earlier affected versions restrict model management to platform administrators.

A deployment can also be exposed when an authorized administrator evaluates or deploys a malicious or compromised model repository.

Execution occurs during server-side configuration inspection and does not require the model to start serving inference requests.

### Affected versions

GPUStack versions >= 2.0.0 and < 2.3.1 are affected.

The affected loading paths and required application permissions vary by version. Earlier versions include server-side ModelScope configuration loading controlled by backend trust settings. Later versions also include scheduling paths that enable repository code loading without an explicit `--trust-remote-code` parameter.

### Patches

This issue is fixed in GPUStack 2.3.1.

Model metadata inspection now reads configuration JSON as data and constructs metadata using locally installed configuration classes and adapters, without importing Python supplied by model repositories. Inference backend trust settings no longer enable repository code execution during metadata inspection.

### Workarounds

Until an upgrade is available, restrict model evaluation and deployment to trusted administrators and use only reviewed model repository content. Where supported, pin repositories to reviewed, immutable revisions.

Removing `--trust-remote-code` from model backend parameters is not a complete workaround because affected scheduling paths can enable repository code loading independently.

If exploitation is suspected, investigate the server environment and rotate credentials accessible to the GPUStack server process. Upgrading prevents this loading behavior but does not reverse an existing compromise.
