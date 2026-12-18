# GHSA-6c24-hv2c-xgp4

*Canonical version: <https://sfwani.github.io/advisories/ghsa-6c24-hv2c-xgp4/>*

**Any authenticated user can overwrite the platform-wide metrics configuration**

| | |
|:--|:--|
| Advisory | [GHSA-6c24-hv2c-xgp4](https://github.com/gpustack/gpustack/security/advisories/GHSA-6c24-hv2c-xgp4) |
| CVE | not assigned |
| Severity | Medium (5.4) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L` |
| CWE | CWE-862 (Missing Authorization) |
| Published | 2026-11-11 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `gpustack` | pip | >= 2.0.0, < 2.3.1 | n/a |

## Details

## Summary

A missing authorization check in `POST /v2/metrics/config` allows any authenticated user to overwrite GPUStack's platform-wide runtime metrics configuration.

The endpoint requires authentication but does not require platform administrator privileges. It persists caller-supplied configuration to the shared configuration file used by workers for runtime metrics collection and normalization.

## Affected configurations

Exploitation requires a valid authenticated account with access to the management API. No organization membership, organization role, or platform administrator privileges are required.

Workers that fetch the shared configuration can be affected when they refresh their cached configuration.

## Impact

An attacker can modify metric mappings or remove runtime mappings, causing workers to omit or incorrectly normalize inference runtime metrics across the deployment.

This can reduce monitoring visibility and affect dashboards, alerts, or automation that depend on those metrics. The configuration change persists until a trusted configuration is restored.

The identified impact concerns metrics integrity and availability. Direct disclosure of confidential data has not been identified.

## Affected versions

GPUStack versions >= 2.0.0 and < 2.3.1.

## Patches

GPUStack 2.3.1 requires platform administrator privileges to update the shared runtime metrics configuration.

Authenticated read access remains available so workers and other authorized clients can retrieve the configuration.

Upgrading prevents unauthorized updates but does not automatically restore configuration that was modified before the upgrade. Administrators should review the current configuration and restore a trusted version if necessary.

## Workarounds

Until upgrading, block `POST /v2/metrics/config` at a trusted reverse proxy, or restrict it to trusted platform administrators.

Keep authenticated read access available for workers. If the configuration has already been modified, restore a trusted configuration after restricting write access.
