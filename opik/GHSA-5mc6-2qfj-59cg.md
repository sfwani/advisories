# GHSA-5mc6-2qfj-59cg

*Canonical version: <https://sfwani.github.io/advisories/ghsa-5mc6-2qfj-59cg/>*

**Opik SDKs render Jinja2/Nunjucks prompt templates without a sandbox, allowing code execution**

| | |
|:--|:--|
| Advisory | [GHSA-5mc6-2qfj-59cg](https://github.com/comet-ml/opik/security/advisories/GHSA-5mc6-2qfj-59cg) |
| CVE | not assigned |
| Severity | High (8.8) |
| CVSS vector | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
| CWE | CWE-94 (Improper Control of Generation of Code), CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine) |
| Published | 2026-11-05 |

### Affected versions

| Package | Ecosystem | Vulnerable | Fixed in |
|:--|:--|:--|:--|
| `opik` | pip | < 2.2.123 | n/a |
| `opik` | npm | < 2.2.123 | n/a |

## Details

#### Summary
Before 2.2.123, the Opik Python and TypeScript SDKs rendered prompts of type `jinja2` with an unsandboxed template engine (Jinja2 in Python, Nunjucks in TypeScript). A template containing crafted template expressions could execute arbitrary code in the process that formats the prompt.

#### Impact
An application is affected if it formats a `jinja2` prompt whose template text can be written by someone the application does not fully trust. One example is a prompt fetched from a shared Opik workspace fetched from a shared Opik workspace (`get_prompt()` in Python, `getPrompt()` in TypeScript) and then rendered with `format()`. The code runs with the privileges of the application process, including its environment variables, credentials and network access. On self-hosted Opik deployments running without authentication, anyone who can reach the Opik API can create or edit prompts.

Prompts of the default `mustache` type are not affected.

#### Patches
Fixed in `opik` 2.2.123 (PyPI and npm). The Python SDK now renders Jinja2 templates in Jinja2's `SandboxedEnvironment`, and the TypeScript SDK renders with a restricted Nunjucks environment. Upgrade to 2.2.123 or later.

#### Workarounds
If you cannot upgrade:
- Do not format `jinja2` prompts whose template text comes from sources you do not control.
- Use `mustache` prompts instead.
- Restrict who can create or edit prompts in your workspace.

#### Credits
Reported by `sfwani`.
