# Security Policy

We take the security of `wist-agentd` seriously. Because the agent runs with
host-level privileges and handles security telemetry, we ask that you report
potential vulnerabilities privately and give us a chance to fix them before
public disclosure.

## Supported versions

`wist-agentd` is currently pre-1.0 and is developed in public alpha releases.
Security fixes are provided for the latest release line only.

| Version | Supported |
| --- | --- |
| 0.74.x-alpha (latest) | Yes |
| Earlier versions | No |

When a release becomes unsupported, upgrade to the latest release before
requesting a security fix. If you are unsure whether a version is still
supported, report the issue privately and we will tell you.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a suspected
vulnerability.**

Use GitHub's private vulnerability reporting:

1. Open the repository's
   [Security Advisories](https://github.com/dayu-sec/wist-agentd/security/advisories/new)
   page.
2. Choose **Report a vulnerability** and submit the details privately.

If you cannot use GitHub, e-mail the maintainer at
[zuowenjian@dy-sec.com](mailto:zuowenjian@dy-sec.com) with `wist-agentd security`
in the subject line. Prefer the GitHub form when possible.

Please include, as far as you can:

- `wist-agentd` version, operating system, architecture, and installation method
  (release archive, MSI, built from source, or deployed by a control plane);
- a description of the vulnerability and its security impact;
- reproducible steps or a minimal proof of concept;
- relevant configuration, logs, or stack traces with secrets removed;
- whether the issue is already public, and any related upstream advisory.

Do not include live credentials, private keys, customer data, or other
sensitive information. If a report requires a secret to demonstrate the issue,
use a test value and describe the real condition instead.

## What to expect

- We aim to acknowledge a report within **5 business days**.
- We aim to provide an initial assessment within **10 business days** and will
  ask for clarification if needed.
- We will investigate, prepare a fix, and coordinate disclosure with you. Our
  default coordinated-disclosure window is **90 days** from the initial report,
  unless a shorter or longer window is mutually agreed.
- We will credit reporters in the advisory or release notes if they wish.

These are best-effort targets for a community-maintained project, not a
contractual service-level agreement.

## Scope

This policy covers the source code in this repository and official release
artifacts produced by this repository's workflows, including the bundled
`wist-exec` and `wist-upgrader` binaries.

Vulnerabilities in third-party dependencies should be reported to the upstream
project. If the issue affects `wist-agentd`'s use of a dependency, report it to
us as well and we will coordinate with upstream.

Examples of issues in scope include authentication or authorization weaknesses,
credential exposure, signature or integrity-check bypasses, unsafe file or
process handling, command injection, privilege escalation, and unexpected
collection or disclosure of sensitive host data.

The following are generally out of scope for this repository: social
engineering, spam, denial-of-service against a service you do not own, and
issues that exist only in the configuration of a third-party control plane.

## Good-faith research

We welcome good-faith security research and ask that you follow this policy.
Test only systems you own or have explicit permission to test, avoid privacy
violations, disruption of production systems, and destruction of data, and stop
immediately if you encounter data that does not belong to you. We will make a
good-faith effort to work with you on validation and coordinated disclosure.
Nothing in this policy modifies applicable law, contractual obligations, or
the rights of the project maintainers or third parties.
