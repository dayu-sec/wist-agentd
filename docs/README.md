# wist-agentd documentation

This directory contains the design and operations documentation for
`wist-agentd`. The repository [README](../README.md) is the quick-start entry
point; most detailed documents are currently written in Chinese.

## Start here

- [Usage and troubleshooting playbook](usage/README.md) — common operational
  tasks and failure handling.
- [Installation and operations manual](usage/agentd-install-and-usage.md) —
  install, configure, run, upgrade, and troubleshoot the daemon.
- [Windows deployment guide](usage/windows-deployment-guide.md) — MSI, zip,
  Intune, SCCM, GPO, and control-plane deployment.
- [Design document index](design/README.md) — architecture, state, protocols,
  configuration, collection, and platform design notes.
- [One-shot investigation design](design/agentd-investigation.md) — the
  `investigate` command, its evidence model, scan bounds, and wire contract.
- [Configuration schema](design/agent-config-schema.md) — `agentd.toml`
  reference.

## Project policies

- [Contributing](../CONTRIBUTING.md)
- [Code of Conduct](../CODE_OF_CONDUCT.md)
- [Security policy](../SECURITY.md)
- [Support](../SUPPORT.md)
- [License](../LICENSE) — Apache License 2.0

## Documentation conventions

- Design documents belong under `docs/design/`; operator-facing documents
  belong under `docs/usage/`. Keep the index in
  [`docs/design/README.md`](design/README.md) up to date when adding a design
  document.
- Use relative links for files in this repository and absolute GitHub links for
  other repositories in the organization.
- Do not include credentials, tokens, customer data, private hostnames, or
  production IP addresses in examples, logs, or screenshots. Use documentation
  address ranges such as `192.0.2.0/24`, `198.51.100.0/24`, and
  `203.0.113.0/24`, or clearly synthetic names.
- Update the README, CLI help, configuration reference, and changelog when a
  change affects user-visible behavior.

## License

Documentation, examples, and code in this repository are licensed under the
[Apache License 2.0](../LICENSE) unless otherwise noted. Third-party components
remain under their respective licenses; see [NOTICE](../NOTICE).
