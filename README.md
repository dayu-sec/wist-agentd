# wist-agentd

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/dayu-sec/wist-agentd/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/dayu-sec/wist-agentd/actions/workflows/build-and-test.yml)
[![codecov](https://codecov.io/gh/dayu-sec/wist-agentd/branch/main/graph/badge.svg)](https://codecov.io/gh/dayu-sec/wist-agentd)
[![dependency status](https://deps.rs/repo/github/dayu-sec/wist-agentd/status.svg)](https://deps.rs/repo/github/dayu-sec/wist-agentd)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`wist-agentd` is the long-running host agent of the **wist** project. It discovers local
resources, collects operational and security evidence, runs bounded read-only
investigations, and reports status and results upstream.

It is intentionally split into a **controller** and an **executor**:

- `wist-agentd` validates, queues, and supervises work.
- `wist-exec` executes the plan in a separate, tightly controlled process.

The daemon and executor are built from the same crate, so they always ship and version
together. The agent does not expose an inbound network listener; control-plane and
data-plane communication is outbound and can use TLS/mTLS.

> The project is under active development (pre-1.0). Interfaces and configuration may
> change between minor releases; see [CHANGELOG.md](CHANGELOG.md) for the exact changes.

## Highlights

- **Controller/executor separation** — local queue, concurrency limits, timeouts,
  cancellation, force-kill, quarantine, and crash recovery.
- **Cross-platform discovery** — host, network, endpoint, process, and container probes.
- **Log and metric collection** — file tailing with checkpoints, spooling/backpressure,
  and host/process metrics.
- **One-shot investigations** — read-only, bounded investigation topics for common
  operational and security questions.
- **Self-diagnosis** — `diagnose` checks configuration, identity, service, connectivity,
  and uplink status, with actionable hints and a non-zero exit code on `FAIL`.
- **Credential management** — one-time enrollment and client credential rotation.
- **Managed and standalone modes** — managed hosts connect to a control plane;
  standalone hosts can run local discovery and execution without uplink.
- **Observability** — structured health/status snapshots and an explicit local state model.

## Architecture

```mermaid
flowchart LR
    CP[Control plane<br/>wist-gateway] -->|desired state and actions| AG[wist-agentd]
    AG -->|local file protocol| EX[wist-exec]
    AG --> DISC[Discovery / logs / metrics]
    AG -->|health, records, metrics| DP[Data plane]
```

The daemon and executor communicate through a local, file-based protocol: the daemon
prepares a work directory (`plan.json` / `runtime.json`), starts `wist-exec`, and reads
the status and result files back. See
[agentd-exec-protocol.md](docs/design/agentd-exec-protocol.md).

## Supported platforms

| Platform | Notes |
| --- | --- |
| Linux | systemd/upstart service support; release artifacts use static musl builds; optional eBPF flow collection builds with clang 18. |
| macOS | launchd service support; investigation support includes disk, load, exposure, and telemetry health. |
| Windows | Windows 10 1809+ / Windows Server 2019+; Service Control Manager, zip/MSI deployment, Win32 discovery, event logs, and Windows investigations. |

## Investigations

`wist-agentd investigate <topic>` performs a bounded, read-only host investigation. It
works without the daemon running and tolerates missing or unreadable data by reporting
explicit unknown/reason states instead of guessing.

| Topic | Linux | macOS | Windows | What it answers |
| --- | :---: | :---: | :---: | --- |
| `disk` | ✅ | ✅ | ✅ | Which files, directories, and filesystems are consuming space? |
| `load` | ✅ | ✅ | ✅ | Which processes and services are consuming CPU, memory, or I/O? |
| `accounts` | ✅ | — | ✅ | Which accounts can log in or escalate privileges? |
| `persistence` | ✅ | — | ✅ | What starts automatically after reboot? |
| `exposure` | ✅ | ✅ | ✅ | What is listening, where is it bound, and what is exposed? |
| `logins` | ✅ | — | ✅ | Successful/failed logins, last logon, and active sessions. |
| `telemetry-health` | ✅ | ✅ | ✅ | Is collection alive, backlogged, or silent? |
| `weak-passwords` | ✅ (root) | — | — | Do local password hashes match a weak-password dictionary? |

See [agentd-investigation.md](docs/design/agentd-investigation.md) for topic details,
evidence schemas, and security boundaries.

## Quick start

Requirements:

- Rust **1.85+** (edition 2024)
- A supported Linux, macOS, or Windows host
- On Linux, clang 18 is needed only for the optional eBPF flow collector

Build and run a local instance:

```bash
cargo build
./target/debug/wist-agentd init-config --config-dir ./wist-agentd
./target/debug/wist-agentd --config-dir ./wist-agentd
```

`cargo build` also builds the `wist-exec` sibling binary required by the daemon.

## Installation

Pre-built release archives, including Windows packages, are published on
[GitHub Releases](https://github.com/dayu-sec/wist-agentd/releases).

- **Linux** — install the static musl archive and let the OS service manager run it.
- **macOS** — install the archive and use the generated launchd definition.
- **Windows** — use the release zip, or the MSI package for managed deployment.

For service installation, enrollment, upgrades, and troubleshooting, see the
[installation and operations manual](docs/usage/agentd-install-and-usage.md) and the
[Windows deployment guide](docs/usage/windows-deployment-guide.md).

## Command-line overview

Run `wist-agentd help` for the authoritative command and option list.

| Command | Purpose |
| --- | --- |
| `wist-agentd [--config-dir <path>]` | Run the daemon in the foreground. |
| `wist-agentd init-config [--stdout]` | Create a default `agentd.toml`. |
| `wist-agentd service <print\|install\|uninstall\|status>` | Manage the OS service definition. |
| `wist-agentd enroll` | Enroll with a one-time token; tokens are not persisted. |
| `wist-agentd diagnose` | Run read-only configuration/connectivity/uplink checks. |
| `wist-agentd investigate <topic>` | Run a bounded, read-only investigation. |
| `wist-agentd refresh` / `refresh-facts` | Force a discovery or desired-state refresh. |
| `wist-agentd metrics-labels <show\|refresh\|clear-cache>` | Inspect or refresh selection labels. |
| `wist-agentd probe <pg\|mysql\|doris\|kafka>` | Run one collection round and write a JSON report. |

## Configuration

Configuration lives in `agentd.toml` under the config directory. The main sections are:

- `[agent]` — instance name and identity.
- `[control_plane]` — gateway endpoint and TLS mode.
- `[telemetry.logs]` — buffer, spool, and output sink.
- `[paths]` — root, run, state, and log directories.

Defaults follow the config location: `/etc/wist-agentd` is treated as a system install,
while a local config directory keeps config, data, and logs together. See
[agent-config-schema.md](docs/design/agent-config-schema.md) and the
[examples directory](examples).

## Documentation

Detailed design and operations documentation is currently maintained in Chinese; English
documentation contributions are welcome.

- [docs/README.md](docs/README.md) — documentation index and conventions
- [docs/usage/README.md](docs/usage/README.md) — usage and troubleshooting playbook
- [docs/usage/agentd-install-and-usage.md](docs/usage/agentd-install-and-usage.md) — install, configure, run, upgrade
- [docs/usage/windows-deployment-guide.md](docs/usage/windows-deployment-guide.md) — Windows deployment
- [docs/design/agentd-architecture.md](docs/design/agentd-architecture.md) — module boundaries and state model
- [docs/design/agentd-investigation.md](docs/design/agentd-investigation.md) — investigation topics and evidence model
- [docs/design/agentd-exec-protocol.md](docs/design/agentd-exec-protocol.md) — `wist-exec` local protocol
- [CHANGELOG.md](CHANGELOG.md) — release history

## Repository layout

```text
src/
  bin/                 # bundled executor and upgrader binaries
  config/              # configuration loading
  control/             # daemon entry, enrollment, and control commands
  discovery/           # host/network/endpoint/process/container probes
  exec/                # execution controller and process supervision
  investigate*         # one-shot investigations
  reporting/           # result aggregation and reporting
  runtime/             # daemon loop, scheduler, and self-observability
  service/             # OS service definitions and lifecycle
  state_store/         # queue, running, history, and checkpoints
  telemetry/           # logs, metrics, and flow collection
examples/              # example agentd.toml files
docs/design/           # design documentation
docs/usage/            # installation, usage, and troubleshooting
```

## Contributing

Contributions are welcome — bug reports, documentation improvements, and code changes.
See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and review guidelines, and
follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please report vulnerabilities privately instead of opening a public issue. See
[SECURITY.md](SECURITY.md) for supported versions, reporting channels, and coordinated
disclosure.

## Support

Start with the [documentation](docs/README.md), then open an issue using the provided
templates. See [SUPPORT.md](SUPPORT.md) for support channels.

## License

Licensed under [Apache-2.0](LICENSE). Documentation and examples are provided under the
same license unless otherwise noted. Third-party dependencies remain under their
respective licenses; dependency versions are pinned in `Cargo.lock`, and a project-level
attribution notice is in [NOTICE](NOTICE).
