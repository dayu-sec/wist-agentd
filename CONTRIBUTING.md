# Contributing to wist-agentd

Thank you for taking the time to contribute. This document explains how to
report problems, propose changes, set up a development environment, and submit
work to the project.

By participating in this project you agree to follow our
[Code of Conduct](CODE_OF_CONDUCT.md). Contributions are accepted under the
[Apache License 2.0](LICENSE); no separate contributor license agreement is
required.

## Ways to contribute

- **Report a bug** using the
  [bug report template](https://github.com/dayu-sec/wist-agentd/issues/new?template=bug_report.yml).
- **Request a feature or propose a design change** using the
  [feature request template](https://github.com/dayu-sec/wist-agentd/issues/new?template=feature_request.yml).
- **Improve documentation** under [`docs/`](docs/README.md) or in the README.
- **Contribute code or tests** by opening a pull request.

For security vulnerabilities, do **not** open a public issue. Follow
[SECURITY.md](SECURITY.md) instead.

## Before you start

1. Search the existing issues and documentation to avoid duplicate work.
2. For a large change, open an issue first and describe the problem, the
   proposed approach, and any cross-repository impact. This avoids designing a
   solution twice.
3. Keep a pull request focused on one logical change. Smaller changes are
   easier to review and safer to release.
4. If a change touches a shared wire contract, the corresponding changes may
   need to be coordinated with the sibling `wist-contracts`, `wist-api`,
   `wist-gateway`, or `wist-knowledge` repositories. Mention this in the issue
   or pull request.

## Development environment

### Prerequisites

- **Rust 1.85 or newer** (the crate uses Rust edition 2024). CI builds with
  stable Rust.
- **Linux:** `clang` 18 is used to compile the eBPF flow collector. The pinned
  compiler is recorded in [`dev/ci/flow-clang.txt`](dev/ci/flow-clang.txt). A
  normal development build succeeds without clang, but the flow collector is
  then reported as unsupported. CI and release builds require it.
- **Windows:** a working MSVC toolchain (Visual Studio Build Tools with the
  Desktop development with C++ workload). Run the commands below from Git Bash
  or a developer shell.
- **macOS:** Xcode Command Line Tools.

### Build and test

```bash
git clone https://github.com/dayu-sec/wist-agentd.git
cd wist-agentd

cargo fmt --check
cargo build --release --all
cargo test --release --all
```

To reproduce the Linux CI configuration, including the eBPF flow collector:

```bash
export CLANG="$(cat dev/ci/flow-clang.txt)"
export WIST_REQUIRE_FLOW_BPF=1
cargo build --release --all
cargo test --release --all
```

Some end-to-end checks need root, a disposable VM, or host-level networking.
The scripts under [`dev/`](dev) document their own prerequisites. Do not run
destructive verification scripts on a production machine.

Windows packaging and installer changes also require WiX Toolset v4. Follow
[the Windows deployment guide](docs/usage/windows-deployment-guide.md) and
[the Windows release checklist](docs/usage/windows-release-checklist.md).

## Coding guidelines

- Run `cargo fmt --check` before submitting. Follow the style of the
  surrounding code and prefer clear, small functions.
- Add or update tests for behavior changes. A bug fix should include a test
  that fails before the fix, where practical.
- Do not add secrets, customer data, internal hostnames, private IP addresses,
  or credentials to source, tests, logs, screenshots, or documentation.
- Treat platform limitations explicitly. If an operation is not supported on a
  platform, return the documented "unsupported" state rather than pretending
  it succeeded.
- Avoid adding new dependencies unless they are necessary. New dependencies
  must be compatible with the project's Apache-2.0 license and should be
  justified in the pull request.
- Keep comments and documentation accurate when behavior, configuration, CLI
  flags, or wire formats change.

## Documentation

Documentation lives next to the code it describes:

- [`docs/design/`](docs/design/README.md) — architecture, protocols, data
  formats, and design decisions.
- [`docs/usage/`](docs/usage/README.md) — installation, operation, and
  troubleshooting.

Most detailed documentation is currently written in Chinese. English
documentation and translations are welcome; keep terminology consistent with
existing documents. Use relative links for files in this repository and
absolute GitHub links for other repositories in the organization.

## Commit and pull request guidelines

- Use a descriptive branch and commit message. The history follows a
  conventional-commit style such as `fix(windows): ...`, `feat(telemetry): ...`,
  or `docs: ...`.
- Describe what changed, why it changed, and how it was tested. Link the
  related issue when one exists.
- Update `CHANGELOG.md` for user-visible changes, following the existing
  changelog style.
- Update the README, configuration reference, or design documents when a
  change affects the documented behavior.
- Make sure CI passes. Maintainers may ask for changes before merging and may
  squash commits to keep the history readable.
- Mention any intentional breaking change, migration step, or cross-repository
  dependency in the pull request description.

The [pull request template](.github/PULL_REQUEST_TEMPLATE.md) lists the
information reviewers need.

## Review and release

Maintainers review contributions for correctness, security, portability, tests,
and documentation. Acceptance is at the maintainers' discretion. Changes are
released from the project's release workflow and are recorded in
`CHANGELOG.md`.

## Getting help

See [SUPPORT.md](SUPPORT.md) for documentation links and the right place to ask
questions.
