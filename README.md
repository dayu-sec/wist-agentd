# wist-agentd

**English** | [中文](#中文)

Edge daemon (controller) for the **wist** agent runtime.

[![CI](https://github.com/dayu-sec/wist-agentd/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/dayu-sec/wist-agentd/actions/workflows/build-and-test.yml)
[![codecov](https://codecov.io/gh/dayu-sec/wist-agentd/branch/main/graph/badge.svg)](https://codecov.io/gh/dayu-sec/wist-agentd)
[![dependency status](https://deps.rs/repo/github/dayu-sec/wist-agentd/status.svg)](https://deps.rs/repo/github/dayu-sec/wist-agentd)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`wist-agentd` is a long-running agent that runs on each managed host. It is the **controller**,
not the executor: it receives `ActionPlan`s from a control plane, validates and queues them
locally, then spawns and supervises the bundled [`wist-exec`](src/bin/wist-exec) binary to
actually run each plan. Alongside that, it discovers local resources, tails log files, samples
host/process metrics, and reports status, health, and execution results back upstream.

This is an open-source project licensed under [Apache-2.0](LICENSE). Detailed
design and operations documentation is maintained in Chinese under
[`docs/`](docs/README.md); contributions that improve English documentation
are welcome.

**Quick links:** [Documentation](docs/README.md) ·
[Installation](#installation) · [Usage](#quick-start) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Support](SUPPORT.md) · [License](LICENSE)

## 中文

`wist-agentd` 是运行在每台被管主机上的常驻 Agent 守护进程，定位是**控制器**而非执行器：它从控制面接收 `ActionPlan`，在本地校验并排队，然后拉起并监督内置的 [`wist-exec`](src/bin/wist-exec) 二进制去真正执行每个计划。同时，它还会发现本地资源、tail 日志文件、采集主机/进程指标，并把状态、健康度与执行结果上报给上游。

> 英文说明见上。详细设计与运维文档以中文为主，入口见
> [`docs/README.md`](docs/README.md)。

### 功能

- **ActionPlan 执行控制** — 本地队列、并发上限、超时 / 取消 / 强杀、失败执行隔离、崩溃恢复。
- **内置执行器** — `wist-exec` 与守护进程同 crate 构建，二者始终一起发布、一起版本化。
- **本地资源发现** — 主机、网络、端点、进程、容器探针。
- **日志采集** — 文件 tail + checkpoint 持久化、spool、背压。
- **指标采样** — 主机与进程运行时指标。
- **注册（Enrollment）** — 向控制面注册并轮换凭据。
- **上报与自观测** — 聚合执行结果，输出健康/状态快照。
- **运行模式** — `standalone`（无控制面：不采集、不缓冲、不上送，只保留本地执行与状态机）与 `managed`。

### 组件关系

| 组件            | 职责                                             |
| --------------- | ------------------------------------------------ |
| `wist-agentd`   | 边缘控制器（本 crate 的守护进程二进制）。           |
| `wist-exec`     | 执行器子进程（内置 `[[bin]]`）。                  |

守护进程与执行器通过本地文件协议通信：守护进程准备好工作目录（`plan.json` / `runtime.json`），拉起 `wist-exec`，再读回状态与结果文件。详见 [`docs/design/agentd-exec-protocol.md`](docs/design/agentd-exec-protocol.md)。

### 运行模式

`agentd` 自身**只前台运行**，常驻/自启/崩溃拉起交给 OS 服务管理器。**[安装与使用手册](docs/usage/agentd-install-and-usage.md)**
按安装方式组织：**方式一 开发环境安装**（本地构建、前台运行免 sudo、数据日志就地）、**方式二 通过 Wist-Gateway 安装**
（控制面下发，`install.sh` 已可用）；配置/运行方式/命令参考/升级/验收/排障两者通用。出问题先翻
**[使用帮助（常见问题处理）](docs/usage/README.md)**；设计取舍见
[后台长期运行方案](docs/design/agentd-service-deployment.md)。

```bash
# 长期后台运行（Linux systemd / upstart、macOS launchd 需 sudo；Windows 用管理员 PowerShell）
# 注册 token 一次性传入、不落盘（先注册再装服务，注册失败不会留下半成品服务）
sudo wist-agentd service install --enrollment-token <token>

# 已经装好但还没注册，可以单独补注册：
sudo wist-agentd enroll --token <token>          # 或 echo <token> | sudo wist-agentd enroll --token-stdin

# 只看不装：把 unit / plist 渲染到 stdout
wist-agentd service print

# 自检：定义 / 二进制 / 配置 / 单实例锁 / 数据与日志落点
wist-agentd service status

# 一屏诊断「这台机器现在有什么问题」（配置/身份/服务/连通/上送）；退出码非零 = 有 FAIL
sudo wist-agentd diagnose

# 一次性调查「磁盘满了是哪几大文件」（只读、有界）；退出码非零 = 有 FAIL
wist-agentd investigate disk
wist-agentd investigate disk --path /var --top 20 --json

# 一次性调查「负载高了是谁在吃 CPU / 内存 / IO」
wist-agentd investigate load
wist-agentd investigate load --top 20 --json
```

开发机联调：[`dev/start.sh`](dev/start.sh)（`&` + `disown`，非生产）。

### 自我诊断（`diagnose`）

出问题先跑 `diagnose`：它**只读**地按「配置 → 身份 → 安装/服务 → 控制面连通 → 数据面（上送）→ 本地工作」
各探一遍，每项给 `[OK]` / `[WARN]` / `[FAIL]` 与**下一步怎么做**，最后一句总判定。
**退出码非零 = 有 FAIL**，脚本与 AI 可直接拿它当门禁。

```bash
sudo wist-agentd diagnose          # 默认人读文本（读 /etc/wist-agentd/* 与 /var/log 需要 root）
wist-agentd diagnose --json        # 机器可读：checks[].id/status/hint + summary.ok/warn/fail
wist-agentd diagnose --offline     # 跳过网络探测（控制面/数据面是否可达**未验证**）
```

它**复用守护进程同款判定**（生效上送目标、控制面探测），所以「`diagnose` 说通」与「守护进程能通」是同一套规则，
不会工具说一套、进程做一套；它**不发心跳、不改配置**。

TTY 下 `[OK]/[WARN]/[FAIL]` 带颜色（绿/黄/红），一眼扫到 FAIL；重定向与 `--json` **恒为纯文本**，
`NO_COLOR` 可关色、`CLICOLOR_FORCE=1` 可强制开。

常见问题的三步定位：

1. 看**第一条 FAIL**（`结论` 行点了它的名字）；
2. 读该项的 `→` 提示（按断点分层：DNS → TCP → TLS（证书主机名/信任）→ HTTP/鉴权，断在哪层就说哪层）；
3. 最常见的命中点：`config.control_plane` 会打出**推导出的 `host:port`** —— endpoint 不写端口时实际连 **443**，
   而网关可能发布在别的端口（如 3000），`network.tcp` 会因此 FAIL 并直接指出这个原因；
   `network.tls_cert` 则把**网关叶证书的 SAN 与 endpoint 主机名**对一遍，证书签给了别的主机名时
   直接 FAIL（换域名、共享 `identity/` 被另一条部署路径重签、反代 SNI 不对都会命中）。

### 一次性调查（`investigate`）

`diagnose` 回答「**它自己**为什么不对」，`investigate` 回答「**这台机器**现在怎么了」：
一次性、按题目、给**证据表**（路径/进程 + 数值 + 占比），而不是红绿检查。

**`disk`（磁盘满）**：

```bash
wist-agentd investigate disk                          # 查最紧张的那个文件系统的挂载点
wist-agentd investigate disk --path /var --top 20     # 查 /var，列前 20
wist-agentd investigate disk --min-size 8MiB --json   # 只要 ≥8MiB 的，机器可读输出
```

它给七节：文件系统占用（含 **inode**）→ 递归累计最大的目录 + 热点下钻链 → 一级目录合计 →
最大的文件 → **agent 自己占多少** → `df` 与扫描的差量 → 扫描完成度。
预算按**一级目录轮流**分配（一个巨型目录不会把同级目录饿死）；没扫完/读不了/深度到顶的目录
会被**点名**并给出重扫命令。

**`load`（负载过高）**：

```bash
wist-agentd investigate load                          # 负载高了，是谁在吃 CPU / 内存 / IO
wist-agentd investigate load --top 20 --json           # 列前 20 个进程，机器可读输出
```

同样八节：负载与**每核负载** + 运行队列 → CPU 总体与每核（Linux 还给 user/system/iowait 去向）→
**按服务聚合**（多 worker 服务只有加总才看得见）→ 最吃 CPU 的进程 → 内存与 swap →
**iowait / PSI / 不可中断睡眠（D 状态）** → agent 自己占多少 → 采样窗口与平台能力。
判据是「每核负载」而不是负载绝对值（`load 8` 在 32 核上很健康）；Linux 上服务归属取 cgroup
（systemd unit / docker / k8s pod）且 CPU 用 `cpu.stat` 累计差值（包含窗口内起落的进程），
其它平台按可执行名聚合（报告会说明这是下界）。
报告**不放进程 argv**（常有密码/令牌），只给 pid + 进程名，要看自己 `ps`。

**安全向题目（Linux 与 Windows；`exposure` 也支持 macOS）**：

```bash
wist-agentd investigate accounts        # 谁能在本机登录、谁能提权（uid 0 别名 / 空口令 / sudo NOPASSWD / authorized_keys / sshd）
wist-agentd investigate accounts --json # 机器可读（含 coverage：读到 / 被拒 / 跳过）
wist-agentd investigate persistence     # 重启后还有什么会自己跑（systemd enable / cron / shell rc / ld.so.preload / profile.d）
wist-agentd investigate exposure        # 谁在听、绑在哪（0.0.0.0 / 某个地址 / 只看本机）
wist-agentd investigate logins          # 登录历史：成功/失败登录、最后登录、当前会话（wtmp/btmp/lastlog/utmp）
wist-agentd investigate logins --source 203.0.113.0/24 --since 1800000000 --limit 20
```

`exposure` 只出证据、不做安全判定（报告里 `judged=false`）——
绑定 `0.0.0.0` 是不是问题，取决于拓扑与漏洞，主机自己答不了。
读不到的节会是 `[UNKNOWN]` 而不是 `[OK]`：缺权限不等于没问题。

**遥测健康（两平台）**：

```bash
wist-agentd investigate telemetry-health # 我们瞎了多久：源还活着吗、积压送得出去吗
```

它回答的不是“机器有什么”，而是“**我们的眼睛还在不在**”：每个配置输入的最近提交时间、
spool 积压、输出闸门与全局 seq 高水位。静默 ≥15 分钟 WARN、≥24 小时 FAIL；
没有 checkpoint / 读不到状态是 `[UNKNOWN]`（不等于正常）。只读 agentd 自己的状态，不读日志正文。

七道题（`disk` / `load` / `accounts` / `persistence` / `exposure` / `telemetry-health` / `logins`）都**只读**、
不需要守护进程在跑、读不到配置也能用。详见
[`docs/design/agentd-investigation.md`](docs/design/agentd-investigation.md)。
平台支持：`disk` / `load` / `telemetry-health` 支持 Linux 与 macOS；
`accounts` / `persistence` / `logins` 支持 Linux 与 Windows；
`exposure` 支持 Linux、Windows 与 macOS（macOS 走 libproc 逐进程读监听 socket）。

Linux 上的真机验收（root + non-root 两轮，含“假阴性防线”与脱敏）：

```bash
sudo dev/verify-investigate-security.sh --bin ./target/debug/wist-agentd
```

在 macOS 上可以用 OrbStack 的 Docker 直接跑，不需要单独开 Linux 机器：

```bash
docker run --rm -v "$PWD":/w -w /w -e CARGO_TARGET_DIR=/tmp/t rust:1-bookworm bash -c '
  apt-get update -qq && apt-get install -y -qq jq netcat-openbsd >/dev/null &&
  cargo build --bin wist-agentd &&
  WIST_VERIFY_BIN=/tmp/t/debug/wist-agentd bash dev/verify-investigate-security.sh'
```

同一份实现也能由网关以**一次性命令**触发（`kind = investigate`，`params` 见设计文档）：
执行完 ack 回结论摘要，**完整报告走数据面**（` IVSREP: ` 帧，带 `command_id`），
本机另留一份 `state/investigations/<topic>.json`。

### 快速开始

```bash
cargo run -- init-config --config-dir ./wist-agentd
cargo run -- --config-dir ./wist-agentd
```

或使用编译出的二进制并指定配置目录：

```bash
wist-agentd --config-dir /etc/wist-agentd
```

### 配置

由配置目录下的 `agentd.toml` 驱动，主要段：`[agent]`（实例名/身份）、`[control_plane]`（网关端点与 TLS 模式；注册 token 经命令行一次性传入、不写入配置）、`[telemetry.logs]`（缓冲、spool 与输出；采集内容由控制面下发）、`[paths]`（root / run / state / log 目录）。

`[paths]` 不用手写：配置位于 `/etc/wist-agentd`（系统级部署）时 `/etc` 只放配置，数据（`run/state/spool`
与采集输出 `data/`）自动落到 `/var/lib/wist-agentd`、日志落到 `/var/log/wist-agentd`；开发机或自定义配置目录
安装则配置/数据/日志全部就地放在配置目录下。显式声明的键优先。

## Features

- **ActionPlan execution control** — local queue, concurrency limits, timeout / cancel /
  force-kill, quarantine of failed executions, and crash recovery.
- **Bundled executor** — `wist-exec` is built from the same crate, so the daemon and its
  executor always ship and version together.
- **Local resource discovery** — host, network, endpoint, process, and container probes.
- **Log collection** — file tailing with checkpoint persistence, spooling, and backpressure.
- **Metrics sampling** — host and process runtime metrics.
- **Enrollment** — registers with the control plane and rotates credentials.
- **Reporting & self-observability** — aggregates execution results and emits health/state
  snapshots.
- **Run modes** — `standalone` (no control plane: no collection, buffering, or uplink; local execution and state machine only) and `managed`.
- **Self-diagnosis** — `wist-agentd diagnose` probes config / identity / service /
  connectivity / uplink, prints per-check hints, and exits nonzero when anything FAILs.
- **One-shot investigation** — `wist-agentd investigate disk` answers “disk is full — which
  files are big, and how big”: filesystem usage incl. **inodes**, top-level directories, the
  biggest files, the agent's own footprint, and how complete the scan was. Read-only, bounded
  (entries / seconds / depth), and also available as a gateway one-shot command (`kind =
  investigate`) whose full report comes back over the data plane as an `IVSREP:` frame
  (correlated by `command_id`); the daemon also keeps a copy under `state/investigations/`.

## How the pieces fit

| Component     | Role                                          |
| ------------- | --------------------------------------------- |
| `wist-agentd` | Edge controller (this crate's daemon binary). |
| `wist-exec`   | Executor child process (bundled `[[bin]]`).   |

The daemon and executor speak a local, file-based protocol: the daemon prepares a work
directory (`plan.json` / `runtime.json`), spawns `wist-exec`, and reads back the status and
result files. See [`docs/design/agentd-exec-protocol.md`](docs/design/agentd-exec-protocol.md) for details.

## Requirements

- Rust **1.85+** (edition 2024)
- Linux, macOS, or Windows 10 1809+ / Windows Server 2019+
- Linux release builds use clang 18 to compile the eBPF flow collector (pinned in
  [`dev/ci/flow-clang.txt`](dev/ci/flow-clang.txt)); without clang, development
  builds still work but report the flow collector as unsupported

CI covers Linux, macOS, and Windows. Release artifacts are produced for
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
`aarch64-apple-darwin`, and `x86_64-pc-windows-msvc`.

## Installation

Pre-built release archives, including a Windows zip package, are attached to
[GitHub Releases](https://github.com/dayu-sec/wist-agentd/releases). Choose the
artifact for your platform and, where a checksum or asset digest is published,
verify it before installing.

- **Linux** — use the static musl archive; it is suitable for older glibc hosts
  (including CentOS 6 / RHEL 6). Install and manage the daemon with the OS
  service manager. See the
  [installation and operations manual](docs/usage/agentd-install-and-usage.md).
- **macOS** — use the `aarch64-apple-darwin` archive and the launchd service
  definition generated by `wist-agentd service print`.
- **Windows** — use the release zip for a manual install, or build the MSI with
  [`dev/package-agentd-windows.ps1`](dev/package-agentd-windows.ps1) (requires
  WiX Toolset v4) for managed deployment. See the
  [Windows deployment guide](docs/usage/windows-deployment-guide.md).

To build from source instead, see [Building](#building).

## Building

```bash
cargo build --release
```

This produces three binaries in `target/release/`:

- `wist-agentd` — the daemon
- `wist-exec` — the bundled executor
- `wist-upgrader` — the self-upgrade helper, built and released with the daemon

## Quick start

Generate a default config, then run the daemon:

```bash
cargo run -- init-config --config-dir ./wist-agentd
cargo run -- --config-dir ./wist-agentd
```

Or use the built binary with an explicit config directory:

```bash
wist-agentd --config-dir /etc/wist-agentd
```

## Command-line

Run `wist-agentd help` for the authoritative list of commands and options.
Common commands:

| Command | Purpose |
| --- | --- |
| `wist-agentd [--config-dir <path>]` | Run the daemon in the foreground. |
| `wist-agentd init-config [--stdout]` | Create a default `agentd.toml`. |
| `wist-agentd service <print\|install\|uninstall\|status>` | Render, install, remove, or inspect the OS service definition. |
| `wist-agentd enroll` | Enroll with a one-time token (`--token-stdin` is recommended on shared hosts; the token is not written to disk). |
| `wist-agentd diagnose` | Run read-only config, identity, service, connectivity, and uplink checks. Exits nonzero on a FAIL. |
| `wist-agentd investigate <topic>` | Run a bounded, read-only one-shot investigation. Topics: `disk`, `load`, `accounts`, `persistence`, `exposure`, `logins`, `telemetry-health`. |
| `wist-agentd refresh` / `refresh-facts` | Force repeatable discovery or knowledge pulls to run now. |
| `wist-agentd metrics-labels <show\|refresh\|clear-cache>` | Inspect or refresh selection labels. |
| `wist-agentd probe <pg\|mysql\|doris\|kafka>` | Run one collection round and write a JSON report. |

## Long-running deployment

`wist-agentd` runs in the foreground by design; keeping it alive across logouts, crashes,
and reboots is delegated to the OS service manager:

- **Linux + systemd** — unit at `/etc/systemd/system/wist-agentd.service`,
  `Restart=always`, logs to journald.
- **Linux + upstart** (CentOS 6 / RHEL 6, no systemd) — job at `/etc/init/wist-agentd.conf`,
  `respawn limit unlimited`, logs to `/var/log/wist-agentd/`. Requires the **static musl** build
  (those hosts are glibc 2.12 / kernel 2.6.32).
- **macOS** — launchd plist at `/Library/LaunchDaemons/com.dayu-sec.wist-agentd.plist`,
  `KeepAlive`, logs to `/var/log/wist-agentd/`.
- **Windows** — Service Control Manager service named `wist-agentd`, installed
  by `wist-agentd service install` or the MSI package; see the
  [Windows deployment guide](docs/usage/windows-deployment-guide.md).

See [`docs/usage/agentd-install-and-usage.md`](docs/usage/agentd-install-and-usage.md) for the install and
operations manual — organized by install path: **dev environment install** (local, no sudo) and
**install via Wist-Gateway** (control-plane driven, `install.sh` available), followed by configuration, run modes,
the `service` command reference, upgrades, acceptance checks and troubleshooting. Start from
[`docs/usage/README.md`](docs/usage/README.md) when something is broken. See
[`docs/design/agentd-service-deployment.md`](docs/design/agentd-service-deployment.md) for the design rationale. Duplicate instances are rejected by the flock in the state directory, and the
periodic health/metrics snapshots are collapsed to change-only output plus a heartbeat
(`WIST_AGENTD_LOG_HEARTBEAT_SECS`, default 300s) so a long-running daemon cannot fill the disk.

## Configuration

`wist-agentd` is configured by an `agentd.toml` file in the config directory. The main
sections:

- `[agent]` — instance name / identity.
- `[control_plane]` — gateway endpoint and TLS mode. Enrollment tokens are
  passed once on the command line and are not persisted in the config.
- `[telemetry.logs]` — buffer, spool, and output sink. What is collected is
  assigned by the control plane; legacy local `file_inputs` are deprecated.
- `[paths]` — root / run / state / log directories. Defaults follow the config location: a config in
  `/etc/wist-agentd` (system install) keeps only configuration there, puts data (`run/state/spool` and
  the collected output `data/wist-records.ndjson`) under `/var/lib/wist-agentd` and logs under
  `/var/log/wist-agentd`; elsewhere (dev box, custom config dir) config, data and logs stay together next to
  the config file. Any key you declare explicitly wins.

Ready-to-run examples live under [`examples/`](examples):

- [`examples/macos-p0-agentd.toml`](examples/macos-p0-agentd.toml) — macOS P0 log collection.
- [`examples/local-p0-agentd.toml`](examples/local-p0-agentd.toml) — local verification run.

## Environment variables

- `WARP_INSIGHT_EXEC_BIN` — override the path to the `wist-exec` binary. By default it resolves
  to the sibling binary next to the `wist-agentd` executable, then `wist-exec` on `PATH`.
- `WIST_AGENTD_LOG_HEARTBEAT_SECS` — heartbeat (seconds) for the steady-state health/metrics
  lines; `0` disables collapsing and prints every tick (debugging only). Default `300`.
- `WIST_AGENTD_RUN_ONCE=1` — run a single scheduler tick and exit (used by tests/ops checks).

## Repository layout

```
src/
  bin/wist-exec/    # bundled executor binary
  bin/wist-upgrader.rs  # self-upgrade helper binary
  bootstrap/        # runtime directory initialization
  config/           # config loading and env expansion
  control/          # daemon entry and enrollment
  discovery/        # host / network / endpoint / process / container probes
  exec/             # execution controller, process control, quarantine, recovery
  investigate*      # one-shot investigation (model + `disk` / `load` / `accounts` / `persistence` / `exposure` topics)
  reporting/        # result aggregation and upstream reporting
  runtime/          # daemon loop, scheduler, self-observability
  service/          # systemd / upstart / launchd definitions, install & status
  state_store/      # on-disk state (queue, running, reporting, history, checkpoints)
  telemetry/        # log file tailing and metrics sampling
examples/           # example agentd.toml configs
docs/design/        # design documentation
docs/usage/         # install & operations manual + usage/troubleshooting help
```

## Documentation

- [`docs/usage/README.md`](docs/usage/README.md) — **usage & troubleshooting playbook**
  (start/stop, common failures, SOPs; start here when something is broken).
- [`docs/README.md`](docs/README.md) — documentation index and conventions.
- [`docs/usage/agentd-install-and-usage.md`](docs/usage/agentd-install-and-usage.md) — install & operations
  manual (how to install, configure, run, upgrade, troubleshoot).
- [`docs/usage/windows-deployment-guide.md`](docs/usage/windows-deployment-guide.md) — Windows MSI / zip,
  Intune, SCCM, GPO, and control-plane deployment.
- [`docs/design/agentd-service-deployment.md`](docs/design/agentd-service-deployment.md) — long-running
  service design rationale (systemd / upstart / launchd).
- [`docs/design/agentd-investigation.md`](docs/design/agentd-investigation.md) — one-shot
  investigation (`investigate`) design: topics, evidence model, scan bounds, wire contract.
- [`docs/design/agentd-architecture.md`](docs/design/agentd-architecture.md) — module boundaries and state model.
- [`docs/design/agentd-exec-protocol.md`](docs/design/agentd-exec-protocol.md) — the `wist-exec` local protocol.
- [`docs/design/agent-config-schema.md`](docs/design/agent-config-schema.md) — the `agentd.toml` schema.
- [`CHANGELOG.md`](CHANGELOG.md) — release history.

## Contributing

Contributions of bug reports, features, documentation, and code are welcome.
Read [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and review
guidelines, and follow the [Code of Conduct](CODE_OF_CONDUCT.md). 欢迎参与贡献：
开发、测试与文档改进均可，详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## Security

Please report vulnerabilities privately; do not open a public issue. See
[SECURITY.md](SECURITY.md) for supported versions, reporting channels, and
coordinated disclosure. 安全问题请按 [`SECURITY.md`](SECURITY.md) 私下报告。

## Support

Start with the [documentation](docs/README.md), then open an issue using the
provided templates. See [SUPPORT.md](SUPPORT.md) for details. 获取支持见
[`SUPPORT.md`](SUPPORT.md)。

## License

[Apache-2.0](LICENSE). Documentation and examples in this repository are
provided under the same license unless otherwise noted. Third-party
dependencies remain under their respective licenses; exact dependency versions
are pinned in `Cargo.lock`, and a project-level attribution notice is in
[NOTICE](NOTICE).
