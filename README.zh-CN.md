# wist-agentd

[English](README.md) | **简体中文**

[![CI](https://github.com/dayu-sec/wist-agentd/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/dayu-sec/wist-agentd/actions/workflows/build-and-test.yml)
[![codecov](https://codecov.io/gh/dayu-sec/wist-agentd/branch/main/graph/badge.svg)](https://codecov.io/gh/dayu-sec/wist-agentd)
[![dependency status](https://deps.rs/repo/github/dayu-sec/wist-agentd/status.svg)](https://deps.rs/repo/github/dayu-sec/wist-agentd)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`wist-agentd` 是 **wist** 项目的常驻主机 Agent。它负责发现本机资源、采集运行与安全证据、
执行有边界的只读调查，并把状态与执行结果上报到上游。

它的核心设计是**控制器与执行器分离**：

- `wist-agentd` 负责校验、排队与监督任务；
- `wist-exec` 在独立、受控的进程中真正执行任务。

守护进程与执行器由同一个 crate 构建，始终一起发布、一起版本化。Agent 不提供入站网络监听；
控制面与数据面连接都是 Agent 主动发起的出站连接，并可使用 TLS/mTLS。

> 项目仍在活跃开发中（pre-1.0）。接口与配置可能在次版本之间变化，具体变更见
> [CHANGELOG.md](CHANGELOG.md)。

## 主要能力

- **控制器/执行器分离**：本地队列、并发上限、超时、取消、强杀、失败隔离、崩溃恢复。
- **跨平台发现**：主机、网络、端点、进程与容器探针。
- **日志与指标采集**：文件 tail + checkpoint、spool/背压、主机与进程指标。
- **一次性调查**：面向常见运维与安全问题的只读、有界调查。
- **自我诊断**：`diagnose` 检查配置、身份、服务、连通性与上送状态，给出可执行提示，
  存在 `FAIL` 时退出码非零。
- **凭据管理**：一次性注册与客户端凭据轮换。
- **运行模式**：`managed` 接入控制面；`standalone` 不建立控制面会话，
  仍支持本地发现与执行，中心下发的采集/上送链路停用。
- **可观测性**：结构化健康/状态快照与明确的本地状态模型。

## 架构

```mermaid
flowchart LR
    CP[控制面<br/>wist-gateway] -->|期望状态与任务| AG[wist-agentd]
    AG -->|本地文件协议| EX[wist-exec]
    AG --> DISC[发现 / 日志 / 指标]
    AG -->|健康、记录、指标| DP[数据面]
```

守护进程与执行器通过本地文件协议通信：守护进程准备工作目录
（`plan.json` / `runtime.json`），启动 `wist-exec`，再读回状态与结果文件。
详见 [agentd-exec-protocol.md](docs/design/agentd-exec-protocol.md)。

## 支持平台

| 平台 | 说明 |
| --- | --- |
| Linux | 支持 systemd/upstart 服务；发布制品使用静态 musl 构建；可选 eBPF 流采集使用 clang 18 构建。 |
| macOS | 支持 launchd 服务；调查支持 disk、load、exposure、telemetry-health 等。 |
| Windows | 支持 Windows 10 1809+ / Windows Server 2019+；支持 Service Control Manager、zip/MSI 部署、Win32 发现、事件日志与 Windows 调查。 |

## 一次性调查

`wist-agentd investigate <topic>` 执行只读、有边界的本机调查。它不需要守护进程在运行；
读不到数据时会明确报告未知或具体原因，不会猜测为正常。

| 题目 | Linux | macOS | Windows | 回答的问题 |
| --- | :---: | :---: | :---: | --- |
| `disk` | ✅ | ✅ | ✅ | 哪些文件、目录与文件系统占用空间？ |
| `load` | ✅ | ✅ | ✅ | 哪些进程和服务占用 CPU、内存或 I/O？ |
| `accounts` | ✅ | — | ✅ | 哪些账号可以登录或提权？ |
| `persistence` | ✅ | — | ✅ | 重启后有什么会自动运行？ |
| `exposure` | ✅ | ✅ | ✅ | 谁在监听、绑定在哪里、暴露了什么？ |
| `logins` | ✅ | — | ✅ | 成功/失败登录、最后登录与当前会话。 |
| `telemetry-health` | ✅ | ✅ | ✅ | 采集是否存活、是否积压或静默？ |
| `weak-passwords` | ✅（root） | — | — | 本机口令哈希是否命中弱口令字典？ |

题目详情、证据 schema 与安全边界见
[agentd-investigation.md](docs/design/agentd-investigation.md)。

## 快速开始

环境要求：

- Rust **1.85+**（edition 2024）
- 受支持的 Linux、macOS 或 Windows 主机
- Linux 上仅可选 eBPF 流采集需要 clang 18

本地构建并运行：

```bash
cargo build
./target/debug/wist-agentd init-config --config-dir ./wist-agentd
./target/debug/wist-agentd --config-dir ./wist-agentd
```

`cargo build` 同时会构建守护进程需要的 `wist-exec` 同目录二进制。

## 安装

预构建发布包（含 Windows 包）发布在
[GitHub Releases](https://github.com/dayu-sec/wist-agentd/releases)。

- **Linux** — 使用静态 musl 包，并由系统服务管理器托管。
- **macOS** — 使用发布包，并通过生成的 launchd 定义托管。
- **Windows** — 使用发布 zip，或使用 MSI 包做受管部署。

服务安装、注册、升级与排障见
[安装与使用手册](docs/usage/agentd-install-and-usage.md) 与
[Windows 部署指南](docs/usage/windows-deployment-guide.md)。

## 命令行概览

完整命令与选项以 `wist-agentd help` 为准。

| 命令 | 用途 |
| --- | --- |
| `wist-agentd [--config-dir <path>]` | 前台运行守护进程。 |
| `wist-agentd init-config [--stdout]` | 生成默认 `agentd.toml`。 |
| `wist-agentd service <print\|install\|uninstall\|status>` | 管理操作系统服务定义。 |
| `wist-agentd enroll` | 使用一次性 token 注册；token 不落盘。 |
| `wist-agentd diagnose` | 只读检查配置、连通性与上送状态。 |
| `wist-agentd investigate <topic>` | 执行只读、有边界的调查。 |
| `wist-agentd refresh` / `refresh-facts` | 立即执行发现或期望状态刷新。 |
| `wist-agentd metrics-labels <show\|refresh\|clear-cache>` | 查看或刷新选择标签。 |
| `wist-agentd probe <pg\|mysql\|doris\|kafka>` | 执行一轮采集并输出 JSON 报告。 |

## 配置

配置位于配置目录下的 `agentd.toml`，主要段：

- `[agent]` —— 实例名与身份；
- `[control_plane]` —— 网关端点与 TLS 模式；
- `[telemetry.logs]` —— 缓冲、spool 与输出；
- `[paths]` —— root、run、state、log 目录。

默认布局跟随配置目录：`/etc/wist-agentd` 视为系统级安装，本地配置目录则把配置、数据与日志
放在一起。完整 schema 见
[agent-config-schema.md](docs/design/agent-config-schema.md)，
示例见 [examples](examples)。

## 文档

详细设计与运维文档目前以中文为主，欢迎补充英文文档。

- [docs/README.md](docs/README.md) —— 文档索引与约定
- [docs/usage/README.md](docs/usage/README.md) —— 使用与排障手册
- [docs/usage/agentd-install-and-usage.md](docs/usage/agentd-install-and-usage.md) —— 安装、配置、运行与升级
- [docs/usage/windows-deployment-guide.md](docs/usage/windows-deployment-guide.md) —— Windows 部署
- [docs/design/agentd-architecture.md](docs/design/agentd-architecture.md) —— 模块边界与状态模型
- [docs/design/agentd-investigation.md](docs/design/agentd-investigation.md) —— 调查题目与证据模型
- [docs/design/agentd-exec-protocol.md](docs/design/agentd-exec-protocol.md) —— `wist-exec` 本地协议
- [CHANGELOG.md](CHANGELOG.md) —— 版本变更历史

## 仓库布局

```text
src/
  bin/                 # 内置执行器与升级器二进制
  config/              # 配置加载
  control/             # 守护进程入口、注册与控制命令
  discovery/           # 主机/网络/端点/进程/容器探针
  exec/                # 执行控制器与进程监督
  investigate*         # 一次性调查
  reporting/           # 结果聚合与上报
  runtime/             # 守护进程循环、调度与自观测
  service/             # 操作系统服务定义与生命周期
  state_store/         # 队列、运行中、历史与 checkpoint
  telemetry/           # 日志、指标与流采集
examples/              # 示例 agentd.toml
docs/design/           # 设计文档
docs/usage/            # 安装、使用与排障
```

## 参与贡献

欢迎提交 bug、文档改进与代码贡献。开发环境与评审规范见
[CONTRIBUTING.md](CONTRIBUTING.md)，行为准则见
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。

## 安全

请通过私下渠道报告安全漏洞，不要公开创建 issue。支持版本、报告渠道与协同披露流程见
[SECURITY.md](SECURITY.md)。

## 支持

先查阅[文档](docs/README.md)，再按模板创建 issue。支持渠道见
[SUPPORT.md](SUPPORT.md)。

## 许可证

本项目基于 [Apache-2.0](LICENSE) 许可。文档与示例除另有说明外采用相同许可；第三方依赖
保留各自许可，依赖版本由 `Cargo.lock` 固定，项目级归属声明见 [NOTICE](NOTICE)。
