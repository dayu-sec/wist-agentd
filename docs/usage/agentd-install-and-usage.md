# wist-agentd 安装与使用手册

面向部署/运维人员的操作手册。文档按**安装方式**组织：

| 安装方式 | 适用 | 状态 |
| --- | --- | --- |
| [方式一：开发环境安装](#2-方式一开发环境安装) | 开发/联调；本地构建、免 sudo、配置数据日志就地 | 可用 |
| [方式二：通过 Wist-Gateway 安装](#3-方式二通过-wist-gateway-安装) | 生产主机；由控制面下发安装与注册 | `install.sh` 已可用（包管理/升级通道仍 TODO） |

之后的 [配置](#4-配置) / [运行方式](#5-运行方式) / [命令参考](#6-service-命令参考) / [日常运维](#7-日常运维) /
[验收](#8-验收清单) / [排障](#9-排障) 对两种方式通用。

> 出问题怎么处理（症状 → 判定 → 命令）→ 同目录的 [README.md](./README.md)（使用帮助）；
> 想理解“为什么这样设计”（为什么不自带 daemonize、日志为什么要收敛、为什么 `/etc` 只放配置）→ 看
> [agentd-service-deployment.md](../design/agentd-service-deployment.md)。

- 相关代码：[`src/service/`](../../src/service)（服务定义与安装）、[`src/control/runtime_entry.rs`](../../src/control/runtime_entry.rs)（CLI）、[`src/control/enrollment.rs`](../../src/control/enrollment.rs)（注册）

---

## 1. 前置条件

| 项 | 要求 |
| --- | --- |
| 操作系统 | Linux（systemd；CentOS/RHEL 6 等无 systemd 的走 upstart）、macOS（launchd） |
| 制品 | glibc 2.12 / kernel 2.6.32 这类老系统（如 CentOS 6）必须用**静态 musl** 制品（CI 默认产物） |
| 运行时依赖 | 无外部运行时依赖；`wist-agentd` 与 `wist-exec` 一起发布且**必须同目录** |
| 源码构建 | Rust 1.85+（edition 2024） |
| 权限 | 读 `/var/log/**`、执行下发的 `ActionPlan`、写入自己的 state 目录。系统级安装通常以 **root** 运行 |
| 目录 | 配置目录与 `run/state/log` 可写（落点由 `[paths]` 决定，见 §4.3） |
| 控制面 | 需要注册时为 `control_plane.endpoint` 准备地址与**一次性 token**（token 不落盘，见 §4.5） |

> `wist-exec` 必须与 `wist-agentd` 同目录：守护进程按“可执行文件同目录 sibling”查找执行器，找不到才回退 `PATH`；
> 可用 `WARP_INSIGHT_EXEC_BIN` 显式覆盖。

## 2. 方式一：开发环境安装

目标：在一台开发机上从源码构建并跑起来（前台运行免 sudo，配置/数据/日志全部就地）；要装成常驻服务（自启 + 崩溃拉起）则需 sudo，见§2.3。

### 2.1 构建与放置

```bash
git clone <repo> && cd wist-agentd
cargo build --release                     # 产出 target/release/{wist-agentd,wist-exec}
```

两个二进制必须同目录。开发时可直接用 `./target/release/...`；想固定路径（可选）：

```bash
install -m 0755 target/release/wist-agentd target/release/wist-exec ~/bin/   # 无需 sudo
```

**不要**把 `target/debug/wist-agentd` 写进服务定义：先装到固定路径，再用 `--bin` 指向它。

### 2.2 初始化配置

```bash
./target/release/wist-agentd init-config --config-dir ./dev-conf
```

关键点：**配置目录不在 `/etc` 下时，数据与日志就地**（不会碰 `/etc`、`/var/lib`、`/var/log`）：

```
./dev-conf/
  agentd.toml            # 配置（可 gitignore）
  tasks/*.toml           # 可选：外置采集清单
  agentd.env             # 可选：长期环境变量（Linux 系统级会读；语义见 §4.6）
  run/ state/            # 数据
  data/                  # 采集输出（默认 data/wist-records.ndjson）
  log/                   # 日志
```

> 反过来不行：把开发配置放到 `/etc/wist-agentd` 再以普通用户跑——那样数据会去 `/var/lib/wist-agentd`，
> 普通用户写不进去（要这样跑就在配置里显式写 `root_dir = "<你可写的目录>"`）。

### 2.3 跑起来

```bash
# 前台直跑（Ctrl-C 退出；第一行会打印实际使用的配置与目录）
./target/release/wist-agentd --config-dir ./dev-conf

# 仓库自带的开发机后台脚本（& + disown + pidfile，无自启/无崩溃拉起）
cd dev && ./start.sh && ./stop.sh

# 需要“开机即起 + 崩溃拉起”时，装成系统级常驻（会写 /etc/systemd/system
# 或 /Library/LaunchDaemons，需要 sudo；配置/数据仍可留在 ./dev-conf）
sudo ./target/release/wist-agentd service install \
    --bin "$PWD/target/release/wist-agentd" --config-dir "$PWD/dev-conf"
```

联调小抄：

```bash
WIST_AGENTD_LOG_HEARTBEAT_SECS=0 ./target/release/wist-agentd --config-dir ./dev-conf   # 逐轮全量日志
WIST_AGENTD_RUN_ONCE=1 ./target/release/wist-agentd --config-dir ./dev-conf             # 只跑一轮后退出
./target/release/wist-agentd service status --config-dir ./dev-conf              # 只读自检
```

系统级常驻的日志：Linux `journalctl -u wist-agentd -f`；macOS `/var/log/wist-agentd/agentd.err`。

## 3. 方式二：通过 Wist-Gateway 安装

目标：生产主机上的安装与注册由 **Wist-Gateway（控制面）** 发起，运维不手工拼命令——网关给出安装指令
（含 `endpoint` 与**注册 token**；单台用一次性码，一批机器首装用短时的批量码），
agent 完成注册后以系统级常驻方式受管。

### 3.1 目标流程

1. 网关侧生成 token：单台用**一次性** token；同一窗口内批量首装用**批量安装 Token**
   （`POST /api/v1/agent/install-code/batch`，默认 300s（5 分钟）、最多 200 台，可在网关管理面调整，
   配置文件里的是兜底默认值，见网关 `docs/design/agent-identity-mtls.md` §5.1）；
2. 运维在目标主机执行网关给出的安装指令（由网关签名的 `install.sh` 引导，脚本内嵌网关信任锚）：

   ```bash
   # 运行 install.sh 的实际形态（三个平台同形）：先取脚本，按命令内嵌的 sha256 校验通过才执行
   curl -fsSLk "https://<gateway>/api/v1/agent/install/<arch>/install.sh" -o s
   # 与页面命令里内嵌的摘要核对一致后再执行
   sh s
   ```

3. 安装脚本负责：下载安装包并校验摘要 → 放二进制（tarball 形态连 `wist-exec`、`wist-upgrader` 一起，
   三者同版本才能升级）→ 下载
   initial-config 写 `agentd.toml` → `service install --enrollment-token <token>`
   → 交给 launchd / systemd 拉起；
4. 注册结果（`agent_id`、凭据）落 state，网关侧能看到该主机上线。

### 3.2 当前已经具备（agent 侧）

| 能力 | 命令/机制 | 状态 |
| --- | --- | --- |
| 一次性 token 注册，不落盘 | `wist-agentd enroll --token <token>`（或 `--token-stdin`） | ✅ 已实现 |
| 装服务时一并注册（失败不留半成品） | `service install --enrollment-token <token>` | ✅ 已实现 |
| 系统级常驻 + 自启 + 崩溃拉起 | `service install`（systemd / upstart / launchd，自动识别） | ✅ 已实现 |
| 配置 / 数据（含采集输出）/ 日志分离 | `[paths]` 与采集输出的默认推导 | ✅ 已实现 |
| 幂等注册、重复执行安全 | 已注册时直接返回 `already enrolled` | ✅ 已实现 |
| 安装脚本 / 网关下发 | 网关 `wist-gateway/src/api/install.sh`（摘要校验 + `service install`） | ✅ 已实现 |
| 发布制品打包 | `dev/package-agentd.sh`（三件齐 + 打完演练）；本地升级测试用 `dev/package-local-upgrade.sh`（临时提版 + 表单三值） | ✅ 已实现 |
| 升级通道（网关下发） | 一次性工作 `action=upgrade` → `wist-upgrader` 取包/校验/换件/重启/回滚 | ✅ 已实现 |
| 系统包 / 批量编排 | deb/rpm/brew、`--no-activate` + CM | ❌ TODO |

### 3.3 剩余 TODO（离线场景仍可用手工过渡做法，见 §3.4）

- [x] 网关侧：主机授权、一次性 token 生成/回收、安装指令生成；
- [x] 批量首装：网关签发**短时（默认 5 分钟）多机**安装码，同一份安装命令可在多台主机上执行；
- [x] 安装脚本：下载 + 校验（哈希/签名）、放二进制、`init-config`、`service install --enrollment-token`、自检；
- [~] 发行形态：tarball 已有打包脚本（`dev/package-agentd.sh`，三件齐、打完自己演练一遍）；
      deb/rpm/brew 仍未做（`service print --for <systemd|upstart|launchd>` 已能输出定义文本）；
- [x] 升级通道：网关下发新版本（一次性工作 `action=upgrade`）+ 校验 + 重启 + 失败回滚
      （执行体 `wist-upgrader`；链路验收 `dev/verify-upgrade.sh`）；
- [ ] 批量/无人值守：`--no-activate` + CM 分发定义文件的编排方式（短时批量 token 已解决“同一窗口装多台”，
      但系统包与无人值守激活仍未做）。

### 3.4 过渡做法：手工系统级安装（网关可用前）

等价于“安装脚本会做的事”，逐步执行：

**Linux（systemd）**

```bash
sudo install -m 0755 target/release/wist-agentd target/release/wist-exec /usr/local/bin/
sudo wist-agentd init-config --config-dir /etc/wist-agentd
sudo vi /etc/wist-agentd/agentd.toml          # 填 [control_plane] endpoint；[paths] 不用写（§4.3）
sudo wist-agentd service install --enrollment-token <token>
wist-agentd service status
systemctl status wist-agentd && journalctl -u wist-agentd -f
```

**Linux（CentOS 6 / RHEL 6：upstart，没有 systemd）**

先取**静态 musl 制品**（CentOS 6 是 glibc 2.12 / kernel 2.6.32，任何动态链接 glibc 的构建都起不来）：

```bash
# 发布制品即 CI 出的 x86_64-unknown-linux-musl tarball（三件齐）；
# 本地交叉构建：cargo zigbuild --release --target x86_64-unknown-linux-musl
sudo install -m 0755 wist-agentd wist-exec wist-upgrader /usr/local/bin/
sudo wist-agentd init-config --config-dir /etc/wist-agentd
sudo vi /etc/wist-agentd/agentd.toml
sudo wist-agentd service install --enrollment-token <token>
wist-agentd service status                  # platform=upstart
initctl status wist-agentd && tail -f /var/log/wist-agentd/agentd.err
```

`service install` 在本机**自动识别**服务管理器（systemd **真的在管这台机器**（PID 1 是 `systemd` 且 `/run/systemd/system` 在）→ systemd；
否则 `/etc/init` + `initctl` 在 → upstart；两者都没有则退回写 unit），
写 `/etc/init/wist-agentd.conf` 并 `initctl reload-configuration` + `stop` + `start`。要点：

- **开机自启**：`start on runlevel [2345]`，与系统自带 upstart job 同一机制，不需要 `chkconfig`。
- **崩溃拉起**：`respawn` + `respawn limit unlimited`，**不会**像 systemd 的 start limit 那样失败 N 次就永久放弃。
  upstart 没有指数退避，用 `post-stop exec sleep 5` 固定 5s 间隔压住重启风暴；
  代价是 `initctl stop` / `service uninstall` / `--force` 重装会多等 5 秒。
- **不要手加 `kill signal` / `kill timeout`**：RHEL 6 的 upstart 0.6.5 不认这两个 stanza，
  整份 job 会被丢弃（`/var/log/messages` 里是 `Unknown stanza`，`initctl` 报 `Unknown job`）。
- 日志落 `/var/log/wist-agentd/agentd.{out,err}`（upstart 没有 journald），轮转见 §7.1。

**macOS（launchd LaunchDaemon）**

```bash
sudo install -m 0755 target/release/wist-agentd target/release/wist-exec /usr/local/bin/
sudo wist-agentd init-config --config-dir /etc/wist-agentd
sudo vi /etc/wist-agentd/agentd.toml
sudo wist-agentd service install --enrollment-token <token>
wist-agentd service status
launchctl print system/com.dayu-sec.wist-agentd
```

装完的服务自身日志：systemd 进 journald，upstart / macOS 进 `/var/log/wist-agentd/agentd.{out,err}`（轮转见 §7.1）。

`service print --for <systemd|upstart|launchd>` 可以在别的平台上先看定义文本（落盘前核对）。

这套手工步骤的一键版本（含目录落点、崩溃拉起、单实例断言）见 §8 的 `dev/verify-system-install.sh`。

## 4. 配置

### 4.1 生成配置

```bash
wist-agentd init-config --config-dir /etc/wist-agentd   # 系统级（需要 sudo）
wist-agentd init-config --config-dir ./dev-conf        # 开发机（自定义目录）
wist-agentd init-config                                 # 不给 --config-dir → /etc/wist-agentd
wist-agentd init-config --stdout                        # 只看默认模板，不落盘
```

已存在则不会覆盖，只提示。`--config-dir` 的规则只有两条：**绝对路径原样用，相对路径相对当前工作目录**；
不给就是系统默认目录 `/etc/wist-agentd`（非 root 会得到权限错误，请显式指定一个可写的 `--config-dir`）。

### 4.2 配置目录布局

```
<config-dir>/                        # 配置类（唯一可能放在 /etc 的东西）
  agentd.toml                        # 主配置（可以由 init-config 生成）
  tasks/*.toml                       # 可选：外置的日志采集清单（file_inputs_file 引用）
  agentd.env                         # 可选（Linux systemd / upstart）：服务环境变量，只放长期值
```

`tasks/` 不是 `[paths]` 项，它和 `agentd.toml` 同级，**跟着配置文件走**（相对配置文件所在目录解析）。

### 4.3 配置 / 数据 / 日志默认落点

**放哪里不用手写 `[paths]`**：agentd 按配置目录的位置自动分三类落点。

| 类别 | `/etc/wist-agentd`（系统级部署） | 其它位置（开发机 / 自定义配置目录） |
| --- | --- | --- |
| 配置（`agentd.toml`、`tasks/`、`agentd.env`） | `/etc/wist-agentd/` | `<配置目录>/` |
| 数据：运行/状态（`run/`、`state/`） | `/var/lib/wist-agentd/` | `<配置目录>/` |
| 数据：**采集输出**（file sink 默认） | `/var/lib/wist-agentd/data/wist-records.ndjson` | `<配置目录>/data/wist-records.ndjson` |
| 日志（`log_dir`） | **`/var/log/wist-agentd/`** | `<配置目录>/log/` |

规则细节：

- 只填充 `[paths]` 中**未声明**的键（以及未声明的采集输出路径）：显式写的值一律以你为准，不会被静默改写；
- 相对路径相对**配置文件所在目录**解析，绝对路径原样使用；
- **采集输出算数据**（不属于日志）：未声明时跟数据根目录走，即 `<root_dir>/data/`；要指定就写 `[telemetry.logs.output.file] path = "..."`；
- 想把日志放回数据目录：显式写 `log_dir = "log"`；想另行指定：用绝对路径（可带 `${ENV}`）；
- 配置不在 `/etc` 下但想分离数据：显式写 `root_dir = "/var/lib/wist-agentd"`。

系统级部署的默认布局：

```
/etc/wist-agentd/
  agentd.toml                     # 配置（唯一必放的东西）
  tasks/apps.toml                 # 有外置采集清单时：它是配置，跟 agentd.toml 走
  agentd.env                      # Linux systemd / upstart：服务环境变量（长期值；语义见 §4.6）

/var/lib/wist-agentd/            # 数据
  run/                            # wist-exec 工作目录
  state/                          # 执行队列、running/reporting/history、checkpoint、
                                  # discovery/metrics 缓存、export/、planner/、spool/logs/
  data/wist-records.ndjson        # 采集输出（file sink 默认）

/var/log/wist-agentd/            # 日志（log_dir）
  agentd.out / agentd.err         # 仅 macOS：launchd 捕获的服务 stdout/stderr
```

Linux 下 agent 自身的运维日志走 journald（`journalctl -u wist-agentd`，存储默认 `/var/log/journal`，自带回收）。

> `/etc/wist-agentd` 需可写（不要挂只读）：目录里没有 `agentd.toml` 时，守护进程会生成一份默认配置。

`init-config` 会把这个提示直接打在输出里：

```
initialized config directory /etc/wist-agentd and wrote config file /etc/wist-agentd/agentd.toml
config dir /etc/wist-agentd is the system location: data (run/state/spool + collected output data/)
defaults to /var/lib/wist-agentd, logs to /var/log/wist-agentd (declare [paths] to override)
```

### 4.4 建议配置（可选微调）

```toml
[agent]
# instance_name = "host-01"           # 留空则自动生成

[control_plane]
enabled = true                        # false = standalone（不连控制面；不采集 / 不缓冲 / 不上送）
endpoint = "https://10.0.1.1"
# enrollment_token 不走配置，见 §4.5（命令行传入）

# [paths] 一般不用写：默认规则见 §4.3。需要时显式覆盖：
# [paths]
# root_dir = "/var/lib/wist-agentd"   # 数据基准（run/state/spool/data 都在它下面）
# log_dir  = "/var/log/wist-agentd"
```

### 4.5 注册 token（一次性，不落盘）

enrollment token 只在注册时用一次，注册成功后即无用（换来的长期凭据在 state 里），所以**不存文件**，
在安装/注册命令里传一次即可：

```bash
# 装服务时一并注册（推荐）
sudo wist-agentd service install --enrollment-token <token>

# 或者单独补注册（服务已装好、只想注册）
sudo wist-agentd enroll --token <token>
# 多用户机器别让 token 进 argv/shell history：
echo <token> | sudo wist-agentd enroll --token-stdin
```

行为约定：

- token 只在内存里用一次，**不写任何文件**；`agentd.toml` 一字不改；
- 只有换来的凭据落 `state/agent_runtime.json`（0600）；
- 幂等：已注册后再调（哪怕换个 token）直接返回 `already enrolled (state identity)`，不发请求；
- `service install` 先注册后装服务：注册失败就不写服务定义，不会留下“启动即报错”的半成品；
- 手头暂时没有 token（如让别人代装）：`service install --no-activate` 先落定义，之后补 `enroll`，
  再 `systemctl start wist-agentd` / `launchctl kickstart -k ...`。

### 4.6 环境变量

进程级变量见下表；`<配置目录>/agentd.env` 是**服务托管时**的持久注入点（只放长期值，一次性 token 不要写这里）：

- **systemd**：`EnvironmentFile=-<配置目录>/agentd.env`（文件可缺失，不会因此启动失败）。
- **upstart**（CentOS 6 / RHEL 6）：job 的 `script` 块自己读，**只认 `KEY=VALUE`**（空行、`#` 注释、
  没有 `=` 的行跳过；值外层的一对引号去掉）。它是**数据语义，不会执行文件内容**——
  值里写 `$(...)` 只会得到这个字面字符串，与 systemd 的 `EnvironmentFile` 一致。
  不支持 systemd 的进阶语法（多行续行、`\` 转义），那类场景改用 `agentd.toml` 或由 CM 注入。
- **macOS**：launchd 无等价物，不读该文件。

| 变量 | 作用 | 默认 |
| --- | --- | --- |
| `WARP_INSIGHT_EXEC_BIN` | 覆盖 `wist-exec` 路径 | 同目录 sibling → `PATH` |
| `WIST_AGENTD_LOG_HEARTBEAT_SECS` | 稳态快照心跳间隔（秒）；`0` = 逐轮打印（仅联调） | `300` |
| `WIST_AGENTD_TERMINAL_RETRY_SECS` | 凭据终态下重试状态上报的间隔（秒）；**仅供联调验证自愈** | `300` |
| `WIST_AGENTD_RUN_ONCE` | `1` = 只跑一轮调度就退出（自检用） | 未设置 |

## 5. 运行方式

| 方式 | 开机自启 | 崩溃拉起 | 日志 | 适用 |
| --- | --- | --- | --- | --- |
| 5.1 前台 | ✗ | ✗ | 终端 | 联调 |
| 5.2 `dev/start.sh` | ✗ | ✗ | `~/.wist-agentd/log/agentd.out` | 开发机挂着跑 |
| 5.3 `service install` | ✓（开机起） | ✓ | journald / `/var/log/wist-agentd` | **生产常驻** |

> 单实例由 `state/.agentd.lock` 的 `flock` 保证：同一 state 目录下第二个进程会以
> `another wist-agentd instance is already running` 退出（崩溃/kill -9 后锁自动释放，无需手工清理）。
> 切换运行方式前，先停掉旧方式启动的实例。

### 5.1 前台运行

```bash
wist-agentd --config-dir ./dev-conf
```

启动第一行会输出运行上下文，可用来确认版本与路径：

```
wist-agentd 0.1.2 starting: config=/Users/me/dev-conf/agentd.toml mode=managed run_dir=... state_dir=... log_dir=...
```

`Ctrl-C` 退出。想看逐轮全量日志：`WIST_AGENTD_LOG_HEARTBEAT_SECS=0 wist-agentd --config-dir ./dev-conf`。

### 5.2 开发机后台（`dev/start.sh`）

```bash
cd wist-agentd/dev
./start.sh               # 后台 + disown，pid/log 落 ~/.wist-agentd/log/
./start.sh --foreground  # 前台，看日志
./stop.sh
```

可用 `WIST_AGENTD_BIN` / `WIST_AGENTD_CONFIG_DIR` / `WIST_AGENTD_HOME` 覆盖默认路径。该脚本**没有**自启与
崩溃拉起，仅用于开发机。

### 5.3 常驻托管（`service install`）

**macOS — 系统级**（LaunchDaemon，以 root 运行；读 `/var/log` 受限路径需要）

```bash
sudo wist-agentd init-config --config-dir /etc/wist-agentd
sudo vi /etc/wist-agentd/agentd.toml
sudo wist-agentd service install --bin /usr/local/bin/wist-agentd --enrollment-token <token>
wist-agentd service status
```

**Linux — 系统级**（systemd；CentOS 6 / RHEL 6 自动走 upstart，见 §3.4）

```bash
sudo wist-agentd init-config --config-dir /etc/wist-agentd
sudo vi /etc/wist-agentd/agentd.toml                                # [paths] 不用写（见 §4.3）
sudo wist-agentd service install --bin /usr/local/bin/wist-agentd --enrollment-token <token>
systemctl status wist-agentd
journalctl -u wist-agentd -f
```

只想写定义文件、自己手动加载（配置管理/发行包场景）：加 `--no-activate`，命令会打印出需要执行的
`systemctl` / `initctl` / `launchctl` 命令。

## 6. `service` 命令参考

```
wist-agentd service print     [--bin <path>] [--config-dir <path>] [--for <systemd|upstart|launchd>]
wist-agentd service install   [--bin <path>] [--config-dir <path>] [--force] [--no-activate] [--enrollment-token <token>]
wist-agentd service uninstall [--bin <path>] [--config-dir <path>]
wist-agentd service status    [--bin <path>] [--config-dir <path>]
wist-agentd enroll            [--token <token> | --token-stdin] [--config-dir <path>]
```

| 参数 | 说明 |
| --- | --- |
| `print` | 只把服务定义（systemd unit / upstart job / launchd plist）渲染到 stdout，**不读也不写系统** |
| `install` | 写定义文件（upstart / launchd 还会创建日志目录），默认随后加载并启动服务 |
| `uninstall` | 先停止并取消托管，再删除定义文件（不删配置/状态目录） |
| `status` | 只读自检：定义、二进制、`wist-exec`、配置、state 目录、**单实例锁**、日志入口 |
| `enroll` | 用一次性 token 注册（`--token` 或 `--token-stdin`）；不落盘、幂等 |
| `--bin <path>` | 写入定义里的 `wist-agentd` 路径；默认取当前可执行文件 |
| `--config-dir <path>` | 写入定义里的配置目录；不传时默认 `/etc/wist-agentd` |
| `--force` | 覆盖已存在的定义（仅 `install`）。**会重建服务进程**，因此升级二进制或改配置后必须用它才能生效 |
| `--no-activate` | 只落盘定义，并打印需要手动执行的加载命令（仅 `install`） |
| `--enrollment-token <token>` | 安装前先用该一次性 token 注册（token 不落盘；注册失败则不写服务定义）（仅 `install`） |
| `--for <systemd\|launchd>` | 为**另一个平台**渲染定义（仅 `print`；例：在 macOS 上生成 Linux 的 unit 交给发行包） |

### 6.1 安装位置

| 平台 | 服务定义 | 默认配置目录 | 数据默认落点（含采集输出） | 日志 |
| --- | --- | --- | --- | --- |
| Linux | `/etc/systemd/system/wist-agentd.service` | `/etc/wist-agentd` | `/var/lib/wist-agentd`（采集输出 `/var/lib/wist-agentd/data/wist-records.ndjson`） | `log_dir=/var/log/wist-agentd` + journald（服务自身） |
| macOS | `/Library/LaunchDaemons/com.dayu-sec.wist-agentd.plist` | `/etc/wist-agentd` | `/var/lib/wist-agentd`（同上） | `/var/log/wist-agentd/agentd.{out,err}` |

开发机 / 自定义配置目录安装（`--config-dir` 指向非 `/etc` 路径）时，配置/数据/日志都就地落在该配置目录下（见 §4.3）。

落点由配置目录推导（见 §4.3）；`[paths]` 里显式声明的键（含显式指定的采集输出路径）优先。

`install` / `uninstall` / `status` 只针对**本机平台**（定义路径固定）；只有 `print` 支持 `--for` 跨平台渲染。

### 6.2 `status` 输出字段

```
platform=launchd                 # 本机服务管理器
definition=/Library/LaunchDaemons/com.dayu-sec.wist-agentd.plist
definition_present=true          # 定义文件是否存在
bin=/usr/local/bin/wist-agentd (present)
exec_bin=/usr/local/bin/wist-exec (present)     # 不同目录/缺失会导致启动失败
config=/etc/wist-agentd/agentd.toml (present)
root_dir=/var/lib/wist-agentd                  # 配置解析出的数据落点（开发机 / 自定义配置目录则为配置目录）
run_dir=/var/lib/wist-agentd/run
state_dir=/var/lib/wist-agentd/state
log_dir=/var/log/wist-agentd
running=true                     # state/.agentd.lock 是否被持有（= 是否真有实例在跑）
logs=tail -f /var/log/wist-agentd/agentd.err
check=launchctl print system/com.dayu-sec.wist-agentd
```

`root_dir / run_dir / state_dir / log_dir` 是**配置经解析后的真实绝对路径**（含“/etc → /var/lib”的推导），
配置读不到时全部显示 `-`，`running` 则退化为 `unknown`。

`running` 由 `flock` 探测得出，比 pidfile 可靠：文件存在但无人持锁 = 上次非正常退出留下的空文件，
无需手工清理。

## 7. 日常运维

### 7.1 状态与日志

```bash
wist-agentd version                       # 已部署版本
wist-agentd service status       # 只读自检（含真实数据/日志落点）
sudo wist-agentd diagnose                   # 一屏诊断（配置/身份/服务/连通/上送）；退出码非零 = 有 FAIL
wist-agentd investigate disk                # 一次性调查（磁盘满：哪几大文件、多大了）；只读、有界
# 安全向三题（Linux）：读不到的节会显示 [UNKNOWN]，不是 [OK]
sudo wist-agentd investigate accounts       # 谁能在本机登录、谁能提权（uid0 别名 / 空口令 / sudo / authorized_keys / sshd）
sudo wist-agentd investigate persistence    # 重启后还有什么会自己跑（systemd enable / cron / shell rc / ld.so.preload / profile.d）
sudo wist-agentd investigate exposure       # 谁在听、绑在哪（0.0.0.0 / 具体地址 / 仅本机）
sudo wist-agentd investigate logins         # 登录历史：成功/失败登录、最后登录、当前会话（wtmp/btmp/lastlog/utmp）
```

| 平台 | 服务状态 | 日志 |
| --- | --- | --- |
| Linux（systemd） | `systemctl status wist-agentd` | 服务自身：`journalctl -u wist-agentd -f`；采集输出：`tail -f /var/lib/wist-agentd/data/wist-records.ndjson` |
| Linux（CentOS 6 / RHEL 6，upstart） | `initctl status wist-agentd` | 服务自身：`tail -f /var/log/wist-agentd/agentd.err`；采集输出：`tail -f /var/lib/wist-agentd/data/wist-records.ndjson` |
| macOS | `launchctl print system/com.dayu-sec.wist-agentd` | 服务自身：`tail -f /var/log/wist-agentd/agentd.err`；采集输出：`tail -f /var/lib/wist-agentd/data/wist-records.ndjson` |

日志量说明：常驻循环每 3s 产出的健康/指标快照被收敛为“变化才打印 + 默认 5 分钟一条心跳”。
系统侧轮转兜底：

- Linux（systemd）：服务自身走 journald（按 `SystemMaxUse` 回收）；采集输出由 logrotate 或上游消费端自行管理。
- Linux（upstart）：upstart **不会**轮转文件，加 `/etc/logrotate.d/wist-agentd`：

  ```
  /var/log/wist-agentd/agentd.out /var/log/wist-agentd/agentd.err {
      weekly
      rotate 4
      compress
      missingok
      notifempty
      copytruncate
  }
  ```

- macOS：launchd **不会**轮转文件，加 `/etc/newsyslog.d/wist-agentd.conf`：

  ```
  /var/log/wist-agentd/agentd.out   root:wheel  644  7  10240  *  J
  /var/log/wist-agentd/agentd.err   root:wheel  644  7  10240  *  J
  ```

  验证：`sudo newsyslog -nv`（dry-run）。

### 7.2 启动 / 停止 / 重启

| 动作 | Linux（systemd） | Linux（upstart） | macOS |
| --- | --- | --- | --- |
| 启动 | `systemctl start wist-agentd` | `initctl start wist-agentd` | `launchctl kickstart -k system/com.dayu-sec.wist-agentd` |
| 停止 | `systemctl stop wist-agentd` | `initctl stop wist-agentd`（等 5s 的 post-stop） | `launchctl bootout system/com.dayu-sec.wist-agentd` |
| 重启 | `systemctl restart wist-agentd` | `initctl stop wist-agentd && initctl start wist-agentd` | `launchctl kickstart -k system/com.dayu-sec.wist-agentd` |
| 是否自启 | `systemctl is-enabled wist-agentd` | job 在 `/etc/init` 即自启（`start on runlevel [2345]`） | plist 在 `LaunchDaemons` 即自启（`RunAtLoad`） |

### 7.3 升级与回滚

两个二进制**同时**替换，避免版本错配。推荐直接用 `service install --force` 一并完成「重写定义 + 重建服务进程」：

```bash
sudo install -m 0755 wist-agentd.new /usr/local/bin/wist-agentd
sudo install -m 0755 wist-exec.new   /usr/local/bin/wist-exec
sudo wist-agentd service install --force   # Linux: enable + restart；macOS: bootout + bootstrap
wist-agentd version                                  # 核对版本
```

**从 0.33 及更早升上来（Linux）**：升级只换二进制，unit 定义不会自动重写——那台机器的
`StartLimitBurst` 仍然在，一次磁盘写满就可能被永久标成 `failed`。存量机器需按使用手册 §2.2 跑一次
一次性迁移（`reset-failed` → `install --force`）。这是运维动作，不在升级逻辑里。

手工等价动作（想自己控制时机时）：

| 动作 | Linux | macOS |
| --- | --- | --- |
| 停止 | `sudo systemctl stop wist-agentd` | `sudo launchctl bootout system/com.dayu-sec.wist-agentd` |
| 启动 | `sudo systemctl start wist-agentd` | `sudo launchctl bootstrap system /Library/LaunchDaemons/com.dayu-sec.wist-agentd.plist` |

- **别用 `systemctl enable --now` 代替 restart**：它在已 active 的 unit 上是 no-op，会让旧进程继续跑旧二进制；
- 执行中的 `ActionPlan` 会在停止时被一并收走（systemd `KillMode=control-group`），未完成的执行由下次启动的
  crash recovery 转成 reporting，不会丢结果上报；
- 升级器**不在**被收走之列：Linux 上 systemd 真的在管这台机器时，它以独立瞬态 unit 拉起（见架构 §11.2）；
  upstart（CentOS 6 / RHEL 6）用 `setsid` 分离进程 —— 两条路径都能在 restart 的
  窗口里活到新版起来并上报；
- 升级出问题先看本机：`wist-agentd diagnose` 的 `upgrade.local` 项读 `state/upgrade.json` + 心跳，
  给出最近一次升级的成败/进度，以及「升级器已失联（判定已死）」这种控制面会看到的结论；
- 回滚：把旧二进制换回并按上表重启。state 是 schema 化 JSON，升级/回退不丢 checkpoint；但不要回退到读不懂新
  schema 的更早版本（损坏的状态会被隔离，不会再执行）。

### 7.4 卸载

```bash
# 停止 + 删除服务定义（系统级需要 sudo）
sudo wist-agentd service uninstall    # 停止 + 删定义

# 其余目录按需人工清理（保留数据以便排查/复装）
#   /etc/wist-agentd/        配置与 tasks
#   /var/lib/wist-agentd/    数据：run/ state/ data/
#   /var/log/wist-agentd/    日志：agentd.{out,err}（macOS 系统级）
#   （开发机 / 自定义配置目录安装则全在配置目录下）
```

`uninstall` 只删服务定义，**不会**删除配置、state、日志，这是有意的。

### 7.5 手动重采 + 重报（现场加速授权）

事实摘要默认**最多 5 分钟一次**（`FACT_REPORT_MIN_INTERVAL_MS`），发现本身又是 300s/900s 的慢变量；
所以网关侧「用途判定 / 端口 / 路径」这几类事实可能比现场变化晚几分钟。要立刻刷新一次：

```bash
sudo wist-agentd refresh-facts            # 等最多 15s，打印结果
sudo wist-agentd refresh-facts --wait 30  # 重采较慢时多等一会（上限 120s）
sudo wist-agentd refresh-facts --no-wait  # 只入队，不等结果
```

也可以由**网关主动发起**（管理面 / 脚本）：

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://<gateway>/api/v1/admin/agents/<agent_id>/fact-refresh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://<gateway>/api/v1/admin/agents/<agent_id>/fact-refresh   # 看结果
```

命令搭在 agentd 每 3s 的**状态上报回执**里（≤3s 到达），不需要给 agent 加入站监听；
执行完后 agentd 在下次上报里用 `command_acks` 回传结果。未确认前网关会重发同一条，
agentd 按 `command_id`（本地台账）去重，不会重复跑。本机命令适合现场排障，网关命令适合管理面 / 批量操作。

网关侧的两个额外结果（只在管理面 `GET` 里看得到，agent 不会回这两个值）：

- `superseded` —— 又点了一次，旧命令被同 kind 的新命令覆盖，**没执行**；
- `expired` —— 命令超过 **1 小时**仍没被确认（旧 agentd 不解析回执 / 机器长期离线），
  网关不再下发。`expired` 与 agent 的 `stale`（10 分钟）是两件事：前者是网关放弃，
  后者是 agent 拿到时已经太旧。

本机 `refresh-facts` 与网关命令走的是**同一个通用命令通道**：`kind = refresh_facts`，
请求/结果落 `state/command.request.json` / `state/command_history.json`（台账保留最近 64 条）。
以后新增命令只需加一个 kind 分支。

注意：网关命令**同样受 60s 最小间隔**。如果本地刚跑过（或点了两次），命令会被节流 —— 它照样
会回传 `throttled`，过一分钟再发一次即可；网关侧不会一直重发（1 小时后标 `expired`）。

本机入口的请求文件是**单槽**的：已经有一条还没被守护进程取走时，再跑一次不会覆盖它，
而是打印 `a refresh request is already queued: command_id=...` 并（带 `--wait` 时）等**先到的那条**的结果。
覆盖会丢掉前一条的 `command_id`，正在等它的人将永远等不到台账结果。

它做三件事（不是只把旧快照重发一遍）：

1. **强制拉一次发现策略**（绕过 5 分钟间隔）—— 目录里新加的 `path_exists:` 路径只有随策略表下发后才会被探测；
2. **全量重采**所有发现探针（进程 / 端口 / 容器 / k8s / host / network）；
3. **绕过事实摘要的 5 分钟节流**，本轮立刻上报。

结果与退出码：

| outcome | 含义 | 退出码 |
| --- | --- | --- |
| `succeeded` | 重采完成，事实帧已发到数据面 | 0 |
| `failed` | 重采完成，但事实上报失败 / 守护循环失败（`detail` 是原因） | 1 |
| `no_uplink` | 本机输出不是 TCP（`file`），事实无处可去 | 1 |
| `throttled` | 距上一次重采不足 60s，或本 tick 已接受一条 | 1 |
| `stale` | 命令超过 10 分钟没被处理（守护进程当时没在跑） | 1 |
| `unsupported` | 本机 agentd 不认识这种命令（旧版本遇到新命令） | 1 |

几个边界：

- 单台最小间隔 **60s**（`WIST_AGENTD_FACT_REFRESH_SECS` 可覆盖）：全量重采比常驻节拍贵，防止连点。
- 单个探针失败时**沿用本进程上一次成功输出**并在结果里列出失败项（不会把「没采到」说成「采到了空的」；
  刚重启、探针还没成功跑过一轮时没有这个兜底）。
- 它**不**归档用途判定，也**不**能让「未就绪」的采集面变成可授权；它只解决「事实已经变了、还没送出去」。
- 事实帧只有数据面 TCP 一条通道；`no_uplink` 时先查 `[telemetry.logs.output]` / 上送地址。

日志：`event=CommandAccepted` / `event=CommandHandled` / `event=CommandDuplicate` /
`event=FactRefreshCompleted`。请求与结果落在 `state/command.request.json` /
`state/command_history.json`（台账保留最近 64 条，网关重发靠它去重）。

### 7.6 一次性调查（`investigate`）

**先查清楚是谁占了盘 / 谁在吃 CPU，再决定删什么、扩什么。**

```bash
wist-agentd investigate disk                             # 查最紧张的那个文件系统的挂载点
wist-agentd investigate disk --path /var --top 20        # 查 /var，列前 20
wist-agentd investigate disk --min-size 8MiB             # 只列 ≥8MiB 的文件
wist-agentd investigate disk --json                      # 机器可读（脚本 / AI）

wist-agentd investigate load                             # 负载高了，是谁在吃 CPU / 内存 / IO
wist-agentd investigate load --top 20 --json             # 列前 20 个进程

wist-agentd investigate logins                           # 登录历史：成功/失败登录、最后登录、当前会话
wist-agentd investigate logins --source 10.0.0.0/24 --limit 20 --since 1800000000
```

| 选项 | 说明 |
| --- | --- |
| `--path <dir>` | 扫描根（**绝对路径**）；不写 = 占用率最高的文件系统挂载点（仅 `disk`） |
| `--top <n>` | 文件 / 目录 / 进程各列前 N（默认 10，上限 50） |
| `--min-size <size>` | 只列 ≥ 该体量的文件（`512k` / `8MiB` / `2G`，默认 0；仅 `disk`） |
| `--depth <n>` | 最多下钻 N 层（默认 16，上限 64；仅 `disk`） |
| `--max-seconds <n>` | 扫描时长预算（默认 120，上限 300）；扫完会提前结束 |
| `--limit <n>` | 清单类题目每节条数（`logins`；默认 50，上限 200） |
| `--since <unix>` | 只看该 unix 秒（含）之后的登录事件（仅 `logins`） |
| `--source <ip|cidr>` | 只返回命中的来源 IP/CIDR（仅 `logins`） |
| `--json` | 机器可读输出（与落盘报告同一份） |

它给五节：

| 节 | 内容 | 何时变红 |
| --- | --- | --- |
| `disk.filesystems` | 每个本地文件系统的已用/总量/可用 + **inode** 占比 | 空间或 inode ≥85% WARN、≥95% FAIL |
| `disk.top_dirs` | 扫描根下**一级目录**的合计与占比 | — |
| `disk.top_files` | 最大的 N 个文件 | — |
| `disk.agent_dirs` | agent 自己的落点（root/state/log/run）各多大 | ≥1 GiB WARN、≥10 GiB FAIL |
| `disk.scan` | 扫了多少 / 是否被预算截断 / 哪些目录读不了 | 截断或不可读 → WARN |

退出码：**有 FAIL = 1**（与 `diagnose` 同一条门禁语义）。`disk.scan` 显示 `truncated=true`
时，「最大的文件」只是**已扫到的部分** —— 提高 `--max-seconds`（上限 300）或把 `--path` 指到更窄的目录。
体量按**盘上实际占用**计（`du` 口径）：稀疏文件（VM 镜像/容器层）不会把报告撑爆。
以 root 跑才能看到 `root` 专属目录（如 `/var/lib/docker`）。

#### `load`（负载过高）

「负载 80」只是一个排队长度：同样 80，可能是 16 核跑满，也可能是 CPU 闲着而进程卡在磁盘上。
所以这一题先分流、再点名，也是七节：

| 节 | 内容 | 何时变红 |
| --- | --- | --- |
| `load.summary` | 1/5/15 分钟负载 + 核数 + **每核负载** + 运行队列 / CPU 压力（Linux） | 每核 ≥1.0 WARN、≥2.0 FAIL |
| `load.cpu` | 总体与每核占用；Linux 还给 user/system/iowait/idle 去向 | ≥85% WARN、≥95% FAIL；**单核打满也是 WARN** |
| `load.top_services` | 按**服务**聚合的 CPU/RSS（多 worker 已加总；Linux 用 cgroup 归属，其它平台按可执行名） | 服务 ≥1 核 WARN、≥3 核 FAIL |
| `load.top_processes` | 按 CPU 排的进程（pid + 名称 + RSS + 状态 + 运行时长） | — |
| `load.memory` | 物理内存与 swap | 内存 ≥85% WARN；swap ≥50% WARN |
| `load.io` | iowait / PSI 压力 / **D 状态进程数** | iowait ≥20% 或 D 状态 ≥3 → WARN |
| `load.agent_processes` | agent 自己（agentd/exec/upgrader）占多少 | CPU ≥1 核 WARN、≥3 核 FAIL |
| `load.sample` | 采样窗口 / 进程数 / 平台能力（cgroup、iowait、PSI） | 进程数为 0 或窗口过短 → WARN |

三条要记住的差别：

* **判据是“每核负载”**，不是负载绝对值 —— `load 8` 在 32 核上很健康，在 4 核上已过载；
* **找的是“服务”不是“进程”**：8 个 worker 各 12% 时，进程榜里谁都不显眼，服务却是 96%；
  Linux 上服务身份来自 cgroup（`systemctl status <unit>` / `docker stats`），其它平台按可执行名
  聚合（报告会注明这是**下界**）；
* **负载高但 CPU 闲** 就去看 `load.io`：`D` 状态进程杀不掉也不吃 CPU，通常是磁盘/网络存储卡住，
  下一步是 `investigate disk`，而不是扩容 CPU。

报告**不放进程 argv**（常有密码/令牌），只给 pid + 进程名；要看完整命令行对着 pid 自己 `ps`。
执行器的 `process.list` / `process.tree` 默认也不带 argv；只有显式传 `with_cmdline: true` 时
才返回按 `redaction-policy.toml` 脱敏后的 `cmdline`（`commandlines` 敏感度档，默认不外发）；
行上始终附 `start_time_unix` 与 `container_id`。

它**只读**、不需要守护进程在跑、读不到配置也能用（只是少一节 `disk.agent_dirs` / `load.agent_processes`）。
扫描不跟随符号链接、不跨文件系统、有三重上限（条目 3M / 时长 / 深度），不会把一台已经在
扛业务的机器再压一遍。

**非 root 看用户 crontab（`persistence.scheduled`）**：`/var/spool/cron*` 通常只有 root 可读，
未授权时该节会显示 `coverage.denied > 0`（`unknown`）。不需要整机 root，二选一即可：

```bash
# 方案 A：systemd 服务加只读权限位（推荐）
sudo systemctl edit wist-agentd
# 在 [Service] 下加：
# AmbientCapabilities=CAP_DAC_READ_SEARCH
# CapabilityBoundingSet=CAP_DAC_READ_SEARCH
sudo systemctl daemon-reload && sudo systemctl restart wist-agentd

# 方案 B：给运行用户只读 ACL
sudo setfacl -R -m u:<agentd用户>:rX /var/spool/cron
```

`persistence.shell_rc` 对 `/etc/passwd` 中可登录账号的家目录枚举 shell 启动文件（不递归），
只回传元数据与 sha256，不回传正文；最近 7 天有改动同时进入 `persistence.recent`。

网关也可以以**一次性命令**触发（`kind = investigate`）：执行完 ack 回结论摘要，**完整报告走数据面**
（` IVSREP: ` 帧，正文带 `command_id`，网关靠它把报告接回那次命令），本机另留一份
`state/investigations/<topic>.json`。`outcome` 只表示「调查做成了没有」，磁盘紧张/负载高是 `detail`
里的结论；回传失败也不改 `outcome`（查清了就是查清了，通道问题单独说）。需要数据面认识 `IVSREP` 才能入库。

命令被取走后，扫描在**独立任务**里跑（3s 心跳、其它命令认领、采集不受影响）；但 ack 仍是**扫完之后**
才回的 —— 页面上「等待认领」会持续到扫描结束（`disk` 默认 120s、封顶 300s），这是扫描时长的
正常表现，不是命令丢了。日志里看 `event=CommandAccepted`（已接）与
`event=CommandHandled`（已完）两条。
设计取舍见 [`../design/agentd-investigation.md`](../design/agentd-investigation.md)。

### 7.7 单次采集自检（`probe`）

装服务之前先回答一个更早的问题：**这台机器上的库，agentd 到底采不采得到？**
`probe` 就跑**一轮**采集并把结果写成 JSON，不需要注册、不需要网关派活、不用起守护进程。

```bash
# 指定一台库（最常用；缺省端口按域取 5432 / 3306 / 9030 / 9092）
wist-agentd probe pg --addr 127.0.0.1:5432 --password-file /tmp/pg-pw --out ./probe

# 用本机自探（Linux）：自己找 pg / mysql / doris / kafka 候选
wist-agentd probe pg --out ./probe

# 只看自探看到了什么（不连库、不需要凭据）
wist-agentd probe pg --list
wist-agentd probe pg --all --list        # 四个域一起列

# 四个域一起采（自探到几个采几个）
wist-agentd probe pg --all

# Kafka（凭据与协议也可以显式给）
wist-agentd probe kafka --addr 192.0.2.145:30001 \
  --security-protocol SASL_SSL --username wist-probe \
  --password-file /tmp/kafka-pw --ca-file /tmp/ca.pem

# Kafka 消费组：默认只发「总 lag > 1000」的组；白名单里的组全发（即使 lag=0）
wist-agentd probe kafka --addr 192.0.2.145:30001 --group g1,g2
wist-agentd probe kafka --addr 192.0.2.145:30001 --lag-threshold 0 --max-groups 500
```

支持的域：`pg` / `mysql` / `doris` / `kafka`。`--list` 只跑自探并列出候选
（地址 / 凭据 key / 证据 / 置信度 / 可达性与协议），不采集、不读凭据，适合回答「这台机器 agentd 到底看到了什么」。

人读输出先给一行 `summary`（目标数 / 成功数 / 失败数 / 事实数 / **已注册 vs 未注册**指标数 / 候选数），
再逐条列 fact → 指标名。看到 `指标未注册` 就说明采到了但 `wist-metrics` 里没声明
（规范化层会丢弃，属于版本对不上）；Kafka 的组读数会带上 `{group=...,topic=...}` 标签。

落盘的 JSON（默认 `./probe-<域>-<UTC>.json`）里有：域、模式（explicit / discovery）、
每个目标的地址/凭据 key/耗时/attempted/succeeded/failed、`last_error`、`warnings`、
逐条 fact 与它对应的指标（名字/单位/类型）。**密码不读进内存、也不进报告**，
只记 `password_file` 路径与 `password_file_present`。

退出码：`0` = 全部成功（`--list` 时 = 至少有一个候选）；`1` = 采集失败；
`2` = 没找到候选 / 目标（可直接用于脚本门禁，且能与「失败」区分开）。

两个容易踩的点：

* **自探读 `/proc`，只有 Linux 有**。macOS 上 `probe pg` 不带 `--addr` 永远是
  `自探没有找到候选` —— 不是采集坏了，是发现不了；用 `--addr` 指定即可。
* **`--addr` 只在本机运维时用**。守护进程的采集仍然只认「自探 + 网关授权」
  （端点不来自配置/工作单元），这条命令不会改变那个边界。

凭据默认按约定路径读（`/etc/wist-agentd/secrets/<域>/<key>/password`，key 形如
`port-5432`）；`--password-file` 只是本机验证时覆盖它。设计见
[`../design/pg-metrics.md`](../design/pg-metrics.md) §6。

## 8. 验收清单

一键验收（需要 root 的**一次性验收机**，会自动安装→断言→清理）：

```bash
cargo build --release
sudo dev/verify-system-install.sh                 # 定义/自启/running/目录落点/采集输出/崩溃拉起/单实例
sudo dev/verify-system-install.sh --keep          # 保留安装；重启后：
sudo dev/verify-system-install.sh --after-reboot  # 复检“自启 + 仍在跑”
sudo dev/verify-system-install.sh --cleanup       # 清理它装的东西
# 非 root 只看将执行的命令：WIST_VERIFY_DRY_RUN=1 dev/verify-system-install.sh
```

脚本会轮询等服务/目录/锁就绪（launchd、systemd 都是异步拉起进程），**有 FAIL 时保留现场**并自动 dump
诊断（`service status`、`systemctl cat`/`launchctl print`、日志尾部、目录列表、前台直跑输出）。

手工验收（逐条对照，两种方式通用）：

**Linux**

1. `systemctl is-enabled wist-agentd` = `enabled`；
2. `systemctl status wist-agentd` = `active (running)`，`journalctl -u wist-agentd -n 20` 里有启动行
   （`wist-agentd <version> starting: config=... mode=...`）；
3. `sudo kill -9 $(systemctl show -p MainPID --value wist-agentd)` → 5 秒内被拉起（`RestartSec=5`）；
4. `sudo reboot` 后进程自动回来；
5. `journalctl -u wist-agentd --since '10 min ago' | wc -l` 明显低于逐轮打印量级（≈2.3 行/秒）；空闲主机
   应接近心跳频率；
6. 手动再起一个实例（`wist-agentd --config-dir /etc/wist-agentd`）应以 `already running` 退出，
   且不影响正在运行的实例。

**macOS**

1. `launchctl print system/com.dayu-sec.wist-agentd` 有输出且 `state = running`；
2. `sudo kill -9 <pid>` → 10 秒内被拉起（`ThrottleInterval`）；
3. 重启后自动回来；
4. `/var/log/wist-agentd/agentd.err` 与 `/var/lib/wist-agentd/data/wist-records.ndjson` 有内容，
   `sudo newsyslog -nv` 能看到轮转条目；
5. 同 Linux 第 6 条的单实例验收。

## 9. 排障

出问题**先跑 `diagnose`**：它只读地把「配置 → 身份 → 安装/服务 → 控制面连通 → 数据面（上送）→ 本地工作」
各探一遍，每项给 `[OK]/[WARN]/[FAIL]` 与**下一步怎么做**，最后一句总判定；**退出码非零 = 有 FAIL**，
可当脚本/自动化的门禁。它复用守护进程同款判定（生效上送目标、控制面探测），不会工具说一套、进程做一套。

```bash
sudo wist-agentd diagnose          # 人读输出；读 /etc/wist-agentd/* 与 /var/log 需要 root
wist-agentd diagnose --json        # 机器可读：checks[].id/status/hint + summary
wist-agentd diagnose --offline     # 不碰网络，只查本机配置/身份/服务/落点
```

先看**第一条 FAIL**（`结论` 行点了它的名字），再读该项的 `→` 提示（断点已分层：DNS → TCP → TLS（证书主机名/信任） → HTTP/鉴权）。
再对照下表看具体现象：

| 现象 | 原因 / 处理 |
| --- | --- |
| `another wist-agentd instance is already running (lock file: ...)` | 同一 state 目录已有实例。用 `wist-agentd service status`（看 `running=`）或 `lsof <state>/.agentd.lock` 确认；换运行方式前先停旧实例 |
| 服务启动即退出，报 `no enrollment token available` | 还没注册。`wist-agentd enroll --token <token>`（或 `echo <token> \| wist-agentd enroll --token-stdin`）补注册后重启服务 |
| 服务启动即退出，报 `wist-exec was not found ...` | `wist-exec` 不在同目录、或不在 `PATH`、或没有可执行位。`install -m 0755` 两个一起放，或用 `WARP_INSIGHT_EXEC_BIN` 指定 |
| `install` 提示 `warning: config dir ... does not exist` | 首次启动会自动写默认 `agentd.toml`。建议先 `init-config` 并审阅后再启动 |
| `service install` 报权限错误 | 系统级安装需要 root：写 `/etc/systemd/system/` 或 `/Library/LaunchDaemons/` 会 `Permission denied`。用 `sudo` |
| 采不到 `/var/log/xxx` | 权限不足：系统级安装（root）或给二进制授予 Full Disk Access；失败会体现为输入读取失败/暂停 |
| `service install` 提示定义已存在 | 加 `--force` 覆盖；先 `wist-agentd service print` 对比差异 |
| 磁盘被日志吃满 | 调大 `WIST_AGENTD_LOG_HEARTBEAT_SECS`（默认 300s），并确认 macOS 已配 newsyslog / Linux 用 journald |
| 配置或数据写不进去（`Permission denied`） | 系统级部署要 root：配置 `/etc/wist-agentd`、数据 `/var/lib/wist-agentd`、日志 `/var/log/wist-agentd`。非 root 开发请把配置放到非 `/etc` 路径（数据/日志就地，见 §2） |
| 不确定数据写到哪了 | 看启动行的 `run_dir= / state_dir= / log_dir=`（解析后的绝对路径），或 `wist-agentd service status` 的 `root_dir/run_dir/state_dir/log_dir` |
| 想确认跑的是哪份配置/版本 | 启动行 `wist-agentd <version> starting: config=... mode=...`；`wist-agentd service status` 看 `config=` |
| `diagnose` 报 `network.tcp` FAIL（TCP 连不上 `host:443`） | endpoint 不写端口时按 **443** 连，网关可能发布在别的端口（如 3000）。`config.control_plane` 那项会打出**推导出的 `host:port`**；改 endpoint 为 `https://<域名>:<端口>`（或让网关监听 443） |
| `diagnose` 报 `network.tls_cert` FAIL（控制面证书不含 endpoint 主机名） | 网关叶证书是给**另一个主机名**签的（换域名、共享 `identity/` 被另一条部署路径重签、反代 SNI 不对）。dev 栈用 `./dev/setup-domain.sh <域名>` 重签（复用 CA，agent 无需重装）；发布栈把 `WEB_DOMAIN` 设成 endpoint 主机名后跑 `gops sys localize`。也可以把 endpoint 改到证书 SAN 里的主机名；detail 里会打出证书的 `subject` 与 `SAN` |
| `diagnose` 报 `network.control_plane` FAIL 且提到 TLS/证书 | 网关是自签/私有 CA，但本机没配信任锚。把网关 CA 写进 `[control_plane] trust_bundle`（安装脚本会自动填；**公有 CA 的网关不需要**，没配 trust_bundle 不算问题） |
| `diagnose` 报 `identity.terminal` FAIL | 守护进程停在**凭据终态**（被网关明确拒了），已停发控制面请求 —— 这就是「机器哑了好几天没人知道」的形态。按 hint 里的 code 处置（被拒名单 → 先在网关解除；证书身份对不上 → 用一次性 token 重注册）。**一般不需要重装**：守护进程每 5 分钟会自己重试一次，网关一恢复接受即自动清除终态 |
| `diagnose` 报 `uplink.effective` WARN，标题是「待命」 | 网关按「有生效工作 **或** 上送开关打开」且「有上送目标」现算授权，任一条不成立都是待命。到管理面查两处：①「Gateway 信息 → 数据面上送地址与开关」—— 目标在不在、开关开没开；②「采集工作」页 —— 这台有没有派工。补上任一条后下一个上报周期（≤30s）自动开始上送。注意 detail 里那个 `addr` 是**本机配置**的，待命期不生效 |

## 10. 相关文档

- [agentd-service-deployment.md](../design/agentd-service-deployment.md) — 设计说明（服务托管取舍、配置/数据/日志分离理由、日志收敛原理、已知限制）
- [agent-config-schema.md](../design/agent-config-schema.md) — `agentd.toml` 全量字段
- [agentd-architecture.md](../design/agentd-architecture.md) — 模块边界与运行模型
- [agentd-failure-handling.md](../design/agentd-failure-handling.md) — 崩溃恢复与失败隔离
- [log-file-input-spec.md](../design/log-file-input-spec.md) — 日志文件采集（tail/checkpoint/轮转）
