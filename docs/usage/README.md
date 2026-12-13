# wist-agentd 使用帮助（常见问题处理）

出问题先翻这里；安装/配置/命令全量参考 [agentd-install-and-usage.md](./agentd-install-and-usage.md)，
设计取舍 [../design/agentd-service-deployment.md](../design/agentd-service-deployment.md)。
文中 `wist-agentd` 指本机那份二进制。

Windows 制品的发布检查清单（CI 证明不了什么、发布前必须人工确认哪些）：
Windows 办公终端的部署方式（MSI/zip/Intune/SCCM/GPO）、与 ESET 共存的排除项、签名与升级回滚：
代码签名怎么建立（Azure 云签名 / OV·EV 硬件 Token / 自签名，含 CI 接法）：
[code-signing-setup.md](./code-signing-setup.md)。

[windows-deployment-guide.md](./windows-deployment-guide.md)。

[windows-release-checklist.md](./windows-release-checklist.md)。

## 0. 先跑 `diagnose`，再看三条自检

**一屏诊断**：`diagnose` 只读地把「配置 → 身份 → 安装/服务 → 控制面连通 → 数据面（上送）→ 本地工作」
各探一遍，每项给 `[OK]/[WARN]/[FAIL]` 与**下一步怎么做**；**退出码非零 = 有 FAIL**（可当门禁）。
它复用守护进程同款判定，不会工具说一套、进程做一套。

```bash
sudo wist-agentd diagnose          # 人读；读 /etc、/var/log 需要 root
wist-agentd diagnose --json        # 机器可读：checks[].id/status/hint + summary
wist-agentd diagnose --offline     # 不碰网络，只查本机配置/身份/服务/落点
```

先看**第一条 FAIL**，再读该项的 `→` 提示（断点已分层：DNS → TCP → TLS/HTTP/鉴权）；下面三条是更细的自检：

```bash
wist-agentd service status                        # 只读
tail -50 /var/log/wist-agentd/agentd.err          # macOS
journalctl -u wist-agentd -n 50                   # Linux
launchctl print system/com.dayu-sec.wist-agentd   # macOS 平台侧
systemctl status wist-agentd                      # Linux 平台侧
```

| `service status` 字段 | 含义 |
| --- | --- |
| `definition_present` | 定义在不在；`false` = 没托管（前台/`start.sh` 跑的，或已 uninstall） |
| `running` | 单实例锁是否被持有（= 真在跑），比 pidfile 可靠 |
| `bin=` / `exec_bin=` | 都该 `(present)`；缺 `wist-exec` 会让执行类任务全失败 |
| `config=` | 真正在读的那份 `agentd.toml` |
| `root_dir` / `run_dir` / `state_dir` / `log_dir` | 解析后的绝对落点 |
| `logs=` / `check=` | 看日志 / 看平台状态的命令 |

`definition_present=true` + `running=false` → 定义了没跑起来；反过来 → 有人手工在跑（§3.3）。

## 1. 谁在托管它

| 运行方式 | 自启 / 崩溃拉起 | 停止 |
| --- | --- | --- |
| 托管 | ✓ 开机起 | `systemctl stop` / `launchctl bootout system/…`（§1.2） |
| `dev/start.sh` | ✗ | `dev/stop.sh`（日志 `~/.wist-agentd/log/agentd.out`） |
| 前台 | ✗ | Ctrl-C |

四者共用同一 state 目录，靠 `<state_dir>/.agentd.lock` 的 `flock` 互斥：**同时只能一个实例**，
换方式前先停旧的（§2.2）。

### 1.1 只支持系统级托管

agentd 只装**系统级**：Linux 系统 unit（`/etc/systemd/system/wist-agentd.service`）或 upstart job
（`/etc/init/wist-agentd.conf`，CentOS 6 / RHEL 6）、macOS LaunchDaemon
（`/Library/LaunchDaemons/`，launchd 域 `system`），以 root 运行、开机即起。

> 用户级（`systemctl --user` / launchd `gui/<uid>`）已移除，不再支持。

服务管理器**按运行态自动选**：systemd **真的在管这台机器**（PID 1 是 `systemd` 且 `/run/systemd/system` 在）走 systemd；
没有但 `/etc/init` + `initctl` 在就走 upstart；两者都没有时退回写 systemd unit（供 `--no-activate` + CM 分发）。
`service status` 第一行 `platform=` 即是实际选择。

> 判据不是「装没装 `systemctl`」：CentOS 6 / RHEL 6 上可能留着 systemd 的组件，
> 但 PID 1 仍是 upstart —— 那种机器上 `systemctl restart` 必失败（升级会卡在重启并回滚）。

`sudo` 下 uid=0，install.sh 因此一律落到 `system` 域。

### 1.2 平台命令

```bash
launchctl print system/com.dayu-sec.wist-agentd        # 状态
launchctl kickstart -k system/com.dayu-sec.wist-agentd # 重启（定义不动）
launchctl bootout system/com.dayu-sec.wist-agentd      # 停止（下次登录/重启会回来）

systemctl status wist-agentd
systemctl restart wist-agentd
systemctl stop wist-agentd
systemctl disable --now wist-agentd     # 持久停用（重启也不回来）
systemctl reset-failed wist-agentd      # 仅旧版模板需要（§2.2）
journalctl -u wist-agentd -f

initctl status wist-agentd              # CentOS 6 / RHEL 6（upstart）：状态
initctl restart wist-agentd             #  重启（stop + start，stop 要等 5s）
initctl stop wist-agentd                #  停止（定义还在，重启会回来）
tail -f /var/log/wist-agentd/agentd.err
```

`launchctl load/unload` 已废弃 → `bootstrap`/`bootout`；Linux 不必手工 `daemon-reload`，
`service install --force` 会做。upstart 也不需要 `chkconfig`：job 在 `/etc/init` 就随 runlevel 起。

## 2. 常见问题

### 2.1 kill 完又自己回来

托管必然拉起：launchd `KeepAlive`（`ThrottleInterval=10`）、systemd `Restart=always`（`RestartSec=5`）、
upstart `respawn limit unlimited`（固定 `post-stop` 5s 间隔）。

| 目标 | macOS | Linux（systemd） | Linux（upstart） |
| --- | --- | --- | --- |
| 停一会儿 | `launchctl bootout system/…` | `systemctl stop wist-agentd` | `initctl stop wist-agentd`（等 5s） |
| 停且不再自启 | 加 `launchctl disable system/…`（恢复 `enable`） | `systemctl disable --now wist-agentd`（恢复 `enable --now`） | `service uninstall`（job 文件在就自启） |
| 彻底卸载 | `service uninstall` | 同左 | 同左 |
| 只重启 | `launchctl kickstart -k …` | `systemctl restart wist-agentd` | `initctl restart wist-agentd` |

- 只停不 disable：macOS 的 plist 还在 → 下次图形登录重新加载；Linux 的 unit 仍 enabled → **重启机器**会再起。
- 停止是优雅的：`ExitTimeOut=30` / `TimeoutStopSec=30`（先 SIGTERM，30s 后 SIGKILL）。Linux
  `KillMode=control-group` 会连 `wist-exec` 一起收走，未完成的执行由下次启动的 crash recovery 重排。
- 唯一的例外是升级器：Linux 上只要 systemd 真的在管这台机器（PID 1 是 `systemd` 且 `/run/systemd/system` 在），它被拉成独立的瞬态 unit
  （`systemd-run`），不会被这次回收冲掉 —— 否则「换件成功、刚重启」那一步会被连坐杀死，升级会被误判成失败。
  upstart（CentOS 6 / RHEL 6）没有 cgroup 回收，用 `setsid` 分离进程就够。只看 `/run/systemd/system`
  不够：镜像里可能残留这个目录而 PID 1 不是 systemd，`systemd-run` 一跑就失败。
- 升级器日志：systemd 240+ 落 `log_dir/wist-upgrader.log`；更老的 systemd 不认 `append:`，
  日志在 journal（`journalctl -u wist-upgrader-<work_id>`；228+ 还带
  `-t wist-upgrader-<work_id>` 的 tag，219 只能按 unit 名找）。
- `uninstall` 不删配置、state、日志（保留 agent 身份，便于复装）。
- 谁拉起来的：macOS `launchctl blame system/com.dayu-sec.wist-agentd`；
  Linux `systemctl show wist-agentd -p NRestarts`。

### 2.2 日志刷 another wist-agentd instance is already running

同一 state 目录有两个实例（多为手工前台/`start.sh` 那份没停）。表现：`running=true` 且平台侧另有进程，
或托管那份反复起了就退。

```bash
pgrep -fl wist-agentd          # 有几个、各读哪份配置
dev/stop.sh                 # 停掉手工那份
wist-agentd service status | grep running=
```

**Linux 专有（0.33 及更早的模板）**：`StartLimitIntervalSec=60` + `StartLimitBurst=10` 配 `Restart=always`，语义是
60 秒内失败 10 次 → unit 标 `failed` 并**永久放弃拉起**（`start request repeated too quickly`），必须人工
`reset-failed`；launchd 用 `ThrottleInterval` 一直重试，没有这个问题。

新模板改为 `StartLimitIntervalSec=0` + 指数退避（`RestartSteps=5` / `RestartMaxDelaySec=60`）：5s→60s 封顶后
一直重试，磁盘满、网络未就绪这类可恢复故障解除后最迟 60s 自己起来。

**旧模板是一次性迁移，不在产品逻辑里。** 升级只换二进制，`/etc/systemd/system/wist-agentd.service` 不会
自动重写，所以存量机器需要手工（或安装脚本）跑一次：

```bash
sudo systemctl cat wist-agentd | grep -n 'StartLimitBurst'   # 还有输出 = 旧模板
sudo systemctl reset-failed wist-agentd                      # 幂等；清掉 start limit 留下的 failed 态
sudo wist-agentd service install --force                     # 按当前二进制重写定义 + 重建进程
systemctl show wist-agentd -p StartLimitIntervalUSec -p RestartUSec -p RestartSteps -p RestartMaxDelayUSec
```

顺序不能反：`service install --force` 的 `restart` **会被 start limit 拒掉**，所以先 `reset-failed` 再
`install --force`。核对点是 `StartLimitIntervalUSec=0` 且 `RestartSteps=5`（systemd < 254 没有后两项，属正常）。

⚠️ 别删 `.agentd.lock`：文件在但无人持锁是正常的（内核在进程退出时释放），删了会让两个实例都以为自己是唯一实例。

### 2.3 网关看不到这台主机

网关侧 `last_seen_at` 不推进，agentd 日志反复 `status report failed: error sending request for url (https://…)`。
**`Connection refused`（网关没起）与 `CertificateUnknown`（证书被拒）在 agentd 侧是同一句报错**，要两侧对着看：

| 步骤 | 命令 / 位置 | 结论 |
| --- | --- | --- |
| ① 网关可达？ | `curl -sk -o /dev/null -w '%{http_code}\n' https://<网关>/api/v1/agent/install/x86/install.sh` | `200` = 网关在、TLS 可达；否则查网络/DNS/端口 |
| ② 网关拒证？ | 网关日志 grep `CertificateUnknown` / `failed TLS handshake` | 有 → §2.4 |
| ③ 凭据有效？ | 下行一行式看 `credential_status` / `credential_expires_at` | revoked/过期 → §3.2 |
| ④ 本地在跑？ | `service status` 的 `running=` | `false` → §2.2 |

```bash
# admin token 在网关**开发态** home `dev/configs/gateway/wist-gateway.toml`（栈根下；或直接 `./dev/svc.sh token`）的 admin_api_token
curl -sk -H "Authorization: Bearer <token>" https://<网关>/api/v1/admin/agents \
  | python3 -c "import sys,json; [print(a['agent_id'],a['status'],a['last_seen_at'],a['credential_status']) for a in json.load(sys.stdin)['agents']]"
```

`last_seen_at` 在推进（十几秒到几十秒一次）＝上报正常。

⚠️ 别用 `curl --cacert` 的成败下结论：curl 比 agent 用的 rustls 宽松，证书形态不对时也可能测得过。
判据只有网关日志的握手告警，或 §2.4 的 rustls 测试。

### 2.4 网关换证书后全部 agent 掉线

agent 的信任锚（`agentd.toml` 的 `control_plane.trust_bundle`）是**安装那一刻**拿的，网关换证书或换证书
形态后即失效：网关日志刷 `failed TLS handshake … CertificateUnknown`，agent 侧即 §2.3 的报错。

**重跑安装**（重写 `agentd.toml`、带上新锚）：直接粘管理面给的安装命令就行 —— 它钉的是**脚本摘要**，
与证书无关（旧版那套 `--pinnedpubkey` 钉证书指纹，换证书后反而会挡路）：

```bash
# 管理面那条命令的形态；摘要必须用页面给出的值，别自己拼
curl -fsSLk "https://<网关>/api/v1/agent/install/<arch>/install.sh" -o s
shasum -a 256 s     # 与页面命令里的摘要核对一致
sh s
```

⚠️ `dev/re-enroll.sh` 只重写 `enrollment_token`，**不刷新 `trust_bundle`**，换证书后跑它无效。

验证证书是不是合法叶证书（在 wist-gateway 仓库跑，与 agent 同源校验器）：

```bash
cargo test --offline --lib -- --ignored rustls_accepts_gateway_certificate --nocapture
# 默认 <栈根>/dev/configs/gateway/state/admin-tls.crt.pem；可用 WIST_GATEWAY_TLS_CERT / WIST_GATEWAY_TLS_SERVER_NAME 覆盖
```

`rustls ACCEPTS` 才算过；`REJECTS … CaUsedAsEndEntity` = 证书带 `CA:TRUE` 却当叶证书用，须重新生成
（dev 栈的 `dev/start-gateway.sh` 会自动重生成）。

### 2.5 安装脚本报错（摘要不符 / 缺 token）

**`agent package sha256 mismatch`**：下载物与网关记录的摘要不一致（脚本已中止，不覆盖本地安装）。成因都在
网关侧：① "安装包来源地址"与摘要不是同一份制品（如地址指向发布 tarball，摘要来自本地开发二进制）；
② 换了来源地址但摘要没更新。处理：管理面"安装包来源"页把**摘要留空保存一次**（网关按实际缓存回填），
再重新生成安装命令。自查：`shasum -a 256 /tmp/wist-agentd-downloaded` 对比页面显示的 `package_sha256`。

**`Enrollment token:` / `missing WIST_ENROLLMENT_TOKEN`**：命令里的 token 没传进去（只复制了 curl 那段、
没带 `export …ENROLLMENT_TOKEN=<token>`）。脚本认 `WIST_ENROLLMENT_TOKEN` 与旧的
`WARP_INSIGHT_ENROLLMENT_TOKEN` 两个名字，粘上 `export` 那行或在提示符处输入即可。

- ⚠️ 脚本从 **`/dev/tty`** 读提示，`echo <token> | sh install.sh` 这类管道无效；CM/CI 请设环境变量。
- ⚠️ 别把 token 手工写进 `agentd.toml`：注册成功后会自动清掉，手工留着等于长期落盘。

### 2.6 macOS：换二进制后进程起不来，报 Killed: 9

`cp` 覆盖**正在运行**的二进制会把这个路径改坏：老进程还活着，但之后任何 `exec` 它的进程都被内核 SIGKILL。
正确做法（`install.sh` 已这么做）——先写新文件再改名，rename 不动老 inode：

```bash
cp -f wist-agentd.new /usr/local/bin/wist-agentd.new
chmod 0755 /usr/local/bin/wist-agentd.new
mv -f /usr/local/bin/wist-agentd.new /usr/local/bin/wist-agentd
```

已踩：重写一遍二进制（换新 inode），再 `service install --force`。

### 2.7 日志吃满磁盘

先查清楚「是谁占的」，再决定删什么 —— 不要凭感觉删日志：

```bash
wist-agentd investigate disk            # 盘最紧张的那个文件系统：目录/文件/agent 自占
wist-agentd investigate disk --path /var --top 20
wist-agentd investigate disk --json     # 机器可读
```

它给五节：文件系统占用（含 inode）→ 一级目录合计 → 最大的文件 → agent 自己占多少 → 扫描完成度。
只看**第一条 FAIL** 与「一级目录占用 / 最大的文件」两节就能定因；`disk.agent_dirs` 那一节
是「是不是我们自己」—— 它到 1 GiB 就会 WARN。详见
[../design/agentd-investigation.md](../design/agentd-investigation.md)。

已经确认是 agentd 的日志：

- macOS：launchd 不轮转文件，配 `/etc/newsyslog.d/wist-agentd.conf`；Linux（systemd）：journald，额度看
  `/etc/systemd/journald.conf` 的 `SystemMaxUse`，或 `sudo journalctl --vacuum-size=500M`；
  Linux（upstart）：`/var/log/wist-agentd/agentd.{out,err}` 自己涨，配 `/etc/logrotate.d/wist-agentd`
  （`copytruncate`，见安装手册 §7.1）。
- 稳态输出已收敛（变化才打印 + 默认 5 分钟心跳）；调大 `WIST_AGENTD_LOG_HEARTBEAT_SECS`
  （默认 `300`，`0` = 逐轮打印，仅联调）。
- 采集输出 `wist-records.ndjson` 是数据，不受收敛影响，由下游或 logrotate 管。
- 正在写的日志文件**不要手工删**（轮转由 `wist-log` 管，删了进程会继续往已删除的 inode 写，
  空间不会释放）。

### 2.7.1 老内核上直接 `getentropy failed.` / `Aborted`

CentOS 6（kernel 2.6.32）这类**没有 `getrandom(2)`**（Linux 3.17 才有）的机器上，
**0.34.0 及更早**的静态 musl 制品只要触发一次 TLS（`enroll` / 上报 / `diagnose` 的连通性探测）
就会打印 `getentropy failed.` 然后 SIGABRT。这不是配置问题，也不是网络问题。

- **0.34.1+ 已修**：静态 musl 制品提供带 `/dev/urandom` 回退的 `getentropy`（新内核仍走
  `getrandom`）。升级后用 `wist-agentd version` 确认 ≥ 0.34.1，再跑 `wist-agentd diagnose`。
- 旧版本没有绕法：TLS 必须有熵源，只能升级。
- 怎么认：`uname -r` 是 2.6.32 / 3.10 这类；`investigate`（只读）不受影响，只有走 TLS 的命令会中。

### 2.8 采集与落点

**采不到 `/var/log/xxx`**：要系统级安装（root）；macOS 可能还需 Full Disk Access，Linux 看 SELinux / AppArmor
（`dmesg | grep -i denied`、`ausearch -m avc`）。只支持可追加的单个文本文件，见
[../design/log-file-input-spec.md](../design/log-file-input-spec.md)。

**落点**（系统级都要 root；开发机 / 自定义配置目录安装则全在配置目录下）：

```
/etc/wist-agentd/       配置与 tasks
/var/lib/wist-agentd/   数据：run/ state/ data/（采集输出在 data/wist-records.ndjson）
/var/log/wist-agentd/   服务日志（仅 macOS；Linux 进 journald）
```

**确认在跑哪份配置 / 哪个版本**：

```bash
wist-agentd version
wist-agentd service status | grep -E 'config=|bin='
tail -1 /var/log/wist-agentd/agentd.err      # macOS 启动行；Linux：journalctl -u wist-agentd -n 1
# 启动行形如 wist-agentd 0.1.3 starting: config=… mode=managed run_dir=… state_dir=… log_dir=…
```

### 2.8.1 日志树很大（几十万文件）/ 发现慢 / CPU 高

默认 `discovery_mode = "indexed"`：每 tick 只 `stat` 到期目录，变化的目录才 `readdir`，
文件读取按活跃度分级（hot/warm/cool/cold）。日志里每分钟一行 `discovery_metrics`：

```
discovery_metrics rounds=… readdir_calls=… readdir_entries=… avg_entries_per_readdir=… \
  avg_round_ms=… slo_breach=… deferred=…
```

- `avg_round_ms` 持续接近 `scan_tick_budget_ms`（默认 50）：目录太多，一轮扫不完；
- `slo_breach` 非 0：**活跃目录**（下面有文件在长）已经超过 `discovery_slo_ms`（默认 10s）
  没被重列。对策：调大 `scan_tick_budget_ms`（一次多扫几个）或**收窄采集目录**
  （按站点/业务拆 input）；
- `deferred`：本轮因分级被跳过的冷文件数（正常，说明节流在起作用，不是漏采）。

发现为什么能“既快又便宜”：分三层看目录 ——
**活跃**（下面有文件在写）按 `discovery_slo_ms`（默认 10s），
**温**（有已跟踪文件、但近期没写）与祖先链按 60s，
其余**静默**目录退避到 `discovery_max_interval_ms`（默认 30 分钟）。
如果你的新文件会出现在“从未采集过”的目录里，把 `discovery_max_interval_ms` 调小。
（写到 SLO 以下不报错，运行期会夹到 SLO —— 回到旧行为，慢但正确。）

查看现场规模与状态：

```bash
find /home/logs -type f | wc -l                 # 文件数
find /home/logs -type d | wc -l                 # 目录数
du -sh /var/lib/wist-agentd/state/logs         # 索引 + checkpoint 体积
```

临时排障可回退一个版本：`discovery_mode = "legacy"`（整树重扫，旧行为）。

### 2.9 升级被拒：`artifact_invalid`（制品与这台机器不匹配）

升级**拒绝把机器变成混合版本**，所以在换件之前就会失败，页面上写的是 `artifact_invalid`。两种情形：

- **制品不完整**（tarball 漏打了某个件）：自己用 `bash dev/package-agentd.sh` 重打一份，
  它以「三件齐全」为前提，打完还会自己演练一遍；
- **裸包盖在三件套机器上**：网关内置的默认包只有 `wist-agentd`，而机器上已经有
  `wist-exec` / `wist-upgrader` —— 升级只装不删，那两件会留在旧版本。去网关「设置」页把
  「安装包来源地址」指到一份三件齐全的制品。

（摘要校验拦不住这两种：网关按它自己缓存的那份字节算摘要，漏打包的包自己跟自己对得上。）

## 3. 标准操作

### 3.1 升级二进制

A（推荐）：重跑安装命令（校摘要 → 换二进制 → 重写配置 → 重建服务进程）。
B（离线/手工）：先换二进制，再重建。

```bash
# 前提：新版本已解到当前目录（wist-agentd.new / wist-exec.new / wist-upgrader.new）
for b in wist-agentd wist-exec wist-upgrader; do
  cp -f $b.new /usr/local/bin/$b.new
  chmod 0755 /usr/local/bin/$b.new
  mv -f /usr/local/bin/$b.new /usr/local/bin/$b
done
wist-agentd service install --force --bin /usr/local/bin/wist-agentd --config-dir /etc/wist-agentd
wist-agentd version
```

- 三个二进制一起换（版本错配会让执行类任务失败，而升级器本身就是去换 agentd 自己的那个件）；
  `service install --force` 只管定义与进程，不拷贝二进制。
- 别用 `systemctl enable --now` 代替 restart（在已 active 的 unit 上是 no-op，会留旧进程跑旧二进制）。
- 回滚：换回旧二进制 + 重建服务进程；state 是 schema 化 JSON，不丢 checkpoint。
- 全升级链路（取包 → 校验 → 换件 → 重启 → 失败回滚）可在本机一键验：`bash dev/verify-upgrade.sh`
- 发布制品（tarball）自己打：`bash dev/package-agentd.sh` —— 三个件必须同版本、必须一起进包；
  脚本打完会自己演练一遍（把包喂给升级器走一遍取包/验摘要/解包/验证）。
  用法：把它作为网关「设置」页的**安装包来源地址**（绝对路径或 https 链接都行，网关会下载到
  自己的缓存并按缓存那份字节算摘要，摘要不用手抄）。
- **本地升级测试**（打一份能升上去的制品，并给出要填进网关「Agent 升级」表单的三个值）：
  `bash dev/package-local-upgrade.sh [--version <新版本>] [--from <现装版本>]`。
  升级器只前进：目标版本必须比目标机现装的 agentd 新 —— `--version` 会**临时**改 crate 版本构建、
  打完自动还原；`--from` 用真实现装版本再让升级器演练一遍。它打印的「包地址」是**目标 Agent 主机**
  上的绝对路径（升级器直接读本机文件；离线/联调把制品放到目标机）。

C（开发机：就是用**本机刚编出来的**二进制）：`dev/install-local.sh` [--dry-run|--rollback]

```bash
dev/install-local.sh            # 取 target/release → 备份 → 换上 → 重启服务 → 验证
dev/install-local.sh --dry-run  # 只打印将执行的命令
dev/install-local.sh --rollback # 换回最近一次备份
```

- 把上面 A/B 的手工步骤（构建、备份、换 inode、重启、验证）封成一条命令，并补上 A/B 没做的两步：
  **换前备份**（回滚不再依赖“手边还留着旧包”）与**换后按 sha256 核对**。
- 以**普通用户**运行（它自己为需要 root 的步骤提权）：整个脚本以 root 跑会让 `cargo build` 把 `target/` 变成 root 属主。
- 它不下载、不写配置、不碰注册与凭据 —— 升级前后 enrollment 与 state 不变。
- 安装落点固定（系统级）：二进制 `/usr/local/bin`、配置 `/etc/wist-agentd`、日志 `/var/log/wist-agentd`、
  数据 `/var/lib/wist-agentd`。

### 3.2 换网关地址 / 重新注册

| 只变了 | 做法 |
| --- | --- |
| 网关地址 / 证书 | 重跑安装（重写 `endpoint` 与 `trust_bundle`），见 §2.4 |
| 一次性注册 token（凭据失效/被吊销） | `wist-agentd enroll --token <token>` 后重启服务 |
| 网关重装、本机身份作废 | 删 `state/agent_runtime.json` 后重跑安装（重新注册、换发凭据） |

`enroll` 幂等：已注册直接返回 `already enrolled`。

### 3.3 手工跑 → 托管

```bash
dev/stop.sh                       # 必须先停，见 §2.2
sudo wist-agentd service install --bin /usr/local/bin/wist-agentd --config-dir /etc/wist-agentd
wist-agentd service status | grep -E 'definition_present|running='
```

服务自身日志：Linux `journalctl -u wist-agentd`，macOS `/var/log/wist-agentd/agentd.err`；
采集输出在数据目录 `/var/lib/wist-agentd/data/wist-records.ndjson`。

### 3.4 卸载 / 重装

```bash
wist-agentd service uninstall      # 停止 + 删定义
# 按需清理（保留则重装后仍是同一 agent 身份）：
#   /etc/wist-agentd/  /var/lib/wist-agentd/  /var/log/wist-agentd/（仅 macOS）
```

干净重装：再删 `state/agent_runtime.json` 与配置目录，然后重跑安装命令。

### 3.5 给服务设环境变量

服务由 launchd/systemd 拉起，不继承终端环境。

| 平台 | 做法 |
| --- | --- |
| Linux | 写 `<配置目录>/agentd.env`（定义里是 `EnvironmentFile=-…`，一行一个 `KEY=VALUE`）后 `systemctl restart`；系统级即 `/etc/wist-agentd/agentd.env` |
| macOS | 无等价文件（只注入固定 `PATH`）：改 plist 的 `EnvironmentVariables`。注意 `service install --force` 按 bin/config 重渲染，会覆盖手工改动 |

常用项：`WIST_AGENTD_LOG_HEARTBEAT_SECS=600`（§2.7）。

### 3.6 报障要带什么

1. `wist-agentd service status` 全文；
2. `launchctl print …` / `systemctl cat wist-agentd` + `systemctl status`；
3. 服务日志尾部 200 行（`tail -200 …/agentd.err` 或 `journalctl -u wist-agentd -n 200`）；
4. `wist-agentd version` 与启动行；网关侧同时段日志（`failed TLS handshake` / `CertificateUnknown`）；
5. **启动即退出的磁盘满事故**：`sudo dmesg -T | grep 'wist-agentd\['`（致命错误链会镜像到内核环形缓冲；
   那时 journald 自己就写不了盘，journal 里什么都没有是正常的）。

⚠️ 先脱敏：`agentd.toml` 的 `enrollment_token`、`state/agent_runtime.json` 的 `bearer_token` 不外发
（给 `agent_id` / `credential_id` / `credential_expires_at` 够定位）。

## 4. 别这么做

| ❌ | 为什么 |
| --- | --- |
| `kill -9` 当停止服务 | 托管必然拉起；停止只有 bootout / `systemctl stop` |
| 换证书后只跑 `re-enroll.sh` | 不刷新 `trust_bundle`，仍拒收（§2.4） |
| 手工删 `.agentd.lock` | 文件在 ≠ 有人持锁；删了会同时出现两个"唯一实例" |
| 同机跑"托管 + 手工"两份 | 抢同一 state 目录的锁，托管那份反复退出（§2.2） |
| macOS 用 `cp` 覆盖二进制 | 路径被改坏，之后 exec 一律 SIGKILL（§2.6） |
| 改完 plist/unit 直接重启 | 定义没重写：用 `service install --force` |
| 把一次性 token 写进 `agentd.toml` | 注册后本会清掉，手工留着等于长期落盘 |
| `/etc` 下装却不用 sudo | 配置/数据/日志三处都要 root |
| Linux 崩溃循环后 `restart` 报 `start request repeated too quickly` | 该机还是旧版模板（`StartLimitBurst`）：先 `systemctl reset-failed`，再 `service install --force`（§2.2） |
