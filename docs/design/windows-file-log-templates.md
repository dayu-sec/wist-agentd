# Windows 文件日志模板（issue #81）

状态：**候选模板**。本文给出可直接转为 `wist-knowledge` 单元 `FileGlob` 来源的路径与读取参数；
`wist-knowledge` 仓库不在本工作区，尚未生成/装载真正的 `windows-base` 单元。Windows v1 仍遵守
[`windows-server-v1-scope.md`](./windows-server-v1-scope.md) §2 #10：**只采显式授权的路径，不做自动发现**。

## 1. 模板

所有目标只接受显式绝对路径或单层 glob；不使用 `**`，不自动回放历史（授权任务的
`startup_position = tail`）。`glob` 的目录级匹配均为 Windows 反斜杠写法，agentd 已兼容 `/` 分隔符。

| 建议单元 / 来源 | target（FileGlob） | multiline | 说明 |
|---|---|---|---|
| IIS W3C 访问日志 `windows-iis-w3c` | `C:\inetpub\logs\LogFiles\W3SVC*\*.log` | `none` | IIS 每个站点一个 `W3SVC<n>` 目录；W3C 一行一条请求。自定义 `LogFile.Directory` 时替换根路径。 |
| SQL Server 错误日志 `windows-sqlserver-errorlog` | `C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\Log\ERRORLOG*` | `none` | 实例名/安装路径可不同，现场需按实例调整；错误日志以时间戳开头，一行一条，堆栈续行目前不折叠，避免把独立记录粘成一条。 |
| Exchange 邮件跟踪 `windows-exchange-message-tracking` | `C:\Program Files\Microsoft Exchange Server\V15\TransportRoles\Logs\MessageTracking\*.log` | `none` | 适用于 Exchange 2013/2016/2019 的默认 `V15` 路径；自定义路径需现场覆盖。 |
| Windows Defender MPLog `windows-defender-mplog` | `C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log` | `none` | 可选，单文件较大且可能持续增长；基线优先用事件日志，仅在需要 Defender 诊断细节时授权，读取可能受 ACL 限制。 |
| DNS Server 调试日志 `windows-dns-debug` | `C:\Windows\System32\Config\dns*.log` | `none` | 需先在 DNS 管理器启用 debug logging；按实际 `LogFile.Path`/文件名调整。 |
| PowerShell Transcript `windows-powershell-transcript` | 无固定默认路径；按 GPO/启动脚本配置填写，例如 `C:\Transcripts\*.txt` | `none` | 仅当管理员显式开启 transcription 并固定目录时使用；不假设每台机器都有。 |

补充参数建议：

- 目录型目标（而不是 `*.log` glob）可设 `suffixes: ["log", "txt"]`；压缩归档
  （`.gz`/`.zip`/`.1`）不要纳入默认采集，避免把归档读成活跃日志。
- `drop_if_contains` 可按现场噪音（如心跳/空行）配置，但要保证不丢掉关键安全字段；不要全局丢弃整类日志。
- 入口编码由现有解码层处理 UTF-8 / UTF-16LE / UTF-16BE / GBK；这些模板不需要额外猜测编码。
- 目录可能需要管理员或 `SeBackupPrivilege`；读不到时保持既有错误分类，不要改成静默空集。

示例（单个知识库单元的 `sources` 形状，供 `wist-knowledge` 采用）：

```json
{
  "sources": [
    {
      "kind": "FileGlob",
      "target": "C:\\inetpub\\logs\\LogFiles\\W3SVC*\\*.log",
      "multiline": "none"
    }
  ]
}
```

## 2. 路径边界（agentd 已补）

- `\\server\share\logs\*.log`（UNC）与 `\\?\C:\very\long\logs\*.log`、`\\?\UNC\...`（扩展长度）
  在 glob 拆分时保留前缀，不把扩展前缀里的 `?` 当通配符。
- `D:\logs\*.log` 与 `D:/logs/*.log` 都会归一成平台路径；显式长文件路径不再误入文件族分支。
- 与 glob 同形的 Windows 路径可被 agentd 的 WorkSpec 折算为输入（盘符绝对路径、UNC、扩展长度）；
  `**`、相对路径、设备命名空间和服务器/共享名里的通配符仍拒绝并报原因。
- 同一路径的不同分隔符形态在 Windows 上会归一到 `PathBuf` 的 `\` 形态；文件身份仍由
  `(卷序列号, 文件索引)` 判定，大小写不敏感的目录枚举不会把同一文件当成两个文件。

**契约跟版**：`wist-contracts 0.24.2` 已发布并接受 Windows 绝对路径（盘符、UNC、扩展长度），
`is_file_target` / `is_glob_path` / `is_explicit_path` / `is_executable_source` 与 agentd 使用
同一判定。agentd 已锁定 0.24.2；网关需升级同版 contract，知识库单元发布前仍需同步依赖；
`wist-validate` 若单独发布也需确认其 contracts 依赖不低于 0.24.2。

## 3. 未做 / 后续

- 日志目录自动发现与「服务配置 → 候选日志目录」推断未实现；若后续做，只能产出候选建议并带失败原因，
  绝不越过显式授权边界。
- 这 6 个模板尚未发布为 `wist-knowledge` 的 active 单元，不能当作 `windows-base` 已有基线。
- 明确区分 missing / permission / sharing_violation：沿用现有文件采集错误分类与测试
  （`tests/missing.rs`、`tests/basic.rs`），本轮新增路径边界测试位于 `glob_match.rs` 与 `control/work.rs`。
