//! systemd unit 渲染（Linux 常驻托管）。
//!
//! 关键取舍：
//! - `Type=simple` + 前台进程：agentd 不做 double-fork，PID 1 直接跟踪主进程。
//! - `Restart=always`：常驻进程正常/异常退出都拉起；`systemctl stop` 不会触发重启。
//! - 重启风暴靠**指数退避**压，不靠 start limit：`StartLimitIntervalSec=0` 关掉
//!   “限流窗口内失败 N 次即标记 failed 并放弃拉起”，再用 `RestartSteps` /
//!   `RestartMaxDelaySec` 把重启间隔从 `RestartSec` 指数拉到上限。外部故障（磁盘满、
//!   网络未就绪）解除后必须能自己回来，不能等人工 `reset-failed`。
//!   单实例锁冲突虽然也可恢复（前任退出后新进程就能起），同样按退避重试。
//! - `EnvironmentFile=-...`（前导 `-` 表示文件可缺失）：只放长期环境变量；
//!   一次性注册 token 走命令行（`service install --enrollment-token` / `enroll --token`），不落盘。
//! - `KillMode=control-group`（systemd 默认）：stop 时连 `wist-exec` 子进程一起收走，
//!   未完成的执行由下次启动的 crash recovery 重新排队。
//! - `NoNewPrivileges=true`：只禁止提权，不降权；agent 仍需 root 读受限日志路径。

use std::path::PathBuf;

use crate::error::AgentdResult;
use crate::service::{SERVICE_NAME, SERVICE_NOFILE_LIMIT, ServiceSpec};

const SYSTEM_UNIT_DIR: &str = "/etc/systemd/system";
const UNIT_FILE_NAME: &str = "wist-agentd.service";

/// unit 文件落盘路径（系统级）。
pub fn unit_path() -> AgentdResult<PathBuf> {
    Ok(PathBuf::from(SYSTEM_UNIT_DIR).join(UNIT_FILE_NAME))
}

/// 渲染 unit 文本。
///
/// 所有写进 unit 的路径都经过 [`systemd_arg`] 处理：含空格/引号/`%`/`$` 的路径会被引号包裹并转义，
/// 避免路径里的空白把一条指令拆成两条，或 `%`/`$` 被 systemd 当成 specifier / 变量展开。
pub fn unit_text(spec: &ServiceSpec) -> String {
    let wanted_by = "multi-user.target";
    let mut text = String::new();
    text.push_str("[Unit]\n");
    text.push_str("Description=wist agent daemon (edge controller)\n");
    text.push_str("Documentation=https://github.com/dayu-sec/wist-agentd\n");
    text.push_str("After=network-online.target\n");
    text.push_str("Wants=network-online.target\n");
    // 关掉 start limit：`StartLimitIntervalSec=60` + `StartLimitBurst=10` 配 `Restart=always`
    // 的语义是「限流窗口内失败 N 次 → 标记 failed → **永久放弃拉起**」。它假定失败都是
    // 「单实例锁冲突」这种配置性错误，但真正的高频场景是磁盘满 / 网络未就绪这类**可恢复的
    // 外部故障**——故障解除后服务必须自己回来，否则就变成静默躺死（现场：盘满 8 天没人发现）。
    // 退避由 [Service] 的 `RestartSteps` / `RestartMaxDelaySec` 负责。
    text.push_str("StartLimitIntervalSec=0\n");
    text.push('\n');
    text.push_str("[Service]\n");
    text.push_str("Type=simple\n");
    text.push_str(&format!(
        "ExecStart={} --config-dir {}\n",
        systemd_arg(&spec.bin.display().to_string()),
        systemd_arg(&spec.config_dir.display().to_string())
    ));
    text.push_str(&format!(
        "EnvironmentFile=-{}\n",
        systemd_arg(&spec.env_file().display().to_string())
    ));
    text.push_str("Restart=always\n");
    text.push_str("RestartSec=5\n");
    // 退避序列 5s → 10s → 20s → 40s → 60s，之后封顶：既压住重启风暴（失败期间不会每 5s
    // 刷一轮 journal），又不会永久放弃（故障解除后最迟 60s 自动拉起）。
    // 这两项需要 systemd >= 254；更老的版本（如 Ubuntu 22.04 / 249）忽略它们、退化成固定
    // 5s 重试，仍然能自愈，只是失败期间日志更吵。选择无条件渲染而不是探测版本，是因为
    // `unit_text` 是纯函数（`service print --for systemd` 可能在没有 systemd 的机器上跑）。
    text.push_str("RestartSteps=5\n");
    text.push_str("RestartMaxDelaySec=60\n");
    text.push_str("KillSignal=SIGTERM\n");
    text.push_str("KillMode=control-group\n");
    text.push_str("TimeoutStopSec=30\n");
    text.push_str(&format!("SyslogIdentifier={SERVICE_NAME}\n"));
    text.push_str("StandardOutput=journal\n");
    text.push_str("StandardError=journal\n");
    text.push_str(&format!("LimitNOFILE={SERVICE_NOFILE_LIMIT}\n"));
    text.push_str("NoNewPrivileges=true\n");
    text.push('\n');
    text.push_str("[Install]\n");
    text.push_str(&format!("WantedBy={wanted_by}\n"));
    text
}

/// 把一个路径写成 systemd 指令参数：普通路径原样输出（可读），需要时加引号并转义。
///
/// systemd 的规则：双引号内 `\\` `\"` 需转义，`%` 是 specifier 前缀（写成 `%%`），
/// `$` 会做变量展开（写成 `$$`）。
pub(super) fn systemd_arg(value: &str) -> String {
    let plain = value.chars().all(|ch| {
        ch.is_ascii_alphanumeric()
            || matches!(ch, '/' | '.' | '-' | '_' | ':' | '@' | '+' | '=' | ',')
    });
    if plain {
        return value.to_string();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' => quoted.push_str("$$"),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_path_uses_the_system_dir() {
        assert_eq!(
            unit_path().expect("unit path"),
            PathBuf::from("/etc/systemd/system/wist-agentd.service")
        );
    }

    #[test]
    fn systemd_arg_leaves_ordinary_paths_untouched() {
        assert_eq!(
            systemd_arg("/usr/local/bin/wist-agentd"),
            "/usr/local/bin/wist-agentd"
        );
        assert_eq!(systemd_arg("/etc/wist-agentd"), "/etc/wist-agentd");
    }

    #[test]
    fn systemd_arg_quotes_and_escapes_special_characters() {
        assert_eq!(systemd_arg("/opt/my app/bin"), "\"/opt/my app/bin\"");
        assert_eq!(systemd_arg("/a%i/bin"), "\"/a%%i/bin\"");
        assert_eq!(systemd_arg("/a$HOME/bin"), "\"/a$$HOME/bin\"");
        assert_eq!(systemd_arg("/a\"b"), "\"/a\\\"b\"");
        assert_eq!(systemd_arg("/a\\b"), "\"/a\\\\b\"");
    }
}
