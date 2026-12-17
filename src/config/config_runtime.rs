//! Runtime config loading and mode selection.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use orion_error::{conversion::ToStructError, prelude::*};

use crate::config::agent_config::{AgentConfig, LogFileInputsFile};
use crate::config::validate::validate_config;
use crate::fs_async::write_bytes_atomic_async;
use wist_shared::fs::write_bytes_atomic;
use wist_shared::paths::{AGENTD_CONFIG_FILE, LEGACY_AGENT_CONFIG_FILE};

#[path = "config_runtime_support.rs"]
mod support;

use support::{
    absolutize, apply_path_defaults, default_file_config_text, expand_env_contract, expand_string,
    is_system_config_dir, resolve_paths,
};

/// 系统级部署的配置目录：普通运行、`init-config`、`service install` 的默认值。
#[cfg(not(windows))]
pub const SYSTEM_CONFIG_DIR: &str = "/etc/wist-agentd";
/// 系统级部署的数据根目录：配置在 [`SYSTEM_CONFIG_DIR`] 下时，`run/state/spool` 默认落在这里。
#[cfg(not(windows))]
pub const SYSTEM_DATA_ROOT: &str = "/var/lib/wist-agentd";
/// 系统级部署的日志目录：配置在 [`SYSTEM_CONFIG_DIR`] 下时，agent 日志与采集输出默认落在这里。
#[cfg(not(windows))]
pub const SYSTEM_LOG_DIR: &str = "/var/log/wist-agentd";

/// P0（Windows）：等价位置换成 `%ProgramData%`（服务账户可写、随系统保留、不随用户漫游）。
#[cfg(windows)]
pub const SYSTEM_CONFIG_DIR: &str = r"C:\ProgramData\wist-agentd\conf";
#[cfg(windows)]
pub const SYSTEM_DATA_ROOT: &str = r"C:\ProgramData\wist-agentd";
#[cfg(windows)]
pub const SYSTEM_LOG_DIR: &str = r"C:\ProgramData\wist-agentd\log";

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
pub struct EnsuredConfigFile {
    pub path: PathBuf,
    pub created: bool,
}

pub use crate::error::{ConfigError, ConfigReason};

pub fn load_or_init(config_root: &Path) -> Result<AgentConfig, ConfigError> {
    let ensured = ensure_default_config(config_root)?;
    load_from_path(&ensured.path)
}

pub fn ensure_default_config(config_root: &Path) -> Result<EnsuredConfigFile, ConfigError> {
    fs::create_dir_all(config_root).source_err(
        ConfigReason::Io,
        format!("create config dir {}", config_root.display()),
    )?;
    let config_path = resolve_config_path(config_root);
    let created = if config_path.exists() {
        false
    } else {
        let text = default_file_config_text();
        write_bytes_atomic(&config_path, text.as_bytes()).source_err(
            ConfigReason::Io,
            format!("write config {}", config_path.display()),
        )?;
        true
    };
    Ok(EnsuredConfigFile {
        path: config_path,
        created,
    })
}

pub fn default_config_template() -> String {
    default_file_config_text()
}

pub fn load_from_path(config_path: &Path) -> Result<AgentConfig, ConfigError> {
    let text = fs::read_to_string(config_path).source_err(
        ConfigReason::Io,
        format!("read config {}", config_path.display()),
    )?;
    let text = strip_obsolete_switches(config_path, &text);
    let raw = toml::from_str::<toml::Value>(&text)
        .source_raw_err(ConfigReason::ParseToml, "parse config")?;
    let mut parsed = toml::from_str::<AgentConfig>(&text)
        .source_raw_err(ConfigReason::ParseToml, "parse config")?;
    apply_path_defaults(&mut parsed, config_path, &raw);
    load_file_inputs_from_task_file(&mut parsed, config_path)?;
    let env_resolved = expand_env_contract(parsed)?;
    let path_resolved = resolve_paths(env_resolved, config_path);
    validate_config(&path_resolved)
        .map_err(|err| ConfigReason::Validation.to_err().with_detail(err.code))?;
    Ok(path_resolved)
}

/// 已废弃的**行为开关**：它们都不是“调优”，而是“要不要工作”。
///
/// * 五个发现探针（host / network / endpoint / process / container）与两个子发现
///   （日志目录解析 / Kafka 自探）—— 全部**恒开**；
/// * `[attestation] enforced` —— 计划签发验证**恒强制**，不再有“只记录”模式。
///
/// 为什么不删了了事：这些行已经落在存量配置里（网关早期的初始配置模板挨个写出来），
/// 而对应结构体是 `deny_unknown_fields` 的 —— 不摘掉它们，升级后老机器会直接解析失败、
/// **起不来**。所以加载时把真正的配置行摘掉，并**落盘清理**（注释行不动）。
///
/// 值写 `false` 的会喊一声：行为变了（以前真的关着，现在照样发现 / 照样验签）。
const OBSOLETE_BEHAVIOR_KEYS: &[&str] = &[
    "host_enabled",
    "network_enabled",
    "endpoint_enabled",
    "process_enabled",
    "container_enabled",
    "source_resolve",
    "kafka_discovery",
    "enforced",
];

/// 已废弃的**流记录版本开关**：agentd 自 0.67.1 起恒输出 v2（`wist.host_flow/v2` /
/// `wist.nic_flow/v2`），`[telemetry.flows] record_version` 不再可配。
///
/// 存量配置里可能写过 `record_version = "v2"`（或 `"v1"`）；不摘掉会让 `deny_unknown_fields`
/// 直接拒收旧配置，升级后机器起不来。只摘合法旧值，写错的仍留给解析报错。
const OBSOLETE_FLOW_KEYS: &[&str] = &["record_version"];

fn strip_obsolete_switches(config_path: &Path, text: &str) -> String {
    let Some((stripped, removed_keys, wrote_false)) = rewritten_text_without_obsolete_keys(text)
    else {
        return text.to_string();
    };
    // 清理失败**不能**阻断启动：配置文件可能是只读挂载（/etc 常见）。
    // 内存里的文本已经干净了，本次启动照常进行，只是每次启动都会再试一次。
    if let Err(err) = write_bytes_atomic(config_path, stripped.as_bytes()) {
        log::warn!(
            "config {}: 无法清理已废弃的开关行（以内存内的配置继续启动）：{err}",
            config_path.display()
        );
        return stripped;
    }
    log_obsolete_switches(config_path, &removed_keys, wrote_false);
    stripped
}

async fn strip_obsolete_switches_async(config_path: &Path, text: String) -> String {
    let Some((stripped, removed_keys, wrote_false)) = rewritten_text_without_obsolete_keys(&text)
    else {
        return text;
    };
    if let Err(err) = write_bytes_atomic_async(config_path, stripped.as_bytes()).await {
        log::warn!(
            "config {}: 无法清理已废弃的开关行（以内存内的配置继续启动）：{err}",
            config_path.display()
        );
        return stripped;
    }
    log_obsolete_switches(config_path, &removed_keys, wrote_false);
    stripped
}

fn log_obsolete_switches(config_path: &Path, removed_keys: &[&str], wrote_false: bool) {
    let keys = removed_keys.join(",");
    if wrote_false {
        log::warn!(
            "event=ObsoleteSwitchRemoved config={} keys={keys} detail=\"旧的 false 不再生效：发现探针恒开、签发验证恒强制、流记录恒为 v2\"",
            config_path.display()
        );
    } else {
        log::info!(
            "event=ObsoleteSwitchRemoved config={} keys={keys} detail=\"发现探针恒开、签发验证恒强制、流记录恒为 v2\"",
            config_path.display()
        );
    }
}

/// 去掉已废弃的开关行。
///
/// 返回新文本 + 被删的键名 + 是否有旧值写了 `false`；不改就是 `None`（没有这些键）。
/// 纯字符串操作，方便单测：除被删的那几行以外，其余字节（包括空行、行尾换行、CRLF）
/// **原样保留**。
fn rewritten_text_without_obsolete_keys(text: &str) -> Option<(String, Vec<&'static str>, bool)> {
    let mut removed_keys: Vec<&'static str> = Vec::new();
    let mut wrote_false = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim();
        let matched = (!trimmed.starts_with('#'))
            .then(|| trimmed.split_once('='))
            .flatten()
            .and_then(|(key, value)| {
                let key = key.trim();
                OBSOLETE_BEHAVIOR_KEYS
                    .iter()
                    .copied()
                    .chain(OBSOLETE_FLOW_KEYS.iter().copied())
                    .find(|known| *known == key)
                    .map(|known| (known, value))
            });
        let Some((key, value)) = matched else {
            out.push_str(body);
            out.push_str(newline);
            continue;
        };
        let value = value.split('#').next().unwrap_or("").trim();
        let obsolete = if OBSOLETE_BEHAVIOR_KEYS.contains(&key) {
            // 值不是布尔就留着：让它像以前一样在解析阶段报错，而不是被静默吞掉。
            match value {
                "true" => Some(false),
                "false" => Some(true),
                _ => None,
            }
        } else {
            // 旧流记录版本只接受字面值 v1/v2（可带引号）；非法值留给解析报错。
            let bare = value
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            matches!(bare.as_str(), "v1" | "v2" | "1" | "2").then_some(false)
        };
        let Some(is_false) = obsolete else {
            out.push_str(body);
            out.push_str(newline);
            continue;
        };
        if !removed_keys.contains(&key) {
            removed_keys.push(key);
        }
        wrote_false |= is_false;
    }
    (!removed_keys.is_empty()).then_some((out, removed_keys, wrote_false))
}

/// 配置目录在 `/etc` 下时，数据默认根目录（供 `init-config` 提示使用）。
pub fn system_data_root_for(config_dir: &Path) -> Option<PathBuf> {
    is_system_config_dir(config_dir).then(|| PathBuf::from(SYSTEM_DATA_ROOT))
}

/// 若声明了 `[telemetry.logs] file_inputs_file`，从该外置任务清单加载 `file_inputs`。
///
/// 任务清单路径相对本配置文件解析（支持 `${ENV}` 展开），与内联
/// `[[telemetry.logs.file_inputs]]` 互斥：同时出现时拒绝加载，避免来源不明。
fn load_file_inputs_from_task_file(
    config: &mut AgentConfig,
    config_path: &Path,
) -> Result<(), ConfigError> {
    let Some(raw_path) = config.telemetry.logs.file_inputs_file.take() else {
        return Ok(());
    };
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let task_path = absolutize(config_dir, &expand_string(raw_path)?);
    let text = fs::read_to_string(&task_path).source_err(
        ConfigReason::Io,
        format!("read file_inputs_file {}", task_path.display()),
    )?;
    if !config.telemetry.logs.file_inputs.is_empty() {
        return Err(ConfigReason::Validation.to_err().with_detail(format!(
            "file_inputs_file {} conflicts with inline [[telemetry.logs.file_inputs]]; declare one or the other",
            task_path.display()
        )));
    }
    let tasks = toml::from_str::<LogFileInputsFile>(&text).source_raw_err(
        ConfigReason::ParseToml,
        format!("parse file_inputs_file {}", task_path.display()),
    )?;
    config.telemetry.logs.file_inputs = tasks.file_inputs;
    Ok(())
}

pub fn resolve_config_path(config_root: &Path) -> PathBuf {
    let preferred = config_root.join(AGENTD_CONFIG_FILE);
    if preferred.is_file() {
        return preferred;
    }

    let legacy = config_root.join(LEGACY_AGENT_CONFIG_FILE);
    if legacy.is_file() {
        return legacy;
    }

    preferred
}

pub async fn load_or_init_async(config_root: &Path) -> Result<AgentConfig, ConfigError> {
    let ensured = ensure_default_config_async(config_root).await?;
    load_from_path_async(&ensured.path).await
}

pub async fn ensure_default_config_async(
    config_root: &Path,
) -> Result<EnsuredConfigFile, ConfigError> {
    tokio::fs::create_dir_all(config_root).await.source_err(
        ConfigReason::Io,
        format!("create config dir {}", config_root.display()),
    )?;
    let config_path = resolve_config_path(config_root);
    let created = match tokio::fs::metadata(&config_path).await {
        Ok(_) => false,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let text = default_file_config_text();
            write_bytes_atomic_async(&config_path, text.as_bytes())
                .await
                .source_err(
                    ConfigReason::Io,
                    format!("write config {}", config_path.display()),
                )?;
            true
        }
        Err(err) => {
            return Err(StructError::builder(ConfigReason::Io)
                .detail(format!("stat config {}", config_path.display()))
                .source_std(err)
                .finish());
        }
    };
    Ok(EnsuredConfigFile {
        path: config_path,
        created,
    })
}

pub async fn load_from_path_async(config_path: &Path) -> Result<AgentConfig, ConfigError> {
    let text = tokio::fs::read_to_string(config_path).await.source_err(
        ConfigReason::Io,
        format!("read config {}", config_path.display()),
    )?;
    let text = strip_obsolete_switches_async(config_path, text).await;
    let raw = toml::from_str::<toml::Value>(&text)
        .source_raw_err(ConfigReason::ParseToml, "parse config")?;
    let mut parsed = toml::from_str::<AgentConfig>(&text)
        .source_raw_err(ConfigReason::ParseToml, "parse config")?;
    apply_path_defaults(&mut parsed, config_path, &raw);
    load_file_inputs_from_task_file_async(&mut parsed, config_path).await?;
    let env_resolved = expand_env_contract(parsed)?;
    let path_resolved = resolve_paths(env_resolved, config_path);
    validate_config(&path_resolved)
        .map_err(|err| ConfigReason::Validation.to_err().with_detail(err.code))?;
    Ok(path_resolved)
}

async fn load_file_inputs_from_task_file_async(
    config: &mut AgentConfig,
    config_path: &Path,
) -> Result<(), ConfigError> {
    let Some(raw_path) = config.telemetry.logs.file_inputs_file.take() else {
        return Ok(());
    };
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let task_path = absolutize(config_dir, &expand_string(raw_path)?);
    let text = tokio::fs::read_to_string(&task_path).await.source_err(
        ConfigReason::Io,
        format!("read file_inputs_file {}", task_path.display()),
    )?;
    if !config.telemetry.logs.file_inputs.is_empty() {
        return Err(ConfigReason::Validation.to_err().with_detail(format!(
            "file_inputs_file {} conflicts with inline [[telemetry.logs.file_inputs]]; declare one or the other",
            task_path.display()
        )));
    }
    let tasks = toml::from_str::<LogFileInputsFile>(&text).source_raw_err(
        ConfigReason::ParseToml,
        format!("parse file_inputs_file {}", task_path.display()),
    )?;
    config.telemetry.logs.file_inputs = tasks.file_inputs;
    Ok(())
}

#[cfg(test)]
#[path = "config_runtime_tests.rs"]
mod tests;
