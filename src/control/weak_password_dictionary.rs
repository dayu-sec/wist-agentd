//! 弱口令字典：`weak-passwords` 调查启动时向网关查最新版本（按 sha256），有新版才拉正文。
//!
//! ## 为什么是“查网关 + 本地缓存”
//!
//! 字典是独立字典库 `wist-weak-passwords` 的制品（经 Center → gwlinkd → 网关环回端点
//! `POST /api/v1/gateway/weak-password-dictionary` 下发；不随 `wist-knowledge` 发布）。
//! agentd 侧没有配置项：每次调查启动时向网关问“现在生效的是哪一版（sha256）”，与本地缓存
//! 不同才下载正文，校验摘要后原子落盘到 `<state_dir>/weak-passwords/<sha256>.txt`。
//!
//! ## 拿不到怎么办（fail-safe）
//!
//! 未入网 / 旧网关（404）/ 网络失败 / 响应坏 → 用**上一份已落盘的缓存**（重启后也还在），
//! 并在报告里明确写出“网关不可达，使用本地缓存”；连缓存都没有 → `Err`，调查把
//! `weak-passwords.accounts` 标成 `Unknown`（**绝不能**把“没字典”读成“没有弱口令”）。

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wist_contracts::API_VERSION_V1;
use wist_shared::time::now_rfc3339;

use crate::config::agent_config::AgentConfig;
use crate::control::enrollment::enrollment_http_client;
use crate::fs_async::{ensure_parent_async, write_json_atomic_async};

/// 与网关约定的 `kind`（网关侧同名常量在 `api/weak_password_dictionary.rs`）。
pub(crate) const POLL_KIND: &str = "weak_password_dictionary";
/// 响应契约版本（与网关同值）。
pub(crate) const SCHEMA_V1: &str = "wist.weak_password_dictionary/v1";
/// 拉字典的超时：它只在调查启动时走一次，允许比心跳类 `:poll` 稍长。
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// 与网关同值的上限（防御性复核：网关已校验过，本地不再让坏数据进内存）。
const MAX_BYTES: usize = 512 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_ENTRY_BYTES: usize = 256;
/// 本地缓存目录（在 `paths.state_dir` 下）。
const CACHE_DIR: &str = "weak-passwords";
const META_FILE: &str = "current.json";

/// 一份可用于比对的弱口令字典。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedDictionary {
    /// `gateway`（本次从网关拉取）或 `cache`（本地缓存；值与网关确认一致或网关不可达）。
    pub source: String,
    /// 字典原文的 sha256（裸 hex），也是它的“版本”。
    pub sha256: String,
    /// 解析后的候选口令（已去重、按原顺序）。
    pub entries: Vec<String>,
    /// 字典原文字节数。
    pub size: usize,
    /// 字典制品版本（`wist-weak-passwords-<版本>` 或包内 manifest）；旧缓存可能缺失。
    pub version: Option<String>,
    /// 给人看的补充说明（如“网关不可达，使用本地缓存”）。
    pub note: Option<String>,
}

/// 本地缓存的元数据。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedMeta {
    sha256: String,
    entries: usize,
    size: usize,
    #[serde(default)]
    version: Option<String>,
    fetched_at: String,
}

/// 发往网关的 `:poll` 请求（与网关 `PollWeakPasswordDictionary` 同一形状）。
#[derive(Debug, Serialize)]
struct PollRequest {
    api_version: &'static str,
    kind: &'static str,
    agent_id: String,
    instance_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    known_sha256: Option<String>,
    requested_at: String,
}

/// 网关响应。**故意不用 `deny_unknown_fields`**（同 `attestation_keys`）：
/// 同版本内网关追加可忽略字段不该让 agentd 整份拒收。
#[derive(Debug, Deserialize)]
struct Returned {
    #[serde(default)]
    schema: String,
    api_version: String,
    kind: String,
    available: bool,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    entries: Option<usize>,
    #[serde(default)]
    size: Option<usize>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    unchanged: bool,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    returned_at: String,
}

/// 解析字典正文：去空行 / `#` 注释 / 首尾空白，按首次出现顺序去重（与网关同一口径）。
pub(crate) fn parse_dictionary(text: &str) -> Result<Vec<String>, String> {
    if text.len() > MAX_BYTES {
        return Err(format!("字典过大：{} 字节（上限 {MAX_BYTES}）", text.len()));
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.len() > MAX_ENTRY_BYTES {
            return Err(format!(
                "第 {} 行过长（{} 字节，上限 {MAX_ENTRY_BYTES}）",
                index + 1,
                trimmed.len()
            ));
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
            if out.len() > MAX_ENTRIES {
                return Err(format!("字典条目超过上限 {MAX_ENTRIES}"));
            }
        }
    }
    if out.is_empty() {
        return Err("字典没有任何有效条目".to_string());
    }
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// 规范化制品版本：去首尾空白，空串当缺失（旧缓存/旧网关没有 version 时不伪造版本）。
pub(crate) fn normalize_version(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn cache_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(CACHE_DIR)
}

fn meta_path(state_dir: &Path) -> PathBuf {
    cache_dir(state_dir).join(META_FILE)
}

/// 读本地缓存；不存在 / 坏 JSON / 摘要不符都返回 `None`（不把坏缓存当字典用）。
fn load_cache(state_dir: &Path) -> Option<ResolvedDictionary> {
    let meta_text = std::fs::read_to_string(meta_path(state_dir)).ok()?;
    let meta: CachedMeta = match serde_json::from_str(&meta_text) {
        Ok(meta) => meta,
        Err(err) => {
            log::warn!("weak password dictionary: invalid cache meta: {err}");
            return None;
        }
    };
    if !is_sha256_hex(&meta.sha256) {
        log::warn!(
            "weak password dictionary: invalid cached sha256 `{}`",
            meta.sha256
        );
        return None;
    }
    let data_path = cache_dir(state_dir).join(format!("{}.txt", meta.sha256));
    let bytes = match std::fs::read(&data_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            log::warn!(
                "weak password dictionary: read cache {} failed: {err}",
                data_path.display()
            );
            return None;
        }
    };
    if bytes.len() > MAX_BYTES {
        log::warn!(
            "weak password dictionary: cached dictionary too large ({} bytes)",
            bytes.len()
        );
        return None;
    }
    if sha256_hex(&bytes) != meta.sha256 {
        log::warn!(
            "weak password dictionary: cached dictionary digest mismatch (expected {})",
            meta.sha256
        );
        return None;
    }
    let text = match String::from_utf8(bytes.clone()) {
        Ok(text) => text,
        Err(_) => {
            log::warn!("weak password dictionary: cached dictionary is not UTF-8");
            return None;
        }
    };
    let entries = match parse_dictionary(&text) {
        Ok(entries) => entries,
        Err(err) => {
            log::warn!("weak password dictionary: invalid cached dictionary: {err}");
            return None;
        }
    };
    Some(ResolvedDictionary {
        source: "cache".to_string(),
        sha256: meta.sha256,
        entries,
        size: bytes.len(),
        version: normalize_version(meta.version.as_deref()),
        note: None,
    })
}

async fn store_cache(
    state_dir: &Path,
    sha256: &str,
    raw: &str,
    entries: &[String],
    version: Option<&str>,
) -> Result<(), String> {
    if !is_sha256_hex(sha256) {
        return Err(format!("invalid dictionary sha256 `{sha256}`"));
    }
    let dir = cache_dir(state_dir);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|err| format!("创建缓存目录 {} 失败：{err}", dir.display()))?;
    let data_path = dir.join(format!("{sha256}.txt"));
    write_raw_atomic_async(&data_path, raw.as_bytes())
        .await
        .map_err(|err| format!("写入缓存 {} 失败：{err}", data_path.display()))?;
    let meta = CachedMeta {
        sha256: sha256.to_string(),
        entries: entries.len(),
        size: raw.len(),
        version: normalize_version(version),
        fetched_at: now_rfc3339(),
    };
    write_json_atomic_async(&meta_path(state_dir), &meta)
        .await
        .map_err(|err| format!("写入缓存元数据失败：{err}"))?;
    // 清掉旧版本的字典文件（只留当前这版；best-effort）。
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        let keep = format!("{sha256}.txt");
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".txt") && name != keep {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
    Ok(())
}

/// 原字节原子写（不能用 `write_bytes_atomic_async`：它会补一个尾随 `\n`，
/// 那会让落盘的字典字节与摘要不再一致）。
async fn write_raw_atomic_async(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    ensure_parent_async(path).await?;
    let tmp_path = path.with_extension("tmp");
    tokio::fs::write(&tmp_path, bytes).await?;
    tokio::fs::rename(&tmp_path, path).await?;
    Ok(())
}

fn fallback(
    cached: Option<ResolvedDictionary>,
    reason: impl Into<String>,
) -> Result<ResolvedDictionary, String> {
    match cached {
        Some(mut cached) => {
            cached.note = Some(format!("{}；使用本地缓存", reason.into()));
            cached.source = "cache".to_string();
            Ok(cached)
        }
        None => Err(reason.into()),
    }
}

/// 向网关查最新字典并落到本地缓存。返回可直接用于比对的字典。
pub(crate) async fn resolve(config: Option<&AgentConfig>) -> Result<ResolvedDictionary, String> {
    let Some(config) = config else {
        return Err("缺少 agent 配置：无法向网关拉取弱口令字典".to_string());
    };
    let state_dir = PathBuf::from(&config.paths.state_dir);
    let cached = load_cache(&state_dir);
    let Some(endpoint) = config
        .control_plane
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return fallback(cached, "未配置控制面地址（control_plane.endpoint）");
    };

    let request = PollRequest {
        api_version: API_VERSION_V1,
        kind: POLL_KIND,
        agent_id: config.agent.agent_id.clone().unwrap_or_default(),
        instance_id: config.agent.instance_name.clone().unwrap_or_default(),
        known_sha256: cached.as_ref().map(|dict| dict.sha256.clone()),
        requested_at: now_rfc3339(),
    };
    let url = format!(
        "{}/api/v1/agent/weak-password-dictionary:poll",
        endpoint.trim_end_matches('/')
    );
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => return fallback(cached, format!("构建控制面客户端失败：{err}")),
    };
    let response = match client
        .post(&url)
        .timeout(FETCH_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => return fallback(cached, format!("请求网关失败：{err}")),
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return fallback(cached, "网关不支持弱口令字典下发（旧网关）");
    }
    if !response.status().is_success() {
        return fallback(cached, format!("网关返回 HTTP {}", response.status()));
    }
    let returned: Returned = match response.json().await {
        Ok(returned) => returned,
        Err(err) => return fallback(cached, format!("网关响应无法解析：{err}")),
    };
    if returned.api_version != API_VERSION_V1 || returned.kind != POLL_KIND {
        return fallback(cached, "网关响应版本/类型不符");
    }
    if !returned.schema.is_empty() && returned.schema != SCHEMA_V1 {
        return fallback(cached, format!("不支持的字典契约版本 {}", returned.schema));
    }
    if !returned.available {
        return fallback(cached, "网关当前没有可用的弱口令字典");
    }
    let Some(remote_sha) = returned
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|value| is_sha256_hex(value))
    else {
        return fallback(cached, "网关响应缺少合法的字典 sha256");
    };

    // 摘要一致 + 本地缓存可读：不需要正文。
    if returned.unchanged {
        if let Some(dict) = cached.as_ref().filter(|dict| dict.sha256 == remote_sha) {
            let mut dict = dict.clone();
            dict.version = normalize_version(returned.version.as_deref()).or(dict.version);
            dict.note = Some("已与网关核对为最新".to_string());
            return Ok(dict);
        }
        // 本地缓存缺失/损坏但网关说 unchanged：当作需要正文，重发一次不带 known_sha256。
        return fetch_content_without_known(config, &url, &request, remote_sha).await;
    }

    let Some(content) = returned.content else {
        return fallback(cached, "网关响应既不是 unchanged 也没有字典正文");
    };
    let bytes = content.as_bytes();
    if bytes.len() > MAX_BYTES {
        return fallback(cached, "网关下发的字典超过大小上限");
    }
    let actual_sha = sha256_hex(bytes);
    if actual_sha != remote_sha {
        return fallback(
            cached,
            format!("字典摘要不符（期望 {remote_sha}，实际 {actual_sha}）"),
        );
    }
    let entries = match parse_dictionary(&content) {
        Ok(entries) => entries,
        Err(err) => return fallback(cached, format!("网关下发的字典非法：{err}")),
    };
    if let Some(expected) = returned.entries
        && expected != entries.len()
    {
        return fallback(
            cached,
            format!(
                "字典条目数不符（网关报 {expected}，实得 {}）",
                entries.len()
            ),
        );
    }
    if let Some(expected) = returned.size
        && expected != bytes.len()
    {
        return fallback(
            cached,
            format!("字典大小不符（网关报 {expected}，实得 {}）", bytes.len()),
        );
    }
    let version = normalize_version(returned.version.as_deref());
    if let Err(err) = store_cache(
        &state_dir,
        &actual_sha,
        &content,
        &entries,
        version.as_deref(),
    )
    .await
    {
        log::warn!("weak password dictionary: cache write failed: {err}");
    }
    log::info!(
        "event=WeakPasswordDictionaryFetched sha256={} entries={} size={}",
        actual_sha,
        entries.len(),
        bytes.len()
    );
    Ok(ResolvedDictionary {
        source: "gateway".to_string(),
        sha256: actual_sha,
        entries,
        size: bytes.len(),
        version,
        note: None,
    })
}

/// 摘要一致但本地缓存缺失（或损坏）时补拉一次正文。
async fn fetch_content_without_known(
    config: &AgentConfig,
    url: &str,
    original: &PollRequest,
    expected_sha: &str,
) -> Result<ResolvedDictionary, String> {
    let Some(client) = enrollment_http_client(config).ok() else {
        return Err("构建控制面客户端失败".to_string());
    };
    let request = PollRequest {
        api_version: API_VERSION_V1,
        kind: POLL_KIND,
        agent_id: original.agent_id.clone(),
        instance_id: original.instance_id.clone(),
        known_sha256: None,
        requested_at: now_rfc3339(),
    };
    let response = match client
        .post(url)
        .timeout(FETCH_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => return Err(format!("请求网关失败：{err}")),
    };
    if !response.status().is_success() {
        return Err(format!("网关返回 HTTP {}", response.status()));
    }
    let returned: Returned = response
        .json()
        .await
        .map_err(|err| format!("网关响应无法解析：{err}"))?;
    if returned.api_version != API_VERSION_V1 || returned.kind != POLL_KIND {
        return Err("网关响应版本/类型不符".to_string());
    }
    if !returned.schema.is_empty() && returned.schema != SCHEMA_V1 {
        return Err(format!("不支持的字典契约版本 {}", returned.schema));
    }
    if !returned.available {
        return Err("网关当前没有可用的弱口令字典".to_string());
    }
    let Some(content) = returned.content else {
        return Err("网关未下发字典正文".to_string());
    };
    let bytes = content.as_bytes();
    if bytes.len() > MAX_BYTES {
        return Err("网关下发的字典超过大小上限".to_string());
    }
    let actual_sha = sha256_hex(bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "字典摘要不符（期望 {expected_sha}，实际 {actual_sha}）"
        ));
    }
    let entries = parse_dictionary(&content).map_err(|err| format!("网关下发的字典非法：{err}"))?;
    let state_dir = PathBuf::from(&config.paths.state_dir);
    let version = normalize_version(returned.version.as_deref());
    if let Err(err) = store_cache(
        &state_dir,
        &actual_sha,
        &content,
        &entries,
        version.as_deref(),
    )
    .await
    {
        log::warn!("weak password dictionary: cache write failed: {err}");
    }
    Ok(ResolvedDictionary {
        source: "gateway".to_string(),
        sha256: actual_sha,
        entries,
        size: bytes.len(),
        version,
        note: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_dedupes_dictionary_lines() {
        let entries = parse_dictionary("# header\n\n123456\npassword\n123456\n").expect("entries");
        assert_eq!(entries, vec!["123456", "password"]);
    }

    #[test]
    fn rejects_empty_and_invalid_dictionaries() {
        assert!(parse_dictionary("").is_err());
        assert!(parse_dictionary("# only\n").is_err());
        assert!(parse_dictionary(&"x".repeat(MAX_ENTRY_BYTES + 1)).is_err());
    }

    #[test]
    fn gateway_response_version_is_optional_and_parsed() {
        let with_version = r#"{
            "api_version": "v1",
            "kind": "weak_password_dictionary",
            "available": true,
            "sha256": "c63d5e4ccc31344d662583cc39ca4bd5bd20517ff1d24501f0c4e0c22d9b722a",
            "entries": 9999,
            "size": 76497,
            "version": "0.1.0",
            "unchanged": true
        }"#;
        let returned: Returned = serde_json::from_str(with_version).expect("parse with version");
        assert_eq!(returned.version.as_deref(), Some("0.1.0"));
        assert!(returned.unchanged);

        // 旧网关没有 version 字段也应能解析（不能因加字段整份拒收）。
        let without_version = r#"{
            "api_version": "v1",
            "kind": "weak_password_dictionary",
            "available": true,
            "sha256": "c63d5e4ccc31344d662583cc39ca4bd5bd20517ff1d24501f0c4e0c22d9b722a",
            "unchanged": true
        }"#;
        let returned: Returned =
            serde_json::from_str(without_version).expect("parse without version");
        assert!(returned.version.is_none());
    }

    #[test]
    fn sha256_helper_is_lowercase_hex_and_filenames_are_validated() {
        assert_eq!(sha256_hex(b"").len(), 64);
        assert!(is_sha256_hex(&sha256_hex(b"x")));
        assert!(!is_sha256_hex("../../etc/passwd"));
        assert!(!is_sha256_hex("abc"));
    }

    #[test]
    fn version_normalization_and_legacy_cache_meta() {
        assert_eq!(normalize_version(Some(" 0.1.0 ")), Some("0.1.0".into()));
        assert_eq!(normalize_version(Some("  ")), None);
        assert_eq!(normalize_version(Some("")), None);
        assert_eq!(normalize_version(None), None);

        let state_dir = std::env::temp_dir().join(format!(
            "wist-weak-dict-legacy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(cache_dir(&state_dir)).expect("cache dir");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        std::fs::write(cache_dir(&state_dir).join(format!("{sha}.txt")), raw)
            .expect("write dictionary");
        // 旧版 current.json 没有 version 字段：仍可读取，版本为 None。
        let legacy = serde_json::json!({
            "sha256": sha,
            "entries": 2,
            "size": raw.len(),
            "fetched_at": "2026-12-26T00:00:00Z",
        });
        std::fs::write(
            meta_path(&state_dir),
            serde_json::to_vec(&legacy).expect("json"),
        )
        .expect("write legacy meta");
        let loaded = load_cache(&state_dir).expect("legacy cache");
        assert!(loaded.version.is_none());

        let entries = parse_dictionary(raw).expect("entries");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime
            .block_on(store_cache(
                &state_dir,
                &sha,
                raw,
                &entries,
                Some(" 0.4.0 "),
            ))
            .expect("store");
        let loaded = load_cache(&state_dir).expect("cache");
        assert_eq!(loaded.version.as_deref(), Some("0.4.0"));
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = socket.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(split) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..split]);
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buf.len() >= split + 4 + content_length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    /// 依次回给定响应的假网关（可多请求）；返回 endpoint 与已记录的请求原文。
    async fn mock_gateway_responses(
        responses: Vec<(u16, String)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&requests);
        tokio::spawn(async move {
            for (status, body) in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let request = read_http_request(&mut socket).await;
                recorded.lock().expect("requests").push(request);
                let reason = if status == 200 { "OK" } else { "ERR" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        (format!("http://{addr}"), requests)
    }

    fn config_for(endpoint: &str, state_dir: &Path) -> AgentConfig {
        AgentConfig::new(
            crate::config::agent_config::AgentSection {
                agent_id: Some("agent-1".to_string()),
                environment_id: None,
                instance_name: Some("inst-1".to_string()),
            },
            crate::config::agent_config::ControlPlaneSection {
                enabled: true,
                endpoint: Some(endpoint.to_string()),
                tls_mode: Some("http".to_string()),
                ..crate::config::agent_config::ControlPlaneSection::default()
            },
            crate::config::agent_config::PathsSection {
                state_dir: state_dir.display().to_string(),
                ..crate::config::agent_config::PathsSection::default()
            },
            crate::config::agent_config::ExecutionSection::default(),
        )
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-weak-dict-resolve-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn body_json(
        raw: &str,
        sha: &str,
        version: Option<&str>,
        available: bool,
        unchanged: bool,
        with_content: bool,
    ) -> String {
        let mut value = serde_json::json!({
            "schema": SCHEMA_V1,
            "api_version": API_VERSION_V1,
            "kind": POLL_KIND,
            "available": available,
            "sha256": sha,
            "entries": 2,
            "size": raw.len(),
            "unchanged": unchanged,
            "returned_at": "2026-12-27T00:00:00Z",
        });
        if let Some(version) = version {
            value["version"] = serde_json::Value::String(version.to_string());
        }
        if with_content {
            value["content"] = serde_json::Value::String(raw.to_string());
        }
        value.to_string()
    }

    #[tokio::test]
    async fn resolve_fetches_from_gateway_and_caches_with_version() {
        let dir = scratch_dir("fetch");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        let body = body_json(raw, &sha, Some("0.1.0"), true, false, true);
        let (endpoint, requests) = mock_gateway_responses(vec![(200, body)]).await;
        let config = config_for(&endpoint, &dir);

        let dict = resolve(Some(&config)).await.expect("resolve");
        assert_eq!(dict.source, "gateway");
        assert_eq!(dict.sha256, sha);
        assert_eq!(dict.entries, vec!["123456", "password"]);
        assert_eq!(dict.version.as_deref(), Some("0.1.0"));
        assert!(dict.note.is_none());

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with("POST /api/v1/agent/weak-password-dictionary:poll "),
            "{}",
            requests[0]
        );
        assert!(requests[0].contains("\"agent_id\":\"agent-1\""));
        assert!(requests[0].contains("\"instance_id\":\"inst-1\""));
        assert!(!requests[0].contains("known_sha256"));

        let cached = load_cache(&dir).expect("cache");
        assert_eq!(cached.sha256, sha);
        assert_eq!(cached.entries, vec!["123456", "password"]);
        assert_eq!(cached.version.as_deref(), Some("0.1.0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resolve_confirms_cached_dictionary_when_gateway_reports_unchanged() {
        let dir = scratch_dir("unchanged");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        let first = body_json(raw, &sha, Some("0.1.0"), true, false, true);
        let second = body_json(raw, &sha, Some("0.2.0"), true, true, false);
        let (endpoint, requests) = mock_gateway_responses(vec![(200, first), (200, second)]).await;
        let config = config_for(&endpoint, &dir);

        resolve(Some(&config)).await.expect("first fetch");
        let dict = resolve(Some(&config)).await.expect("confirm");
        assert_eq!(dict.source, "cache");
        assert_eq!(dict.version.as_deref(), Some("0.2.0"));
        assert_eq!(dict.note.as_deref(), Some("已与网关核对为最新"));

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 2);
        assert!(
            requests[1].contains(&format!("\"known_sha256\":\"{sha}\"")),
            "{}",
            requests[1]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resolve_refetches_content_when_gateway_says_unchanged_without_cache() {
        let dir = scratch_dir("unchanged-no-cache");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        let first = body_json(raw, &sha, Some("0.1.0"), true, true, false);
        let second = body_json(raw, &sha, Some("0.1.0"), true, false, true);
        let (endpoint, requests) = mock_gateway_responses(vec![(200, first), (200, second)]).await;
        let config = config_for(&endpoint, &dir);

        let dict = resolve(Some(&config)).await.expect("refetch");
        assert_eq!(dict.source, "gateway");
        assert_eq!(dict.sha256, sha);
        assert_eq!(dict.entries, vec!["123456", "password"]);
        assert!(load_cache(&dir).is_some());

        let requests = requests.lock().expect("requests");
        assert_eq!(requests.len(), 2);
        assert!(
            !requests[1].contains("known_sha256"),
            "second request must drop known_sha256: {}",
            requests[1]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resolve_falls_back_to_cache_on_gateway_failure() {
        let dir = scratch_dir("fallback");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        let entries = parse_dictionary(raw).expect("entries");
        store_cache(&dir, &sha, raw, &entries, Some("0.1.0"))
            .await
            .expect("seed cache");
        let (endpoint, _requests) = mock_gateway_responses(vec![
            (404, "not found".to_string()),
            (401, "unauthorized".to_string()),
            (500, "boom".to_string()),
            (200, "not json".to_string()),
        ])
        .await;
        let config = config_for(&endpoint, &dir);

        for (expected, label) in [
            ("旧网关", "404"),
            ("HTTP 401", "401"),
            ("HTTP 500", "500"),
            ("网关响应无法解析", "bad json"),
        ] {
            let dict = resolve(Some(&config))
                .await
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_eq!(dict.source, "cache", "{label}");
            assert_eq!(dict.sha256, sha, "{label}");
            assert_eq!(dict.version.as_deref(), Some("0.1.0"), "{label}");
            let note = dict.note.unwrap_or_default();
            assert!(note.contains(expected), "{label}: {note}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resolve_keeps_cache_when_gateway_has_no_dictionary_or_bad_digest() {
        let dir = scratch_dir("bad-payload");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        let entries = parse_dictionary(raw).expect("entries");
        store_cache(&dir, &sha, raw, &entries, Some("0.1.0"))
            .await
            .expect("seed cache");
        let other = "different\n";
        let bad_digest = body_json(other, &sha, Some("9.9.9"), true, false, true);
        let (endpoint, _requests) = mock_gateway_responses(vec![
            (200, body_json(raw, &sha, None, false, false, false)),
            (200, bad_digest),
        ])
        .await;
        let config = config_for(&endpoint, &dir);

        let dict = resolve(Some(&config)).await.expect("unavailable fallback");
        assert_eq!(dict.source, "cache");
        assert!(
            dict.note
                .as_deref()
                .is_some_and(|note| note.contains("没有可用的弱口令字典")),
            "{:?}",
            dict.note
        );
        let dict = resolve(Some(&config)).await.expect("digest fallback");
        assert_eq!(dict.source, "cache");
        assert_eq!(dict.version.as_deref(), Some("0.1.0"));
        assert!(
            dict.note
                .as_deref()
                .is_some_and(|note| note.contains("字典摘要不符")),
            "{:?}",
            dict.note
        );
        assert_eq!(
            load_cache(&dir).expect("cache").version.as_deref(),
            Some("0.1.0")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resolve_without_config_or_cache_fails_loudly() {
        let err = resolve(None).await.expect_err("no config");
        assert!(err.contains("缺少 agent 配置"), "{err}");

        let dir = scratch_dir("no-cache");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let config = config_for(&format!("http://{addr}"), &dir);
        let err = resolve(Some(&config)).await.expect_err("unreachable");
        assert!(err.contains("请求网关失败"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_round_trip_round_trips_and_detects_tampering() {
        let state_dir = std::env::temp_dir().join(format!(
            "wist-weak-dict-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let raw = "123456\npassword\n";
        let sha = sha256_hex(raw.as_bytes());
        let entries = parse_dictionary(raw).expect("entries");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime
            .block_on(store_cache(&state_dir, &sha, raw, &entries, Some("0.1.0")))
            .expect("store");
        let loaded = load_cache(&state_dir).expect("cache");
        assert_eq!(loaded.sha256, sha);
        assert_eq!(loaded.entries, entries);
        assert_eq!(loaded.source, "cache");
        assert_eq!(loaded.version.as_deref(), Some("0.1.0"));

        // 篡改缓存文件：摘要不符 → 不能当字典用。
        std::fs::write(
            cache_dir(&state_dir).join(format!("{sha}.txt")),
            "tampered\n",
        )
        .expect("tamper");
        assert!(load_cache(&state_dir).is_none());
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
