//! 审批人签发公钥（信任锚）的下发：从网关拉取 → 落到本地目录 → 验签只读本地。
//!
//! ## 为什么需要自动下发
//!
//! `db.provision.apply` 这类计划**必须**由审批人私钥外签；agentd 只信本地锚。锚只写在
//! `agentd.toml` 里时，每台机器（以及每次换钥匙）都要人肉 `scp + vim + 重启`。现在：
//!
//! - 运维在网关登记一次审批公钥（`/api/v1/admin/approver-keys`）；
//! - agentd 周期性拉取 → 原子写到 `<config-dir>/attestation/keys/<key_id>.pem`；
//! - **验签路径只读这两个本地来源**（配置 + 该目录），不做网络 I/O。
//!
//! ## 安全边界
//!
//! 只有公开信息（SPKI PEM）；只下发未吊销的锚；吊销后下一次拉取会删掉本地文件。
//! 被控网关本来就能经升级通道下发任意二进制（同一威胁模型），这条通道不降低现有安全等级。
//! 运维在 `agentd.toml` 里显式钉死的同名 `key_id` **优先**，自动同步盖不掉它。
//!
//! ## 拿不到怎么办（fail-safe）
//!
//! 未入网 / 旧网关（404）/ 网络失败 / 响应坏 → 保留本地已有的锚（上次同步的结果或人工放置的），
//! 不清空、不报错。空集（网关上一把锚都没有）是合法答案：清掉本目录下所有托管文件。

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use wist_contracts::API_VERSION_V1;
use wist_shared::time::now_rfc3339;

use crate::config::agent_config::AgentConfig;
use crate::control::enrollment::enrollment_http_client;
use crate::exec::attestation::{MAX_PUBLIC_KEY_PEM_BYTES, parse_ed25519_public_key_pem};

/// 与网关约定的 `kind`（网关侧同名常量在 `api/attestation_keys.rs`）。
const POLL_KIND: &str = "attestation_keys";

/// 响应契约版本（与网关 `api/attestation_keys.rs::SCHEMA_V1` **同一个字符串**）。
///
/// 规则：同版本内未知字段一律忽略（允许网关加诊断信息）；**未知版本 fail-closed** ——
/// 因为新版本可能携带改变信任判定的语义（有效期 / 吐销列表 / 算法）。
/// golden 夹具：`tests/fixtures/attestation_keys_response_v1.json`（网关侧同名）。
const SCHEMA_V1: &str = "wist.attestation_keys/v1";
/// 拉取超时：与其它 `:poll` 同量级（不能吃掉 3s 的主循环 tick）。
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// 与网关/验签侧同一个上限。
const MAX_KEYS: usize = 32;
/// 目录里托管凭据的文件后缀（其余文件一律不碰）。
const KEY_EXT: &str = "pem";

/// 网关托管的锚目录（config-dir 下，与 `plan-anchor-distribution.md` 一致）。
pub fn keys_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("attestation").join("keys")
}

fn key_path(dir: &Path, key_id: &str) -> PathBuf {
    dir.join(format!("{key_id}.{KEY_EXT}"))
}

/// 拉一次并应用。`Some(n)` = 应用了 n 把锚；`None` = 这一拍没拿到可用结果（保留现状）。
pub(crate) async fn refresh(config: &AgentConfig, dir: &Path) -> Option<usize> {
    let endpoint = config.control_plane.endpoint.as_deref()?;
    let agent_id = config.agent.agent_id.as_deref()?;
    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            log::warn!("attestation keys: failed to build client: {err}");
            return None;
        }
    };
    let url = format!(
        "{}/api/v1/agent/attestation-keys:poll",
        endpoint.trim_end_matches('/')
    );
    let request = serde_json::json!({
        "api_version": API_VERSION_V1,
        "kind": POLL_KIND,
        "agent_id": agent_id,
        "instance_id": instance_id,
        "requested_at": now_rfc3339(),
    });
    let response = match client
        .post(&url)
        .timeout(FETCH_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => {
            log::warn!("attestation keys: request {url} failed: {err}");
            return None;
        }
    };
    // 旧网关没这个端点：等同「这个部署不下发锚」，保留本地已有锚（配置 / 人工放置）。
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        log::debug!("attestation keys: gateway has no {url} (old gateway), skipping");
        return None;
    }
    if !response.status().is_success() {
        log::warn!("attestation keys: HTTP {} from {url}", response.status());
        return None;
    }
    let returned: Returned = match response.json().await {
        Ok(returned) => returned,
        Err(err) => {
            log::warn!("attestation keys: invalid response from {url}: {err}");
            return None;
        }
    };
    if returned.api_version != API_VERSION_V1 || returned.kind != POLL_KIND {
        log::warn!(
            "attestation keys: unexpected response (api_version={:?} kind={:?}) from {url}",
            returned.api_version,
            returned.kind
        );
        return None;
    }
    // 缺失 schema = v1（兼容尚未带本字段的网关）；未知版本一律不应用，保留本地已有锚。
    if !returned.schema.is_empty() && returned.schema != SCHEMA_V1 {
        log::warn!(
            "attestation keys: unsupported schema {:?} from {url}（fail-closed：保留本地已有锚）",
            returned.schema
        );
        return None;
    }
    let returned_at = returned.returned_at.clone();
    apply(dir, returned.keys, &returned_at).await
}

/// 把一份锚集合应用到本地目录：先校验，再全部写入，最后删掉不在集合里的托管文件。
///
/// 写失败时**不删**旧文件（避免半应用状态）；校验失败的单项**丢弃**（不让一把坏锚拖垮全部）。
async fn apply(dir: &Path, keys: Vec<ReturnedKey>, returned_at: &str) -> Option<usize> {
    let mut accepted: Vec<(String, String)> = Vec::new();
    for key in keys {
        if accepted.len() >= MAX_KEYS {
            log::warn!("event=AttestationKeysCapped cap={MAX_KEYS}");
            break;
        }
        let key_id = key.key_id.trim().to_string();
        if !is_valid_key_id(&key_id) {
            log::warn!("event=AttestationKeyDropped key_id={key_id:?} detail=invalid-key-id");
            continue;
        }
        if key.public_key.len() as u64 > MAX_PUBLIC_KEY_PEM_BYTES {
            log::warn!("event=AttestationKeyDropped key_id={key_id} detail=oversized");
            continue;
        }
        if parse_ed25519_public_key_pem(&key.public_key).is_err() {
            log::warn!("event=AttestationKeyDropped key_id={key_id} detail=not-ed25519-spki-pem");
            continue;
        }
        if accepted.iter().any(|(known, _)| known == &key_id) {
            continue;
        }
        accepted.push((key_id, key.public_key));
    }

    if let Err(err) = tokio::fs::create_dir_all(dir).await {
        log::warn!(
            "event=AttestationKeysDirFailed dir={} detail={err}",
            dir.display()
        );
        return None;
    }
    // 公开信息，但目录仍然只给 root 写：0644 文件 + 0755 目录（agentd 以 root 跑）。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).await;
    }

    for (key_id, pem) in &accepted {
        if let Err(err) = write_atomic(&key_path(dir, key_id), pem.as_bytes()).await {
            log::warn!(
                "event=AttestationKeyWriteFailed key_id={key_id} detail={err}（本轮不删除旧文件）"
            );
            return None;
        }
    }

    // 删除不在集合里的托管锚 —— 这就是「网关吊销 → agent 不再信任」的传导路径。
    let removed = match remove_stale(dir, &accepted).await {
        Ok(removed) => removed,
        Err(err) => {
            log::warn!(
                "event=AttestationKeysCleanupFailed dir={} detail={err}",
                dir.display()
            );
            0
        }
    };

    log::info!(
        "event=AttestationKeysApplied keys={} removed={removed} returned_at={returned_at}",
        accepted.len()
    );
    Some(accepted.len())
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("{KEY_EXT}.tmp"));
    tokio::fs::write(&tmp, bytes).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).await?;
    }
    tokio::fs::rename(&tmp, path).await
}

/// 删掉目录里的 `*.pem` 中不在 `accepted` 里的那些。
async fn remove_stale(dir: &Path, accepted: &[(String, String)]) -> std::io::Result<usize> {
    let mut entries = tokio::fs::read_dir(dir).await?;
    let mut removed = 0usize;
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some(KEY_EXT) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if accepted.iter().any(|(key_id, _)| key_id == stem) {
            continue;
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => removed += 1,
            Err(err) => log::warn!(
                "event=AttestationKeyRemoveFailed path={} detail={err}",
                path.display()
            ),
        }
    }
    Ok(removed)
}

/// 文件名就是 `key_id`：只允许不会逃出目录的 ASCII 字符。
fn is_valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 128
        && key_id != "."
        && key_id != ".."
        && key_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

// 响应**故意不用 `deny_unknown_fields`**：网关后续加字段（本端点就刚加过 `fingerprint`）
// 不应让旧 agentd 整份拒掉 —— 那会让「自动下发」静默失效，而这里没有别的验证手段。
// 请求侧（网关）仍然严格：那是我们自己的报文，多了字段就是 bug。
#[derive(Debug, Deserialize)]
struct Returned {
    /// 响应契约版本；缺失视为 v1（旧网关）。
    #[serde(default)]
    schema: String,
    api_version: String,
    kind: String,
    #[serde(default)]
    keys: Vec<ReturnedKey>,
    /// 网关回的时间戳（审计用）。
    #[serde(default)]
    returned_at: String,
}

#[derive(Debug, Deserialize)]
struct ReturnedKey {
    key_id: String,
    public_key: String,
    /// 网关给的指纹：只做诊断，不参与信任判定（信任只看 PEM 本身）。
    #[serde(default)]
    #[allow(dead_code)]
    fingerprint: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::agent_config::{
        AgentConfig, AgentSection, ControlPlaneSection, ExecutionSection, PathsSection,
    };

    /// 只回一次响应的假网关（与 `exporter_policy` 同一套思路）。
    async fn mock_gateway(status: u16, body: String) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let read = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .expect("read");
            let request = String::from_utf8_lossy(&buf[..read]).to_string();
            let reason = if status == 200 { "OK" } else { "ERR" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes())
                .await
                .expect("write");
            request
        });
        (format!("http://{addr}"), handle)
    }

    fn config_for(endpoint: &str, state_dir: &Path) -> AgentConfig {
        let mut config = AgentConfig::new(
            AgentSection {
                agent_id: Some("agent-1".to_string()),
                environment_id: None,
                instance_name: Some("inst-1".to_string()),
            },
            ControlPlaneSection {
                enabled: true,
                endpoint: Some(endpoint.to_string()),
                tls_mode: Some("http".to_string()),
                ..ControlPlaneSection::default()
            },
            PathsSection {
                state_dir: state_dir.display().to_string(),
                ..PathsSection::default()
            },
            ExecutionSection::default(),
        );
        config.control_plane.credential_id = None;
        config
    }

    /// 一份合法的 Ed25519 SPKI PEM（只用公钥部分做解析校验，不参与签名）。
    fn pem(byte: u8) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        const PREFIX: [u8; 12] = [
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let mut der = PREFIX.to_vec();
        der.extend_from_slice(&[byte; 32]);
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        )
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-attestation-keys-{name}-{}-{}",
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

    /// 正常响应：落盘、并清掉不在集合里的旧文件（吊销的传导路径）。
    #[tokio::test]
    async fn a_good_response_is_persisted_and_stale_keys_are_removed() {
        let root = scratch_dir("apply");
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        let dir = keys_dir(&root);
        std::fs::create_dir_all(&dir).expect("keys dir");
        std::fs::write(key_path(&dir, "old-key"), pem(1)).expect("seed old");
        std::fs::write(dir.join("notes.txt"), "keep me").expect("seed other");

        let body = serde_json::json!({
            "api_version": "v1",
            "kind": "attestation_keys",
            // 网关后续加字段（本端点就刚加过 fingerprint）不能把旧 agent 整份拒掉。
            "schema": "wist.attestation_keys/v1",
            "keys": [
                { "key_id": "site-k1", "public_key": pem(2), "fingerprint": "fh-2" },
                { "key_id": "site-k2", "public_key": pem(3), "fingerprint": "fh-3" },
            ],
            "returned_at": "2026-12-06T00:00:00Z",
        })
        .to_string();
        let (endpoint, server) = mock_gateway(200, body).await;

        let config = config_for(&endpoint, &state);
        let applied = refresh(&config, &dir).await.expect("applied");
        assert_eq!(applied, 2);
        assert!(key_path(&dir, "site-k1").is_file());
        assert!(key_path(&dir, "site-k2").is_file());
        assert!(!key_path(&dir, "old-key").is_file(), "吊销/移除的锚要删掉");
        assert!(dir.join("notes.txt").is_file(), "非托管文件不能碰");
        server.await.expect("server");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 坏 key_id / 坏 PEM 单项丢弃，不影响其它锚。
    #[tokio::test]
    async fn invalid_entries_are_dropped_not_fatal() {
        let root = scratch_dir("drop");
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        let dir = keys_dir(&root);

        let body = serde_json::json!({
            "api_version": "v1",
            "kind": "attestation_keys",
            "keys": [
                { "key_id": "../escape", "public_key": pem(1), "fingerprint": "x" },
                { "key_id": "", "public_key": pem(2), "fingerprint": "x" },
                { "key_id": "bad-pem", "public_key": "not a pem", "fingerprint": "x" },
                { "key_id": "good-key", "public_key": pem(3), "fingerprint": "x" },
            ],
            "returned_at": "2026-12-06T00:00:00Z",
        })
        .to_string();
        let (endpoint, server) = mock_gateway(200, body).await;

        let config = config_for(&endpoint, &state);
        assert_eq!(refresh(&config, &dir).await, Some(1));
        assert!(key_path(&dir, "good-key").is_file());
        assert!(!root.join("escape.pem").exists());
        server.await.expect("server");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 旧网关（404）/ 坏响应：保留现状，不清空已有锚。
    #[tokio::test]
    async fn an_old_gateway_leaves_existing_keys_alone() {
        let root = scratch_dir("old");
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        let dir = keys_dir(&root);
        std::fs::create_dir_all(&dir).expect("keys dir");
        std::fs::write(key_path(&dir, "site-k1"), pem(1)).expect("seed");

        let (endpoint, server) = mock_gateway(404, String::new()).await;
        let config = config_for(&endpoint, &state);
        assert_eq!(refresh(&config, &dir).await, None);
        assert!(key_path(&dir, "site-k1").is_file(), "404 不能删本地锚");
        server.await.expect("server");

        let (endpoint, server) = mock_gateway(200, "{\"unexpected\":true}".to_string()).await;
        let config = config_for(&endpoint, &state);
        assert_eq!(refresh(&config, &dir).await, None);
        assert!(key_path(&dir, "site-k1").is_file(), "坏响应不能删本地锚");
        server.await.expect("server");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// **形状钉死**：网关侧用同一份夹具断言序列化（`wist-gateway/tests/fixtures/`）。
    /// 两侧任一侧改字段，另一侧的测试就会提醒同步。
    #[test]
    fn the_gateway_golden_fixture_decodes() {
        let golden = include_str!("../../tests/fixtures/attestation_keys_response_v1.json");
        let returned: Returned = serde_json::from_str(golden).expect("decode golden fixture");
        assert_eq!(returned.schema, SCHEMA_V1);
        assert_eq!(returned.api_version, API_VERSION_V1);
        assert_eq!(returned.kind, POLL_KIND);
        assert_eq!(returned.keys.len(), 1);
        assert_eq!(returned.keys[0].key_id, "ed25519-fe01f5b22313d6c5");
        assert!(
            parse_ed25519_public_key_pem(&returned.keys[0].public_key).is_ok(),
            "夹具里的公钥必须是合法的 Ed25519 SPKI PEM"
        );
    }

    /// 未知 schema 可能携带改变信任判定的语义：一律 fail-closed，保留本地已有锚。
    #[tokio::test]
    async fn an_unknown_schema_is_fail_closed() {
        let root = scratch_dir("schema");
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        let dir = keys_dir(&root);
        std::fs::create_dir_all(&dir).expect("keys dir");
        std::fs::write(key_path(&dir, "site-k1"), pem(1)).expect("seed");

        let body = serde_json::json!({
            "schema": "wist.attestation_keys/v2",
            "api_version": "v1",
            "kind": "attestation_keys",
            "keys": [{ "key_id": "site-k2", "public_key": pem(2) }],
            "returned_at": "2026-12-06T00:00:00Z",
        })
        .to_string();
        let (endpoint, server) = mock_gateway(200, body).await;
        let config = config_for(&endpoint, &state);

        assert_eq!(refresh(&config, &dir).await, None);
        assert!(key_path(&dir, "site-k1").is_file(), "未知版本不能清旧锚");
        assert!(!key_path(&dir, "site-k2").is_file(), "未知版本不能应用");
        server.await.expect("server");

        let _ = std::fs::remove_dir_all(&root);
    }
}
