//! 真 agentd + 假网关的 e2e：客户端证书缺中间 CA 链时自动补链续期；`refresh --only credentials` 强制续期。
//!
//! 背景：网关自 0.32.0 起才会把中心 CA-G 签发的 agent CA 中间证书拼进 `client.crt.pem`；
//! 存量旧证书只有 leaf，而共享互联网灯塔只信中心 CA-G 根（leaf-only 会 `UnknownCA`）。
//!
//! 两条路径各一条 e2e（单测只证明判定/落盘，证明不了真进程上的启动检查与命令队列）：
//!   1. 启动时发现「有效期还长但只有 leaf」→ 立刻补链续期，落盘的新证书带中间 CA 链；
//!   2. 证书带链且有效期还长时启动不续期；`wist-agentd refresh --only credentials`
//!      通过命令队列**强制**续期（不看 30 天续期窗）。

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wist_agentd::state_store::client_identity::{
    ClientIdentityPaths, client_certificate_status, read_renewal_ledger,
};
use wist_contracts::agent_state::{AgentRuntimeState, RuntimeMode};
use wist_shared::fs::write_json_atomic;
use wist_shared::paths::AGENT_RUNTIME_FILE;
use wist_shared::time::now_rfc3339;

/// 控制面续期端点（§5.5）。
const RENEW_PATH: &str = "/api/v1/agent/credentials:renew";

fn agentd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wist-agentd"))
}

fn scratch_dir(label: &str) -> PathBuf {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wist-agentd-renew-e2e-{label}-{unique}"));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// 起着的 agentd：离开作用域（含 panic 展开）就杀掉。
struct RunningDaemon {
    child: Child,
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 写一份指向假网关的配置：先 `init-config` 落默认模板，再追加 `[control_plane]`。
fn write_control_plane_config(config_dir: &Path, endpoint: &str) {
    let status = Command::new(agentd_bin())
        .arg("init-config")
        .arg("--config-dir")
        .arg(config_dir)
        .status()
        .expect("run init-config");
    assert!(status.success(), "init-config failed");

    let config_path = config_dir.join("agentd.toml");
    let mut text = std::fs::read_to_string(&config_path).expect("read generated config");
    text.push_str(&format!(
        "\n[control_plane]\nenabled = true\nendpoint = \"{endpoint}\"\n"
    ));
    std::fs::write(&config_path, text).expect("append control_plane section");
}

/// 种一份**已注册**的本机身份（含 credential_id），让启动路径走「既有身份」分支。
fn seed_registered_identity(state_dir: &Path) {
    std::fs::create_dir_all(state_dir).expect("state dir");
    let mut state = AgentRuntimeState::new(
        "agent-e2e".to_string(),
        "instance-e2e".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
        RuntimeMode::Normal,
        now_rfc3339(),
    );
    state.credential_id = Some("cred-e2e".to_string());
    let path = state_dir.join(AGENT_RUNTIME_FILE);
    write_json_atomic(&path, &state).expect("seed runtime identity");
}

/// 自签一张客户端证书 PEM（`not_after = 现在 + days`）。
fn self_signed_pem(days: i64) -> String {
    let key = rcgen::KeyPair::generate().expect("client key");
    let mut params = rcgen::CertificateParams::default();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days);
    params
        .self_signed(&key)
        .expect("self-signed client certificate")
        .pem()
}

/// 种一份本机身份密钥 + 客户端证书。`with_chain=false` 时只有 leaf（存量旧证书形态）。
fn seed_client_certificate(state_dir: &Path, days: i64, with_chain: bool) -> String {
    let paths = ClientIdentityPaths::under(state_dir);
    let key = rcgen::KeyPair::generate().expect("client key");
    let mut params = rcgen::CertificateParams::default();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days);
    let leaf = params
        .self_signed(&key)
        .expect("self-signed client certificate");
    let certificate_pem = if with_chain {
        format!("{}\n{}\n", leaf.pem(), self_signed_pem(days + 365))
    } else {
        leaf.pem()
    };

    std::fs::create_dir_all(paths.cert_file.parent().expect("identity dir")).expect("identity dir");
    std::fs::write(&paths.key_file, key.serialize_pem()).expect("write client key");
    std::fs::write(&paths.cert_file, &certificate_pem).expect("write client certificate");
    certificate_pem
}

/// 假网关：`credentials:renew` 回 200 + 给定证书；其余（status / 轮询）一律 404。
/// 每个续期请求计数一次。
async fn serve_fake_gateway(
    listener: TcpListener,
    renews: Arc<AtomicUsize>,
    renewed_certificate_pem: String,
) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let request = read_http_request(&mut socket).await;
        let path = request.split_whitespace().nth(1).unwrap_or("");
        let response = if path == RENEW_PATH {
            renews.fetch_add(1, Ordering::SeqCst);
            renewal_ok_response(&renewed_certificate_pem)
        } else {
            not_found_response()
        };
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    }
}

fn renewal_ok_response(certificate_pem: &str) -> String {
    let body = serde_json::json!({
        "credential_bundle": {
            "credential_id": "cred-e2e-new",
            "agent_id": "agent-e2e",
            "instance_id": "instance-e2e",
            "certificate": certificate_pem,
            "private_key_ref": null,
            "ca_bundle": null,
            "issued_at": now_rfc3339(),
            "not_before": now_rfc3339(),
            "not_after": now_rfc3339()
        }
    })
    .to_string();
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn not_found_response() -> String {
    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
}

async fn read_http_request(socket: &mut TcpStream) -> String {
    let mut request_bytes = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        let Ok(read) = socket.read(&mut chunk).await else {
            break;
        };
        if read == 0 {
            break;
        }
        request_bytes.extend_from_slice(&chunk[..read]);
        if let Some(headers_end) = find_headers_end(&request_bytes) {
            let headers = String::from_utf8_lossy(&request_bytes[..headers_end]).to_string();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if request_bytes.len() >= headers_end + 4 + content_length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&request_bytes).to_string()
}

fn find_headers_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn spawn_agentd(config_dir: &Path, stderr_path: &Path) -> RunningDaemon {
    let stderr = File::create(stderr_path).expect("create stderr file");
    let child = Command::new(agentd_bin())
        .arg("--config-dir")
        .arg(config_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn agentd");
    RunningDaemon { child }
}

/// 轮询直到条件成立；超时返回 false。
async fn wait_for(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leaf_only_client_certificate_is_repaired_on_startup() {
    let root = scratch_dir("chain-repair");
    let config_dir = root.join("conf");
    std::fs::create_dir_all(&config_dir).expect("config dir");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake gateway");
    let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
    let renews = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn(serve_fake_gateway(
        listener,
        renews.clone(),
        format!("{}\n{}\n", self_signed_pem(37), self_signed_pem(400)),
    ));

    write_control_plane_config(&config_dir, &endpoint);
    let state_dir = config_dir.join("state");
    seed_registered_identity(&state_dir);
    // 存量证书：有效期还有 37 天（不在 30 天续期窗内），但只有 leaf。
    seed_client_certificate(&state_dir, 37, false);

    let stderr_path = root.join("agent.err");
    let daemon = spawn_agentd(&config_dir, &stderr_path);

    let paths = ClientIdentityPaths::under(&state_dir);
    let repaired = wait_for(
        || {
            client_certificate_status(&paths)
                .ok()
                .flatten()
                .is_some_and(|status| status.has_chain)
        },
        Duration::from_secs(25),
    )
    .await;
    assert!(
        repaired,
        "启动时必须补链续期并落盘带中间 CA 链的证书；stderr:\n{}",
        std::fs::read_to_string(&stderr_path).unwrap_or_default()
    );
    assert!(
        renews.load(Ordering::SeqCst) >= 1,
        "补链续期必须真的发过 credentials:renew"
    );
    // 续期后的下一次定期检查（仍在同一次启动里）已看到带链证书，会把台账改成 `not_due`
    // —— 所以这里只要求台账里没留下防抖标记（不要求停在 `renewed`）。
    let ledger = read_renewal_ledger(&paths)
        .expect("read ledger")
        .expect("ledger written");
    assert!(
        matches!(ledger.outcome.as_str(), "renewed" | "not_due"),
        "台账只可能是 renewed → not_due，实际 {}",
        ledger.outcome
    );
    assert_eq!(
        ledger.leaf_only_repair_not_after, None,
        "续回来的新证书带链后不该留下防抖标记"
    );

    drop(daemon);
    server.abort();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_only_credentials_forces_renewal_of_a_fresh_certificate() {
    let root = scratch_dir("force-refresh");
    let config_dir = root.join("conf");
    std::fs::create_dir_all(&config_dir).expect("config dir");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake gateway");
    let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
    let renews = Arc::new(AtomicUsize::new(0));
    let replacement_pem = format!("{}\n{}\n", self_signed_pem(37), self_signed_pem(400));
    let server = tokio::spawn(serve_fake_gateway(
        listener,
        renews.clone(),
        replacement_pem.clone(),
    ));

    write_control_plane_config(&config_dir, &endpoint);
    let state_dir = config_dir.join("state");
    seed_registered_identity(&state_dir);
    // 带链且有效期还长 → 启动判定 `not_due`，只有显式 refresh 才会续。
    let original_pem = seed_client_certificate(&state_dir, 37, true);

    let stderr_path = root.join("agent.err");
    let daemon = spawn_agentd(&config_dir, &stderr_path);

    let paths = ClientIdentityPaths::under(&state_dir);
    let startup_check_done = wait_for(
        || {
            read_renewal_ledger(&paths)
                .ok()
                .flatten()
                .is_some_and(|ledger| ledger.outcome == "not_due")
        },
        Duration::from_secs(25),
    )
    .await;
    assert!(
        startup_check_done,
        "启动续期检查应记 not_due；stderr:\n{}",
        std::fs::read_to_string(&stderr_path).unwrap_or_default()
    );
    assert_eq!(
        renews.load(Ordering::SeqCst),
        0,
        "带链且未到期的证书启动时不应续期"
    );

    // 排障命令：不看续期窗，强制续期。
    let output = Command::new(agentd_bin())
        .arg("--config-dir")
        .arg(&config_dir)
        .arg("refresh")
        .arg("--only")
        .arg("credentials")
        .arg("--wait")
        .arg("20")
        .output()
        .expect("run refresh --only credentials");
    assert!(
        output.status.success(),
        "refresh --only credentials 应成功退出；stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let renewed = wait_for(
        || {
            std::fs::read_to_string(&paths.cert_file)
                .map(|current| current != original_pem)
                .unwrap_or(false)
        },
        Duration::from_secs(20),
    )
    .await;
    assert!(
        renewed,
        "refresh --only credentials 必须立刻换掉一张新证书；stderr:\n{}",
        std::fs::read_to_string(&stderr_path).unwrap_or_default()
    );
    assert!(
        renews.load(Ordering::SeqCst) >= 1,
        "强制续期必须真的发过 credentials:renew"
    );
    let status = client_certificate_status(&paths)
        .expect("status")
        .expect("certificate");
    assert!(status.has_chain, "假网关返回的带链证书应原样落盘");
    let ledger = read_renewal_ledger(&paths)
        .expect("read ledger")
        .expect("ledger written");
    assert_eq!(ledger.outcome, "renewed");

    drop(daemon);
    server.abort();
    let _ = std::fs::remove_dir_all(&root);
}
