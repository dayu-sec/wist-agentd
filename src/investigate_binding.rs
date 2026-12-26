//! 路径绑定验证（binding）：判断灯塔观测到的出口 IP A 能否把流量送回 agentd 自身。
//!
//! 为什么需要：灯塔看到的“源 IP A”可能属于 NAT 网关 / 代理 / 负载均衡，不等于 agentd 主机。
//! agentd 从候选端口（默认 `443, 80, 8443, 8080`，按顺序挑第一个**未被占用/未在发现端口里**的）
//! 临时监听，生成一次性 nonce 随认领请求（mTLS）发给灯塔；灯塔从认证会话观测到的源 IP 连该端口，
//! 发 challenge，agentd 回 `OK HMAC-SHA256(nonce, challenge)`。
//!
//! 成功只证明“这个出口 IP 当前的入向流量能到达 agentd 自身”，**仅覆盖该验证端口**，
//! 不能推出其它发现端口的映射。临时监听有短 TTL、连接数上限，claim 结束 Drop 即关闭。

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// 一次认领请求可能持续多久（agentd 侧请求超时默认 15s；留余量）。
const BINDING_WINDOW: Duration = Duration::from_secs(20);
/// 临时监听最多接受多少条连接（扫描器/噪声）。
const BINDING_MAX_CONNECTIONS: usize = 8;
/// 单条连接读 challenge + 回 MAC 的超时。
const BINDING_PER_CONNECTION_TIMEOUT: Duration = Duration::from_secs(2);
/// challenge 最大长度（防止被灌大内存）。
const BINDING_MAX_CHALLENGE_BYTES: usize = 200;

/// 一次调查/一台灯塔临时开的验证监听。Drop 时立即 abort 监听任务（释放端口）。
pub(crate) struct BindingListener {
    pub(crate) port: u16,
    /// 一次性 nonce（hex），随认领请求发给灯塔做 HMAC key。
    pub(crate) nonce: String,
    task: JoinHandle<()>,
}

impl Drop for BindingListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 路径绑定挑战应答：`HMAC-SHA256(key = nonce, msg = challenge)` 的 hex。
pub(crate) fn binding_mac(nonce: &str, challenge: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(nonce.as_bytes()).expect("hmac accepts any key");
    mac.update(challenge.as_bytes());
    hex_lower(&mac.finalize().into_bytes())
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

fn new_nonce() -> Option<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).ok()?;
    Some(hex_lower(&bytes))
}

/// 按候选顺序绑定第一个可用的临时监听端口；全部不可用/候选为空返回 `None`。
pub(crate) async fn start(candidates: &[u16], excluded_ports: &[u16]) -> Option<BindingListener> {
    let nonce = new_nonce()?;
    for &port in candidates {
        if port == 0 || excluded_ports.contains(&port) {
            continue;
        }
        let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await else {
            continue;
        };
        let nonce_for_task = nonce.clone();
        let task = tokio::spawn(async move {
            serve(listener, Arc::new(nonce_for_task)).await;
        });
        return Some(BindingListener { port, nonce, task });
    }
    None
}

async fn serve(listener: TcpListener, nonce: Arc<String>) {
    let deadline = Instant::now() + BINDING_WINDOW;
    let mut accepted = 0usize;
    while accepted < BINDING_MAX_CONNECTIONS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, listener.accept()).await {
            Ok(Ok((stream, _peer))) => {
                accepted += 1;
                let nonce = Arc::clone(&nonce);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, nonce).await;
                });
            }
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }
}

async fn handle_connection(mut stream: TcpStream, nonce: Arc<String>) -> std::io::Result<()> {
    let exchange = async {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        loop {
            if len >= BINDING_MAX_CHALLENGE_BYTES {
                return Ok(());
            }
            let read = stream.read(&mut buf[len..]).await?;
            if read == 0 {
                break;
            }
            len += read;
            if buf[..len].contains(&b'\n') {
                break;
            }
        }
        let challenge = String::from_utf8_lossy(&buf[..len]).trim().to_string();
        if challenge.is_empty() || challenge.len() > BINDING_MAX_CHALLENGE_BYTES {
            return Ok(());
        }
        let mac = binding_mac(&nonce, &challenge);
        stream.write_all(format!("OK {mac}\n").as_bytes()).await?;
        stream.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    tokio::time::timeout(BINDING_PER_CONNECTION_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "binding exchange timed out")
        })?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    #[tokio::test]
    async fn answers_hmac_and_skips_excluded_or_occupied_ports() {
        let occupied = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
        let occupied_port = occupied.local_addr().unwrap().port();
        let free = free_port();

        // 被排除/被占用的端口都跳过，落到 free。
        let listener = start(&[occupied_port, free], &[occupied_port])
            .await
            .expect("binding listener");
        assert_eq!(listener.port, free);
        let nonce = listener.nonce.clone();

        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, free))
            .await
            .expect("connect");
        stream
            .write_all(b"wist-binding:prb_1:123\n")
            .await
            .expect("write");
        let mut buf = [0u8; 128];
        let read = stream.read(&mut buf).await.expect("read");
        let reply = std::str::from_utf8(&buf[..read]).unwrap().trim();
        let expected = binding_mac(&nonce, "wist-binding:prb_1:123");
        assert_eq!(reply, format!("OK {expected}"));

        // 唯一候选被占用 -> 不返回监听。
        let none = start(&[occupied_port], &[]).await;
        assert!(none.is_none());
        drop(occupied);
    }

    #[test]
    fn mac_matches_rfc4231_style_known_value() {
        // HMAC-SHA256(key="Jefe", msg="what do ya want for nothing?") 的标准值。
        assert_eq!(
            binding_mac("Jefe", "what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_ne!(binding_mac("Jefe", "x"), binding_mac("Jefe", "y"));
    }
}
