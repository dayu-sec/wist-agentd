//! Agent 本地身份材料：客户端密钥对、CSR 与已签发的客户端证书（mTLS）。
//!
//! 设计：`wist-gateway/docs/design/agent-identity-mtls.md` §4.2 / §5.4。三条口径：
//!
//! - 私钥**本地生成、不出本机**（0600），只把 **CSR** 交上去；
//! - CSR **只贡献公钥**，主体（URI SAN）由网关按稳定哈希 `agent_id` 填 —— 这里不做任何主体声明；
//! - 「过期」由 **agent 本地读 `notAfter` 自检**：服务端在握手期就拒过期证书，HTTP 层给不出错误码。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{CertificateParams, KeyPair};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use x509_parser::prelude::{FromDer, X509Certificate};

/// 身份材料的**写入代数**：每次写证书 / 续签台账都 +1。
///
/// 为什么需要它：证书状态的缓存 key 原本只看文件 mtime，而 ext4 的 mtime 只有**毫秒**
/// 精度（真机实测：同一毫秒内重写两次，`mtime` 一模一样）。续签、测试里的连续重写都落在
/// 同一刻度里，缓存就会把「刚换的证书」当成旧的，最多旧 `CERT_STATUS_TTL`（60s）。
/// 写入方自己发信号，比让读者猜文件系统精度可靠。
static IDENTITY_GENERATION: AtomicU64 = AtomicU64::new(0);

/// 当前写入代数（只增；缓存 key 用）。
pub fn identity_generation() -> u64 {
    IDENTITY_GENERATION.load(Ordering::Relaxed)
}

fn bump_identity_generation() {
    IDENTITY_GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// 本地客户端私钥（相对 state 目录）。
pub const CLIENT_KEY_RELATIVE_PATH: &str = "identity/client.key.pem";
/// 网关签发的客户端证书（相对 state 目录）。
pub const CLIENT_CERT_RELATIVE_PATH: &str = "identity/client.crt.pem";
/// 续期台账（相对 state 目录）：续签是后台动作，不记录就等于又变成静默。
pub const RENEWAL_LEDGER_RELATIVE_PATH: &str = "identity/renewal.json";

/// 续期提前量：证书 37 天、保底 30 天 → 剩余 ≤ 30 天就该续（§4.2）。
pub const RENEWAL_LEAD_SECONDS: i64 = 30 * 24 * 60 * 60;

/// 本地身份材料的路径（都在 state 目录下）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentityPaths {
    pub key_file: PathBuf,
    pub cert_file: PathBuf,
    pub renewal_file: PathBuf,
}

impl ClientIdentityPaths {
    pub fn under(state_dir: &Path) -> Self {
        Self {
            key_file: state_dir.join(CLIENT_KEY_RELATIVE_PATH),
            cert_file: state_dir.join(CLIENT_CERT_RELATIVE_PATH),
            renewal_file: state_dir.join(RENEWAL_LEDGER_RELATIVE_PATH),
        }
    }
}

/// 载入本地私钥；没有就生成一把并落盘（0600）。
pub fn load_or_generate_key_pair(paths: &ClientIdentityPaths) -> io::Result<KeyPair> {
    if paths.key_file.exists() {
        let pem = fs::read_to_string(&paths.key_file)?;
        return KeyPair::from_pem(&pem).map_err(|err| {
            invalid_data(format!(
                "failed to parse local client key {}: {err}",
                paths.key_file.display()
            ))
        });
    }
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
        .map_err(|err| io::Error::other(format!("failed to generate local client key: {err}")))?;
    write_private(&paths.key_file, key_pair.serialize_pem().as_bytes())?;
    Ok(key_pair)
}

/// 用本地私钥生成 CSR（PEM）。主体留空 —— 由网关按稳定哈希 `agent_id` 填（§4.2）。
pub fn build_certificate_signing_request(key_pair: &KeyPair) -> io::Result<String> {
    CertificateParams::default()
        .serialize_request(key_pair)
        .and_then(|csr| csr.pem())
        .map_err(|err| {
            io::Error::other(format!(
                "failed to build certificate signing request: {err}"
            ))
        })
}

/// 落盘网关签发的客户端证书（0600）。
pub fn store_client_certificate(
    paths: &ClientIdentityPaths,
    certificate_pem: &str,
) -> io::Result<()> {
    write_private(&paths.cert_file, certificate_pem.as_bytes())?;
    // 写成功才换代：失败时不能让读者以为「换过了」。
    bump_identity_generation();
    Ok(())
}

/// 本地证书的有效期状态（§5.4：过期由 agent 本地判定，不靠服务端错误码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateValidity {
    /// 剩余还多，不用管。
    Valid,
    /// 落在续期窗内（剩余 ≤ [`RENEWAL_LEAD_SECONDS`]）→ 该续签（§4.2）。
    RenewDue,
    /// 已过期 → 需带 token 重装（§4.2 无宽限）。
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificateStatus {
    pub not_after: String,
    pub remaining_seconds: i64,
    pub validity: CertificateValidity,
    /// PEM 里是否带中间 CA 链（至少两张证书：leaf + 中间证书）。
    ///
    /// 网关自 0.32.0 起才会把中心 CA-G 签发的 agent CA 中间证书拼进
    /// `client.crt.pem`；更早签出的存量证书只有 leaf。共享互联网灯塔只信中心
    /// CA-G 根，会以 `UnknownIssuer` 拒收 leaf-only —— 缺链的旧证书需要补链续期。
    pub has_chain: bool,
}

/// 读回本地客户端证书 PEM；还没注册时是 `None`。
pub fn read_client_certificate(paths: &ClientIdentityPaths) -> io::Result<Option<String>> {
    read_optional(&paths.cert_file)
}

/// 读回本地私钥 PEM；还没生成时是 `None`。
pub fn read_client_private_key_pem(paths: &ClientIdentityPaths) -> io::Result<Option<String>> {
    read_optional(&paths.key_file)
}

/// 拼成「证书 + 私钥」**单份 PEM** —— reqwest / rustls 出示客户端身份要的就是这一份。
///
/// 两者缺一返回 `None`（还没注册，没什么可出示的）。
pub fn combined_client_identity_pem(paths: &ClientIdentityPaths) -> io::Result<Option<String>> {
    let Some(certificate) = read_client_certificate(paths)? else {
        return Ok(None);
    };
    let Some(key) = read_client_private_key_pem(paths)? else {
        return Ok(None);
    };
    Ok(Some(format!(
        "{}\n{}",
        certificate.trim_end_matches('\n'),
        key
    )))
}

fn read_optional(path: &Path) -> io::Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    fs::read_to_string(path).map(Some)
}

/// 续期台账：每次续期判定的结果。
///
/// 落本机 state（**不是**契约类型 —— 要往网关上"上报"得先动契约，见 M4）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RenewalLedger {
    /// 本次判定的时刻（RFC3339）。
    pub checked_at: String,
    /// `not_due` / `renewed` / `failed` / `needs_reinstall`。
    pub outcome: String,
    /// 人读的细节（失败原因、续到了什么时候…）。
    pub detail: String,
    /// 最近一次已知的证书到期时间（RFC3339）；没有证书时为空串。
    pub not_after: String,
    /// 「缺链补链」的防抖标记：若续期回来的新证书仍然只有 leaf
    /// （旧网关 / 未配 `[agent].ca_chain_file`），把新证书的 `not_after` 记在这里。
    /// Note：它不再永久阻止重试，而是配合 `leaf_only_repair_at` 按冷却期重试（网关
    /// 后来具备了拼链能力时能自愈）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_only_repair_not_after: Option<String>,
    /// 最近一次「缺链补链」尝试的时刻（RFC3339）；冷却期内不重复试。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_only_repair_at: Option<String>,
}

pub fn store_renewal_ledger(paths: &ClientIdentityPaths, ledger: &RenewalLedger) -> io::Result<()> {
    let body = serde_json::to_vec_pretty(ledger).map_err(io::Error::other)?;
    write_private(&paths.renewal_file, &body)?;
    bump_identity_generation();
    Ok(())
}

pub fn read_renewal_ledger(paths: &ClientIdentityPaths) -> io::Result<Option<RenewalLedger>> {
    let Some(body) = read_optional(&paths.renewal_file)? else {
        return Ok(None);
    };
    serde_json::from_str(&body).map(Some).map_err(|err| {
        invalid_data(format!(
            "failed to parse renewal ledger {}: {err}",
            paths.renewal_file.display()
        ))
    })
}

/// 读本地证书的有效期状态；还没有证书（未注册）→ `Ok(None)`。
pub fn client_certificate_status(
    paths: &ClientIdentityPaths,
) -> io::Result<Option<ClientCertificateStatus>> {
    let Some(pem) = read_client_certificate(paths)? else {
        return Ok(None);
    };
    certificate_status_from_pem(&pem, OffsetDateTime::now_utc().unix_timestamp()).map(Some)
}

/// 从 PEM 读出 `notAfter` 并按给定时刻判定（时刻参数化，便于测试）。
fn certificate_status_from_pem(
    certificate_pem: &str,
    now_unix: i64,
) -> io::Result<ClientCertificateStatus> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate_pem.as_bytes()).map_err(|err| {
        invalid_data(format!(
            "failed to parse local client certificate PEM: {err:?}"
        ))
    })?;
    let (_, certificate) = X509Certificate::from_der(&pem.contents)
        .map_err(|err| invalid_data(format!("failed to parse local client certificate: {err}")))?;
    let not_after_unix = certificate.validity().not_after.timestamp();
    let remaining_seconds = not_after_unix - now_unix;
    let has_chain = certificate_chain_length(certificate_pem) >= 2;
    let validity = if remaining_seconds <= 0 {
        CertificateValidity::Expired
    } else if remaining_seconds <= RENEWAL_LEAD_SECONDS {
        CertificateValidity::RenewDue
    } else {
        CertificateValidity::Valid
    };
    Ok(ClientCertificateStatus {
        not_after: format_rfc3339(not_after_unix),
        remaining_seconds,
        validity,
        has_chain,
    })
}

/// PEM 里可解析的 `CERTIFICATE` 块数量（leaf-only = 1；带中间 CA 链 ≥ 2）。
fn certificate_chain_length(certificate_pem: &str) -> usize {
    x509_parser::pem::Pem::iter_from_buffer(certificate_pem.as_bytes())
        .filter_map(|entry| entry.ok())
        .filter(|pem| pem.label == "CERTIFICATE")
        .count()
}

fn format_rfc3339(unix_seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix_seconds)
        .ok()
        .and_then(|value| value.format(&Rfc3339).ok())
        .unwrap_or_else(|| unix_seconds.to_string())
}

fn invalid_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_state_dir() -> PathBuf {
        static NEXT_SUFFIX: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "wist-agentd-identity-{}-{}",
            std::process::id(),
            NEXT_SUFFIX.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp state dir");
        dir
    }

    /// 造一张自签证书，有效期在 `[now + not_before_days, now + not_after_days]`。
    fn certificate_pem(not_before_days: i64, not_after_days: i64) -> String {
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.not_before = now + time::Duration::days(not_before_days);
        params.not_after = now + time::Duration::days(not_after_days);
        let key = KeyPair::generate().expect("key");
        params.self_signed(&key).expect("self signed").pem()
    }

    #[test]
    fn generates_key_pair_once_and_keeps_it_private() {
        let dir = temp_state_dir();
        let paths = ClientIdentityPaths::under(&dir);

        let first = load_or_generate_key_pair(&paths).expect("generate");
        assert_eq!(
            first.algorithm(),
            &rcgen::PKCS_ECDSA_P384_SHA384,
            "new client identity keys must be P-384"
        );
        assert!(paths.key_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&paths.key_file)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "private key must not be world readable");
        }

        let second = load_or_generate_key_pair(&paths).expect("reload");
        assert_eq!(
            first.public_key_der(),
            second.public_key_der(),
            "second call must reuse the on-disk key"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn builds_a_certificate_signing_request() {
        let key = KeyPair::generate().expect("key");
        let csr = build_certificate_signing_request(&key).expect("csr");
        assert!(csr.contains("-----BEGIN CERTIFICATE REQUEST-----"), "{csr}");
    }

    #[test]
    fn detects_valid_renew_due_and_expired() {
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let valid = certificate_status_from_pem(&certificate_pem(-1, 37), now).expect("status");
        assert_eq!(valid.validity, CertificateValidity::Valid);
        assert!(valid.remaining_seconds > RENEWAL_LEAD_SECONDS);

        let renew_due = certificate_status_from_pem(&certificate_pem(-1, 10), now).expect("status");
        assert_eq!(renew_due.validity, CertificateValidity::RenewDue);
        assert!(renew_due.remaining_seconds > 0);

        let expired = certificate_status_from_pem(&certificate_pem(-40, -1), now).expect("status");
        assert_eq!(expired.validity, CertificateValidity::Expired);
        assert!(expired.remaining_seconds < 0);
    }

    #[test]
    fn reports_no_certificate_before_enrollment() {
        let dir = temp_state_dir();
        let paths = ClientIdentityPaths::under(&dir);
        assert!(
            client_certificate_status(&paths).expect("status").is_none(),
            "no certificate yet"
        );

        store_client_certificate(&paths, &certificate_pem(-1, 37)).expect("store");
        let status = client_certificate_status(&paths)
            .expect("status")
            .expect("stored certificate");
        assert_eq!(status.validity, CertificateValidity::Valid);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn combines_certificate_and_key_into_a_single_identity_pem() {
        let dir = temp_state_dir();
        let paths = ClientIdentityPaths::under(&dir);
        assert!(
            combined_client_identity_pem(&paths)
                .expect("read")
                .is_none(),
            "nothing to present yet"
        );

        load_or_generate_key_pair(&paths).expect("key");
        assert!(
            combined_client_identity_pem(&paths)
                .expect("read")
                .is_none(),
            "key alone is not an identity"
        );

        store_client_certificate(&paths, &certificate_pem(-1, 37)).expect("store");
        let combined = combined_client_identity_pem(&paths)
            .expect("read")
            .expect("combined identity");
        assert!(combined.contains("BEGIN CERTIFICATE"), "{combined}");
        assert!(combined.contains("BEGIN PRIVATE KEY"), "{combined}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn renewal_ledger_round_trips() {
        let dir = temp_state_dir();
        let paths = ClientIdentityPaths::under(&dir);
        assert!(read_renewal_ledger(&paths).expect("read").is_none());

        let ledger = RenewalLedger {
            checked_at: "2026-09-28T00:00:00+00:00".to_string(),
            outcome: "renewed".to_string(),
            detail: "renewed until 2026-11-04T00:00:00+00:00".to_string(),
            not_after: "2026-11-04T00:00:00+00:00".to_string(),
            leaf_only_repair_not_after: Some("2026-11-04T00:00:00+00:00".to_string()),
            leaf_only_repair_at: Some("2026-09-28T00:00:00+00:00".to_string()),
        };
        store_renewal_ledger(&paths, &ledger).expect("store");
        assert_eq!(read_renewal_ledger(&paths).expect("read"), Some(ledger));
        let _ = fs::remove_dir_all(dir);
    }

    /// 旧版台账 JSON 没有 `leaf_only_repair_not_after` 字段，反序列化必须仍然成功（默认 `None`）。
    #[test]
    fn renewal_ledger_without_the_chain_marker_still_deserializes() {
        let ledger: RenewalLedger = serde_json::from_str(
            r#"{"checked_at":"2026-09-28T00:00:00+00:00","outcome":"not_due","detail":"credential is not due for renewal","not_after":"2026-11-04T00:00:00+00:00"}"#,
        )
        .expect("deserialize legacy ledger");
        assert_eq!(ledger.leaf_only_repair_not_after, None);
        assert_eq!(ledger.leaf_only_repair_at, None);
    }

    /// 只有 leaf 的证书 `has_chain=false`；拼上第二张证书后 `has_chain=true`。
    #[test]
    fn detects_leaf_only_versus_chained_certificate() {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let leaf = certificate_pem(-1, 37);
        let intermediate = certificate_pem(-1, 365);

        let leaf_only = certificate_status_from_pem(&leaf, now).expect("leaf-only status");
        assert!(!leaf_only.has_chain, "single certificate must be leaf-only");

        let chained = certificate_status_from_pem(&format!("{leaf}\n{intermediate}\n"), now)
            .expect("chained status");
        assert!(
            chained.has_chain,
            "leaf + intermediate must count as a chain"
        );
        assert_eq!(chained.not_after, leaf_only.not_after);
    }
}
