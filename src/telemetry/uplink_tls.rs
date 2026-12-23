//! 数据面 TCP 上送的 TLS/mTLS 客户端材料。
//!
//! 安全口径（见 `docs/design/agent-config-schema.md` §7.2）：
//!
//! - **零配置、自动启用**：托管模式（`[control_plane] enabled = true`）下自动走 TLS + mTLS，
//!   不要求逐台机器改配置；standalone（`enabled = false`）保持本机明文调试行为；
//! - **复用控制面身份**：客户端证书/私钥来自 `state/identity/`，信任锚来自
//!   `control_plane.trust_bundle`（没有则平台根）；
//! - **校验服务端身份**：固定按服务名 `wparse` 做 SNI 与 hostname 校验；数据面服务端证书
//!   的 SAN **只含** `wparse`（不覆盖网关控制面域名），因此数据面私钥泄露不能冒充控制面；
//! - **不跳过校验**：没有 `insecure` 开关；
//! - **过渡期回退**：托管模式下网关下发默认端口（`9000` / `9443`）时，sink 层优先连
//!   `9443`；TLS 建连/握手失败会回退到旧明文入口 `9000` 并打告警（见 `warp_parse.rs`）。
//!   自定义端口不参与该映射，仍按 TLS 失败处理；
//! - 本地证书过期/缺失、CA 解析失败、握手失败都会使 TLS 连接失败；无回退时交给上层落 spool 重试，
//!   并通过现有的出口失败通道可见。

use std::fs;
use std::io::{self, BufReader};

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::config::agent_config::AgentConfig;
use crate::state_store::client_identity::{self, CertificateValidity, ClientIdentityPaths};

/// 信任锚来源（按配置解析后的结果）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum TlsTrustSource {
    /// `control_plane.trust_bundle` 的 PEM 内容。
    Bundle(String),
    /// 平台根证书（`rustls-platform-verifier`）。
    Platform,
}

impl std::fmt::Debug for TlsTrustSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundle(pem) => f
                .debug_struct("Bundle")
                .field("pem_bytes", &pem.len())
                .finish(),
            Self::Platform => f.write_str("Platform"),
        }
    }
}

/// 跨 tick 复用的 TLS 身份：配置 + 本地身份文件指纹。
///
/// 放进 [`crate::telemetry::warp_parse::SinkIdentity`] 是为了让「本地证书续期 /
/// 信任锚文件变化」能触发重建连接（关闭旧连接，下次用新证书重连），
/// 同时不影响明文 sink 的旧复用语义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TcpTlsIdentity {
    pub server_name: String,
    pub trust: TlsTrustSource,
    pub state_dir: PathBuf,
    pub cert_stamp: String,
    pub key_stamp: String,
    /// 进程内写入代数的快照：同一毫秒内重写证书文件时也能触发重建。
    pub identity_generation: u64,
}

impl TcpTlsIdentity {
    /// 从 Agent 配置解析 TLS 身份。
    ///
    /// 托管模式（`control_plane.enabled = true`）自动启用；standalone 保持明文。
    /// 客户端证书是否可用不在这里判断（会随续期/注册出现），由建连时的 `connector()` 校验。
    pub(crate) fn resolve(config: &AgentConfig) -> Option<Self> {
        if !config.control_plane.enabled {
            return None;
        }
        let trust = match non_empty(config.control_plane.trust_bundle.as_deref()) {
            Some(pem) => TlsTrustSource::Bundle(pem.to_string()),
            None => TlsTrustSource::Platform,
        };
        let paths = ClientIdentityPaths::under(Path::new(&config.paths.state_dir));
        Some(Self {
            server_name: resolve_server_name(),
            trust,
            state_dir: PathBuf::from(&config.paths.state_dir),
            cert_stamp: file_stamp(&paths.cert_file),
            key_stamp: file_stamp(&paths.key_file),
            identity_generation: client_identity::identity_generation(),
        })
    }

    /// 建一次 TLS 连接用的 connector 与 SNI。
    ///
    /// 每次建连都重新读取本地证书/私钥（续期后无需重启进程），失败直接报错，
    /// 由上层退避后重试；没有可用的身份材料时不会退回明文。
    pub(crate) fn connector(&self) -> io::Result<(TlsConnector, ServerName<'static>)> {
        install_crypto_provider();
        let server_name = ServerName::try_from(self.server_name.clone()).map_err(|err| {
            invalid(format!(
                "tls server_name `{}` is not a valid DNS name or IP address: {err}",
                self.server_name
            ))
        })?;
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

        let certs = self.load_client_certificate()?;
        let key = self.load_client_private_key()?;

        let builder = match &self.trust {
            TlsTrustSource::Bundle(pem) => {
                let roots = roots_from_pem(pem, "control_plane.trust_bundle")?;
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|err| invalid(format!("TLS protocol version setup failed: {err}")))?
                    .with_root_certificates(roots)
            }
            TlsTrustSource::Platform => {
                use rustls_platform_verifier::BuilderVerifierExt;
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|err| invalid(format!("TLS protocol version setup failed: {err}")))?
                    .with_platform_verifier()
                    .map_err(|err| {
                        invalid(format!("failed to load platform root certificates: {err}"))
                    })?
            }
        };
        let config = builder
            .with_client_auth_cert(certs, key)
            .map_err(|err| invalid(format!("invalid local client certificate or key: {err}")))?;
        Ok((TlsConnector::from(Arc::new(config)), server_name))
    }

    fn load_client_certificate(
        &self,
    ) -> io::Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
        let paths = ClientIdentityPaths::under(&self.state_dir);
        match client_identity::client_certificate_status(&paths) {
            Ok(Some(status)) if status.validity == CertificateValidity::Expired => {
                return Err(invalid(format!(
                    "local client certificate expired at {}; re-enroll or renew before using data-plane TLS",
                    status.not_after
                )));
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(invalid(format!(
                    "local client identity is missing (`{}`); data-plane TLS requires the enrolled mTLS certificate",
                    paths.cert_file.display()
                )));
            }
            Err(err) => {
                return Err(invalid(format!(
                    "failed to read local client certificate status: {err}"
                )));
            }
        }
        let pem = client_identity::read_client_certificate(&paths)?.ok_or_else(|| {
            invalid(format!(
                "local client certificate is missing (`{}`)",
                paths.cert_file.display()
            ))
        })?;
        let certs = rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| invalid(format!("failed to parse local client certificate: {err}")))?;
        if certs.is_empty() {
            return Err(invalid(
                "local client certificate PEM contains no CERTIFICATE block".to_string(),
            ));
        }
        Ok(certs)
    }

    fn load_client_private_key(&self) -> io::Result<rustls::pki_types::PrivateKeyDer<'static>> {
        let paths = ClientIdentityPaths::under(&self.state_dir);
        let pem = client_identity::read_client_private_key_pem(&paths)?.ok_or_else(|| {
            invalid(format!(
                "local client private key is missing (`{}`); data-plane TLS requires the enrolled mTLS identity",
                paths.key_file.display()
            ))
        })?;
        rustls_pemfile::private_key(&mut BufReader::new(pem.as_bytes()))
            .map_err(|err| invalid(format!("failed to parse local client private key: {err}")))?
            .ok_or_else(|| {
                invalid("local client private key PEM contains no PRIVATE KEY block".to_string())
            })
    }
}

/// 把 rustls 的验证失败与普通握手失败分开，便于现场判断是改 CA 还是改地址。
pub(crate) fn describe_handshake_error(err: &io::Error) -> String {
    match err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(reason)) => {
            format!("TLS certificate verification failed ({reason:?}): {err}")
        }
        Some(other) => format!("TLS handshake failed: {other}"),
        None => format!("TLS handshake failed: {err}"),
    }
}

/// 数据面服务端身份固定为服务名 `wparse`：
/// 数据面证书 SAN 只含 `wparse`，不覆盖控制面域名 —— 即使数据面私钥泄露，也无法通过
/// 控制面（`<站点域名>`）的主机名校验。连接地址仍由 `tcp.addr` 决定，与校验名无关。
const DATA_PLANE_SERVER_NAME: &str = "wparse";

fn resolve_server_name() -> String {
    DATA_PLANE_SERVER_NAME.to_string()
}

fn roots_from_pem(pem: &str, source: &str) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes())) {
        let cert = cert.map_err(|err| invalid(format!("failed to parse {source}: {err}")))?;
        roots.add(cert).map_err(|err| {
            invalid(format!(
                "certificate in {source} is not a trust anchor: {err}"
            ))
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(invalid(format!("{source} contains no PEM certificates")));
    }
    Ok(roots)
}

fn file_stamp(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(meta) => format!("{:?}:{}", meta.modified().ok(), meta.len()),
        Err(_) => "-".to_string(),
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn install_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return;
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(test)]
pub(crate) mod test_pki {
    use std::fs;
    use std::io::BufReader;
    use std::path::Path;
    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, SanType,
    };
    use rustls::RootCertStore;
    use time::{Duration as TimeDuration, OffsetDateTime};

    use super::*;

    #[derive(Clone)]
    pub(crate) struct TestPki {
        pub ca_pem: String,
        pub server_cert_pem: String,
        pub server_key_pem: String,
        pub client_cert_pem: String,
        pub client_key_pem: String,
    }

    pub(crate) fn issue(server_san: &str, client_cn: &str) -> TestPki {
        let now = OffsetDateTime::now_utc();
        issue_with_client_window(
            server_san,
            client_cn,
            now - TimeDuration::days(1),
            now + TimeDuration::days(30),
        )
    }

    /// 客户端证书已过期（CA / 服务端证书仍有效）：验证本地过期证书被 fail-closed 拒绝。
    pub(crate) fn issue_expired_client(server_san: &str, client_cn: &str) -> TestPki {
        let now = OffsetDateTime::now_utc();
        issue_with_client_window(
            server_san,
            client_cn,
            now - TimeDuration::days(30),
            now - TimeDuration::days(1),
        )
    }

    fn issue_with_client_window(
        server_san: &str,
        client_cn: &str,
        client_not_before: OffsetDateTime,
        client_not_after: OffsetDateTime,
    ) -> TestPki {
        let now = OffsetDateTime::now_utc();
        let not_before = now - TimeDuration::days(1);
        let not_after = now + TimeDuration::days(30);

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(DnType::CommonName, "wist-test-ca");
            dn
        };
        ca_params.not_before = not_before;
        ca_params.not_after = not_after;
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

        let mut server_params = CertificateParams::default();
        server_params.is_ca = IsCa::ExplicitNoCa;
        server_params.distinguished_name = {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(DnType::CommonName, server_san);
            dn
        };
        server_params.subject_alt_names = vec![SanType::DnsName(
            server_san.to_string().try_into().expect("dns san"),
        )];
        server_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server_params.not_before = not_before;
        server_params.not_after = not_after;
        let server_key = KeyPair::generate().expect("server key");
        let server_cert = server_params
            .signed_by(&server_key, &ca_cert, &ca_key)
            .expect("server cert");

        let mut client_params = CertificateParams::default();
        client_params.is_ca = IsCa::ExplicitNoCa;
        client_params.distinguished_name = {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(DnType::CommonName, client_cn);
            dn
        };
        client_params.subject_alt_names = vec![SanType::URI(
            format!("spiffe://test/env/agent/{client_cn}")
                .try_into()
                .expect("uri san"),
        )];
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        client_params.not_before = client_not_before;
        client_params.not_after = client_not_after;
        let client_key = KeyPair::generate().expect("client key");
        let client_cert = client_params
            .signed_by(&client_key, &ca_cert, &ca_key)
            .expect("client cert");

        TestPki {
            ca_pem: ca_cert.pem(),
            server_cert_pem: server_cert.pem(),
            server_key_pem: server_key.serialize_pem(),
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        }
    }

    pub(crate) fn write_identity(state_dir: &Path, pki: &TestPki) {
        let paths = ClientIdentityPaths::under(state_dir);
        fs::create_dir_all(paths.key_file.parent().expect("identity dir")).expect("create dir");
        fs::write(&paths.key_file, &pki.client_key_pem).expect("write key");
        fs::write(&paths.cert_file, &pki.client_cert_pem).expect("write cert");
    }

    pub(crate) fn server_config(pki: &TestPki) -> rustls::ServerConfig {
        super::install_crypto_provider();
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut BufReader::new(pki.ca_pem.as_bytes())) {
            roots.add(cert.expect("ca cert pem")).expect("add ca");
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .expect("client verifier");
        let certs = rustls_pemfile::certs(&mut BufReader::new(pki.server_cert_pem.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .expect("server cert pem");
        let key = rustls_pemfile::private_key(&mut BufReader::new(pki.server_key_pem.as_bytes()))
            .expect("server key pem")
            .expect("server key");
        rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .expect("server config")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::agent_config::{
        AgentConfig, AgentSection, ControlPlaneSection, ExecutionSection, PathsSection,
    };

    fn temp_dir(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "wist-agentd-uplink-tls-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn standalone_config(state_dir: &Path) -> AgentConfig {
        AgentConfig::new(
            AgentSection::default(),
            ControlPlaneSection::default(),
            PathsSection {
                state_dir: state_dir.display().to_string(),
                ..Default::default()
            },
            ExecutionSection::default(),
        )
    }

    fn managed_config(
        state_dir: &Path,
        trust_bundle: Option<String>,
        endpoint: Option<&str>,
    ) -> AgentConfig {
        AgentConfig::new(
            AgentSection::default(),
            ControlPlaneSection {
                enabled: true,
                endpoint: endpoint.map(str::to_string),
                trust_bundle,
                ..Default::default()
            },
            PathsSection {
                state_dir: state_dir.display().to_string(),
                ..Default::default()
            },
            ExecutionSection::default(),
        )
    }

    #[test]
    fn standalone_mode_keeps_plaintext_behavior() {
        let root = temp_dir("standalone");
        let cfg = standalone_config(&root.join("state"));
        assert!(
            TcpTlsIdentity::resolve(&cfg).is_none(),
            "standalone/本机调试不自动上 TLS"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn managed_mode_auto_enables_tls_and_pins_wparse_server_name() {
        let root = temp_dir("domain");
        let cfg = managed_config(
            &root.join("state"),
            Some("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_string()),
            Some("https://gw.example.com:3000"),
        );
        let identity = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        assert_eq!(identity.server_name, "wparse");
        match identity.trust {
            TlsTrustSource::Bundle(pem) => assert!(pem.contains("BEGIN CERTIFICATE")),
            other => panic!("expected trust bundle, got {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn managed_mode_server_name_is_independent_of_tcp_addr_and_endpoint() {
        let root = temp_dir("ip-addr");
        let cfg = managed_config(
            &root.join("state"),
            None,
            Some("https://gw.example.com:3000"),
        );
        let identity = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        assert_eq!(identity.server_name, "wparse");
        assert!(matches!(identity.trust, TlsTrustSource::Platform));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn missing_client_identity_fails_closed() {
        let root = temp_dir("missing-identity");
        let cfg = managed_config(
            &root.join("state"),
            Some("bundle".to_string()),
            Some("https://gw.example.com"),
        );
        let identity = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        let err = match identity.connector() {
            Ok(_) => panic!("missing identity must fail"),
            Err(err) => err,
        };
        let text = err.to_string();
        assert!(
            text.contains("client identity is missing") || text.contains("client certificate"),
            "unexpected error: {text}"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn expired_client_certificate_fails_closed() {
        let root = temp_dir("expired-client");
        let state_dir = root.join("state");
        let pki = test_pki::issue_expired_client("wparse", "agent-1");
        test_pki::write_identity(&state_dir, &pki);
        let cfg = managed_config(&state_dir, Some(pki.ca_pem.clone()), None);
        let identity = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        let err = match identity.connector() {
            Ok(_) => panic!("expired local client certificate must fail"),
            Err(err) => err,
        };
        let text = err.to_string();
        assert!(
            text.contains("expired") && text.contains("client certificate"),
            "unexpected error: {text}"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn malformed_trust_bundle_fails_closed() {
        let root = temp_dir("bad-trust-bundle");
        let state_dir = root.join("state");
        let pki = test_pki::issue("wparse", "agent-1");
        test_pki::write_identity(&state_dir, &pki);
        let cfg = managed_config(&state_dir, Some("not a pem certificate".to_string()), None);
        let identity = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        let err = match identity.connector() {
            Ok(_) => panic!("malformed trust bundle must fail"),
            Err(err) => err,
        };
        let text = err.to_string();
        assert!(
            text.contains("trust_bundle") && text.contains("no PEM certificates"),
            "unexpected error: {text}"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn identity_is_stable_when_nothing_changes() {
        let root = temp_dir("stable");
        let state_dir = root.join("state");
        test_pki::write_identity(&state_dir, &test_pki::issue("wparse", "agent-1"));
        let cfg = managed_config(&state_dir, Some("bundle".to_string()), None);
        let first = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        let second = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        assert_eq!(first, second, "稳定配置不得每拍重建 sink");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn identity_changes_when_certificate_files_change() {
        let root = temp_dir("stamp");
        let state_dir = root.join("state");
        test_pki::write_identity(&state_dir, &test_pki::issue("wparse", "agent-1"));
        let cfg = managed_config(&state_dir, Some("bundle".to_string()), None);
        let first = TcpTlsIdentity::resolve(&cfg).expect("tls identity");

        // 续期写入新证书（同时也 bumped generation）；身份必须变化以触发重建连接。
        let paths = ClientIdentityPaths::under(&state_dir);
        let replacement = test_pki::issue("wparse", "agent-2").client_cert_pem;
        client_identity::store_client_certificate(&paths, &replacement).expect("store cert");
        let second = TcpTlsIdentity::resolve(&cfg).expect("tls identity");
        assert_ne!(
            first, second,
            "certificate change must invalidate the sink identity"
        );
        let _ = fs::remove_dir_all(root);
    }
}
