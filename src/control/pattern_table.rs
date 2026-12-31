//! 知识库 agent 模式表的统一实现（加载、落盘、刷新、内置兜底）。
//!
//! 三张表共用同一形态（版本 + 分类 + 条目，`server-software` 额外带 `exclude`），
//! 统一经网关 `POST /api/v1/agent/knowledge-tables:poll` 一次拉取：
//!
//! | 表 | 落盘文件 | 条目键 | 上限 | 匹配语义（消费端） |
//! |---|---|---|---|---|
//! | `server_software` | `state/server_software.json` | `patterns` | 2048 | 词元/子串（`discovery/package.rs`） |
//! | `security_libraries` | `state/security_libraries.json` | `stems` | 512 | 库族前缀（`discovery/library.rs`） |
//! | `governed_software` | `state/governed_software.json` | `patterns` | 512 | 有序子串（`discovery/governed.rs`） |
//!
//! ## 拿不到怎么办（fail-safe，不是 fail-closed）
//!
//! 未入网 / 旧网关（404）/ 网络失败 / 响应坏 → **沿用上一份已落盘的策略**；
//! 从未拿到过 → 用代码内置最小集（与迁移前各白名单一致）。空表会让发现面静默失效，
//! 不能当权限面那样 fail-closed。
//!
//! ## 本机也要校验
//!
//! 网关装载时已经校验过一次，这里再守一道（条目长度 / 总数 / 控制字符）：
//! 响应坏或被人改过都该退回到可用的那份，而不是让发现面崩溃。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wist_contracts::API_VERSION_V1;
use wist_shared::time::now_rfc3339;

use crate::config::agent_config::AgentConfig;
use crate::control::enrollment::enrollment_http_client;
use crate::fs_async::write_json_atomic_async;

/// 与网关约定的 `kind`（网关侧在 `api/knowledge_tables.rs`）。
const POLL_KIND: &str = "knowledge_tables";
const POLL_PATH: &str = "/api/v1/agent/knowledge-tables:poll";
/// 拉取超时：与其它 `:poll` 同量级（不能吃掉主循环 tick）。
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// 一张模式表的声明（与网关 `PatternTableSpec` / 知识库 `scripts/tables.py` 对应）。
pub struct PatternTableSpec {
    pub name: &'static str,
    pub state_file: &'static str,
    pub items_key: &'static str,
    pub allow_exclude: bool,
    pub max_item_chars: usize,
    pub max_total_items: usize,
    pub max_categories: usize,
    /// 代码内置最小集（网关不可达 / 旧网关 / 旧知识包时用）。
    pub builtin_categories: &'static [(&'static str, &'static [&'static str])],
    pub builtin_exclude: &'static [&'static str],
}

pub const SERVER_SOFTWARE: PatternTableSpec = PatternTableSpec {
    name: "server_software",
    state_file: "server_software.json",
    items_key: "patterns",
    allow_exclude: true,
    max_item_chars: 64,
    max_total_items: 2048,
    max_categories: 64,
    builtin_categories: SERVER_SOFTWARE_BUILTIN,
    builtin_exclude: SERVER_SOFTWARE_BUILTIN_EXCLUDED,
};

pub const SECURITY_LIBRARIES: PatternTableSpec = PatternTableSpec {
    name: "security_libraries",
    state_file: "security_libraries.json",
    items_key: "stems",
    allow_exclude: false,
    max_item_chars: 64,
    max_total_items: 512,
    max_categories: 64,
    builtin_categories: SECURITY_LIBRARIES_BUILTIN,
    builtin_exclude: &[],
};

pub const GOVERNED_SOFTWARE: PatternTableSpec = PatternTableSpec {
    name: "governed_software",
    state_file: "governed_software.json",
    items_key: "patterns",
    allow_exclude: false,
    max_item_chars: 64,
    max_total_items: 512,
    max_categories: 64,
    builtin_categories: GOVERNED_SOFTWARE_BUILTIN,
    builtin_exclude: &[],
};

pub const ALL_TABLES: &[&PatternTableSpec] =
    &[&SERVER_SOFTWARE, &SECURITY_LIBRARIES, &GOVERNED_SOFTWARE];

/// 一份生效的模式表。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternTable {
    /// 来自知识库的哪一版（0 = 空载 / 内置）。
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub categories: Vec<PatternCategory>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub fetched_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternCategory {
    pub id: String,
    #[serde(default)]
    pub items: Vec<String>,
}

const SERVER_SOFTWARE_BUILTIN: &[(&str, &[&str])] = &[
    (
        "database",
        &[
            "postgresql",
            "postgres",
            "mysql",
            "mariadb",
            "sql server",
            "sqlserver",
            "mssql",
            "oracle",
            "mongodb",
            "redis",
            "memcached",
            "clickhouse",
            "elasticsearch",
            "opensearch",
            "cassandra",
            "couchbase",
            "influxdb",
            "neo4j",
            "tidb",
            // Windows 常见数据库服务的可执行名 / 服务名（与 knowledge `server-software.toml` 同步）。
            "mysqld.exe",
            "mariadbd.exe",
            "postgres.exe",
            "mongod.exe",
            "redis-server.exe",
            "memcached.exe",
            "sqlservr.exe",
            "mssqlserver",
            "influxd.exe",
            "elasticsearch.exe",
            "kingbase",
            "oceanbase",
            "shentong",
            "gbase",
            "uxdb",
            "达梦",
            "dameng",
            "dm8",
            "人大金仓",
            "瀚高",
            "神通数据库",
            "南大通用",
            "优炫数据库",
        ],
    ),
    (
        "web",
        &[
            "internet information services",
            "iis",
            "nginx",
            "apache",
            "httpd",
            "tomcat",
            "jetty",
            "wildfly",
            "jboss",
            "weblogic",
            "websphere",
            "glassfish",
            "haproxy",
            "traefik",
            "caddy",
            "envoy",
            "varnish",
            "lighttpd",
            "openresty",
            "tongweb",
            "tongtech",
            "inforsuite",
            "宝兰德",
            "东方通",
            "中创",
            // Windows 常见 Web 服务的可执行名 / 服务名。
            "nginx.exe",
            "httpd.exe",
            "w3wp.exe",
            "w3svc",
            "iisexpress.exe",
            "tomcat8.exe",
            "tomcat9.exe",
            "tomcat10.exe",
            "tomcat11.exe",
        ],
    ),
    (
        "messaging",
        &[
            "kafka",
            "rabbitmq",
            "activemq",
            "zookeeper",
            "nacos",
            "rocketmq",
            "pulsar",
            "emqx",
            "mosquitto",
            "consul",
            "etcd",
        ],
    ),
    (
        "runtime",
        &[
            "jdk",
            "jre",
            "java",
            "openjdk",
            "temurin",
            "adoptium",
            "python",
            "node.js",
            "nodejs",
            "dotnet",
            "net runtime",
            "net core",
            "net sdk",
            "php",
            "ruby",
            "erlang",
            "golang",
            // Windows 常见运行时的可执行名。
            "python.exe",
            "node.exe",
            "javaw.exe",
        ],
    ),
    (
        "monitoring",
        &[
            "telegraf",
            "filebeat",
            "metricbeat",
            "heartbeat",
            "winlogbeat",
            "fluent-bit",
            "fluentd",
            "logstash",
            "prometheus",
            "grafana",
            "zabbix",
            "datadog",
            "splunk",
            "elastic agent",
            "new relic",
            "nagios",
            "collectd",
            "victoriametrics",
            "opentelemetry",
            "kibana",
            "splunkd.exe",
        ],
    ),
    (
        "security",
        &[
            "defender",
            "crowdstrike",
            "sentinelone",
            "symantec",
            "mcafee",
            "eset",
            "kaspersky",
            "trend micro",
            "sophos",
            "bitdefender",
            "cortex xdr",
            "qianxin",
            "venustech",
            "topsec",
            "sangfor",
            "nsfocus",
            "dbappsecurity",
            "asiainfo",
            "奇安信",
            "启明星辰",
            "天融信",
            "深信服",
            "绿盟",
            "安恒",
            "亚信",
            "msmpeng.exe",
        ],
    ),
    (
        "remote_access",
        &[
            "openssh",
            "openvpn",
            "wireguard",
            "tailscale",
            "zerotier",
            "anyconnect",
            "globalprotect",
            "sshd.exe",
            "openvpnserv.exe",
            "wireguardtunnel",
        ],
    ),
    (
        "virtualization",
        &[
            "docker",
            "containerd",
            "podman",
            "vmware",
            "hyper-v",
            "virtualbox",
            "qemu",
            "dockerd.exe",
        ],
    ),
    (
        "backup",
        &[
            "veeam",
            "commvault",
            "acronis",
            "backup exec",
            "netbackup",
            "bacula",
        ],
    ),
    (
        "mail_collab",
        &[
            "exchange server",
            "sharepoint",
            "hmailserver",
            "postfix",
            "dovecot",
            "exim",
            "sendmail",
            "coremail",
            "eyou",
            "亿邮",
        ],
    ),
    (
        "directory",
        &["active directory", "domain services", "domain controller"],
    ),
    (
        // 财务 / ERP / 商业管理软件（国产为主，也包含 SAP / Infor 这类在华部署的商用产品）。
        "finance_erp",
        &[
            "kingdee",
            "yonyou",
            "ufida",
            "inspur",
            "digiwin",
            "yuanguang",
            "sap",
            "infor",
            "jd edwards",
            "金蝶",
            "用友",
            "浪潮",
            "远光",
            "鼎捷",
            "新中大",
            "金算盘",
        ],
    ),
    (
        // 国内 OA / 协同办公服务端（跑在服务器上的办公系统）。
        "office_oa",
        &[
            "weaver",
            "seeyon",
            "landray",
            "tongda oa",
            "泛微",
            "致远",
            "蓝凌",
            "通达oa",
            "通达办公",
        ],
    ),
];

const SERVER_SOFTWARE_BUILTIN_EXCLUDED: &[&str] = &[
    "management studio",
    "sql server data tools",
    "report builder",
    "sql server migration assistant",
    "visual studio",
    "sap gui",
    "sap logon",
];

const SECURITY_LIBRARIES_BUILTIN: &[(&str, &[&str])] = &[
    (
        "crypto",
        &[
            "libssl",
            "libcrypto",
            "libgnutls",
            "libgcrypt",
            "libmbedtls",
            "libmbedcrypto",
            "libmbedx509",
            "libwolfssl",
            "libnss3",
            "libnssutil3",
            "libsmime3",
            "libnspr4",
            "libssl3",
            "libnettle",
            "libhogweed",
            "libgmp",
            "libsodium",
            "libp11-kit",
            "libtasn1",
            "libgpg-error",
            "libcryptopp",
            "libbotan",
            "libtomcrypt",
        ],
    ),
    ("ssh", &["libssh", "libssh2"]),
    ("network", &["libcurl", "libnghttp2", "libnghttp3"]),
    (
        "compression",
        &[
            "libz",
            "libbz2",
            "liblzma",
            "libzstd",
            "liblz4",
            "libbrotlienc",
            "libbrotlidec",
            "libbrotlicommon",
            "libsnappy",
        ],
    ),
    ("xml", &["libxml2", "libxslt", "libexpat"]),
    ("database", &["libsqlite3"]),
    (
        "auth",
        &[
            "libkrb5",
            "libk5crypto",
            "libgssapi_krb5",
            "libldap",
            "liblber",
            "libsasl2",
            "libpam",
            "libpolkit-gobject-1",
            "libcap",
            "libaudit",
            "libselinux",
            "libseccomp",
        ],
    ),
    (
        "image",
        &[
            "libpng",
            "libpng16",
            "libpng12",
            "libjpeg",
            "libturbojpeg",
            "libtiff",
            "libwebp",
            "libfreetype",
        ],
    ),
    (
        "regex",
        &[
            "libpcre",
            "libpcre2-8",
            "libpcre2-16",
            "libpcre2-32",
            "libpcre2-posix",
        ],
    ),
];

const GOVERNED_SOFTWARE_BUILTIN: &[(&str, &[&str])] = &[
    (
        "agent",
        &[
            "wist-agentd",
            "wparse",
            "vector",
            "filebeat",
            "fluent-bit",
            "telegraf",
            "node_exporter",
            "promtail",
        ],
    ),
    (
        "middleware",
        &[
            "postgres",
            "mysqld",
            "mariadbd",
            "mongod",
            "clickhouse",
            "doris",
            "oracle",
            "kafka",
            "rabbitmq",
            "nats",
            "pulsar",
            "rocketmq",
            "redis",
            "memcached",
            "varnish",
            "nginx",
            "httpd",
            // Windows 服务端常见进程 / 服务名（`sqlservr.exe` / `w3wp.exe` / `W3SVC`）。
            "sqlservr",
            "sqlserver",
            "mssql",
            "w3wp",
            "w3svc",
            "iisexpress",
            "apache2",
            "caddy",
            "haproxy",
            "traefik",
            "envoy",
        ],
    ),
    (
        "runtime",
        &[
            "java", "python", "node", "dotnet", "php-fpm", "ruby", "gunicorn", "uvicorn",
        ],
    ),
];

static BUILTINS: OnceLock<HashMap<&'static str, Arc<PatternTable>>> = OnceLock::new();
static ACTIVE: OnceLock<RwLock<HashMap<&'static str, Arc<PatternTable>>>> = OnceLock::new();

fn builtin_table(spec: &PatternTableSpec) -> PatternTable {
    PatternTable {
        version: 0,
        categories: spec
            .builtin_categories
            .iter()
            .map(|(id, items)| PatternCategory {
                id: (*id).to_string(),
                items: items.iter().map(|item| (*item).to_string()).collect(),
            })
            .collect(),
        exclude: spec
            .builtin_exclude
            .iter()
            .map(|item| (*item).to_string())
            .collect(),
        fetched_at: String::new(),
    }
}

fn builtins() -> &'static HashMap<&'static str, Arc<PatternTable>> {
    BUILTINS.get_or_init(|| {
        ALL_TABLES
            .iter()
            .map(|spec| (spec.name, Arc::new(builtin_table(spec))))
            .collect()
    })
}

/// 代码内置最小集（只读）。
///
/// 静态表走缓存；未登记的自定义 spec（测试/未来插件）现算一份，不 panic。
pub(crate) fn builtin(spec: &PatternTableSpec) -> Arc<PatternTable> {
    builtins()
        .get(spec.name)
        .cloned()
        .unwrap_or_else(|| Arc::new(builtin_table(spec)))
}

/// 当前生效的表：网关下发（或落盘恢复）的那份；没有就用内置最小集。
pub(crate) fn active(spec: &PatternTableSpec) -> Arc<PatternTable> {
    let lock = ACTIVE.get_or_init(|| RwLock::new(HashMap::new()));
    lock.read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(spec.name)
        .cloned()
        .unwrap_or_else(|| builtin(spec))
}

/// 应用一份表（`None` = 回到内置最小集）。
pub(crate) fn apply(spec: &PatternTableSpec, table: Option<&PatternTable>) {
    let lock = ACTIVE.get_or_init(|| RwLock::new(HashMap::new()));
    let mut guard = lock
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match table {
        Some(table) => {
            guard.insert(spec.name, Arc::new(table.clone()));
        }
        None => {
            guard.remove(spec.name);
        }
    }
}

pub fn path_for(spec: &PatternTableSpec, state_dir: &Path) -> PathBuf {
    state_dir.join(spec.state_file)
}

/// 读落盘的那份（坏文件 = 当作没有，不阻塞启动）。
pub fn load(spec: &PatternTableSpec, state_dir: &Path) -> Option<PatternTable> {
    let path = path_for(spec, state_dir);
    let text = std::fs::read_to_string(&path).ok()?;
    match serde_json::from_str::<PatternTable>(&text) {
        Ok(table) => {
            if table.categories.is_empty() {
                return None;
            }
            let table = sanitize(spec, table);
            (!table.categories.is_empty()).then_some(table)
        }
        Err(err) => {
            log::warn!(
                "event=KnowledgeTableUnreadable table={} path={} detail={err}",
                spec.name,
                path.display()
            );
            None
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Returned {
    api_version: String,
    kind: String,
    #[serde(default)]
    tables: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    returned_at: String,
}

fn parse_returned_table(
    spec: &PatternTableSpec,
    value: &serde_json::Value,
) -> Option<PatternTable> {
    let obj = value.as_object()?;
    let version = obj.get("version")?.as_i64()?;
    let categories = match obj.get("categories") {
        None => Vec::new(),
        Some(value) => {
            let array = value.as_array()?;
            let mut categories = Vec::with_capacity(array.len());
            for item in array {
                let entry = item.as_object()?;
                let id = entry.get("id")?.as_str()?.to_string();
                let items = match entry.get(spec.items_key) {
                    None => Vec::new(),
                    Some(value) => value
                        .as_array()?
                        .iter()
                        .map(|item| item.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()?,
                };
                categories.push(PatternCategory { id, items });
            }
            categories
        }
    };
    let exclude = if spec.allow_exclude {
        match obj.get("exclude") {
            None => Vec::new(),
            Some(value) => value
                .as_array()?
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()?,
        }
    } else {
        Vec::new()
    };
    Some(PatternTable {
        version,
        categories,
        exclude,
        fetched_at: String::new(),
    })
}

/// 一次拉取全部 agent 模式表，逐表落盘并返回已应用的 `(spec, table)` 列表。
///
/// 单表缺失/坏只跳过该表（沿用落盘/内置值）；请求失败返回空列表。
pub(crate) async fn refresh_all(
    config: &AgentConfig,
    state_dir: &Path,
) -> Vec<(&'static PatternTableSpec, PatternTable)> {
    let Some(endpoint) = config.control_plane.endpoint.as_deref() else {
        return Vec::new();
    };
    let Some(agent_id) = config.agent.agent_id.as_deref() else {
        return Vec::new();
    };
    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            log::warn!("knowledge tables: failed to build client: {err}");
            return Vec::new();
        }
    };
    let url = format!("{}{POLL_PATH}", endpoint.trim_end_matches('/'));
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
            log::warn!("knowledge tables: request {url} failed: {err}");
            return Vec::new();
        }
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        log::debug!("knowledge tables: gateway has no {url} (old gateway), skipping");
        return Vec::new();
    }
    if !response.status().is_success() {
        log::warn!("knowledge tables: HTTP {} from {url}", response.status());
        return Vec::new();
    }
    let returned: Returned = match response.json().await {
        Ok(returned) => returned,
        Err(err) => {
            log::warn!("knowledge tables: invalid response from {url}: {err}");
            return Vec::new();
        }
    };
    if returned.api_version != API_VERSION_V1 || returned.kind != POLL_KIND {
        log::warn!(
            "knowledge tables: unexpected response (api_version={:?} kind={:?}) from {url}",
            returned.api_version,
            returned.kind
        );
        return Vec::new();
    }
    let mut applied = Vec::new();
    for spec in ALL_TABLES {
        let Some(value) = returned.tables.get(spec.name) else {
            continue;
        };
        let Some(table) = parse_returned_table(spec, value) else {
            log::warn!(
                "knowledge tables: malformed table {} in response",
                spec.name
            );
            continue;
        };
        if table.version <= 0 && table.categories.is_empty() {
            log::debug!(
                "knowledge tables: gateway has no {} rules (empty), using built-in table",
                spec.name
            );
            continue;
        }
        let table = sanitize(
            spec,
            PatternTable {
                fetched_at: now_rfc3339(),
                ..table
            },
        );
        if table.categories.is_empty() {
            log::warn!(
                "knowledge tables: sanitized table {} has no usable category, keeping previous",
                spec.name
            );
            continue;
        }
        if let Err(err) = write_json_atomic_async(&path_for(spec, state_dir), &table).await {
            log::warn!(
                "knowledge tables: write state for {} failed: {err}",
                spec.name
            );
        }
        log::info!(
            "event=KnowledgeTableApplied table={} version={} categories={} items={} returned_at={}",
            spec.name,
            table.version,
            table.categories.len(),
            table
                .categories
                .iter()
                .map(|c| c.items.len())
                .sum::<usize>()
                + table.exclude.len(),
            returned.returned_at
        );
        applied.push((*spec, table));
    }
    applied
}

/// 本机侧的最后一道校验：空白/超长/控制字符条目丢弃、重复分类丢弃、总数截到上限。
fn sanitize(spec: &PatternTableSpec, mut table: PatternTable) -> PatternTable {
    let mut seen_ids: Vec<String> = Vec::new();
    table.categories.retain_mut(|category| {
        let id = category.id.trim().to_lowercase();
        if id.is_empty() || seen_ids.iter().any(|seen| *seen == id) {
            return false;
        }
        seen_ids.push(id.clone());
        category.id = id;
        category.items = sanitize_items(spec, std::mem::take(&mut category.items));
        !category.items.is_empty()
    });
    if table.categories.len() > spec.max_categories {
        table.categories.truncate(spec.max_categories);
    }
    if spec.allow_exclude {
        table.exclude = sanitize_items(spec, std::mem::take(&mut table.exclude));
    } else {
        table.exclude.clear();
    }
    // 总数上限：先保排除项（它决定“不误收”），剩下的额度按分类顺序分。
    let mut remaining = spec.max_total_items;
    table.exclude.truncate(remaining);
    remaining -= table.exclude.len();
    for category in &mut table.categories {
        if category.items.len() > remaining {
            category.items.truncate(remaining);
        }
        remaining -= category.items.len();
    }
    table
        .categories
        .retain(|category| !category.items.is_empty());
    table
}

fn sanitize_items(spec: &PatternTableSpec, items: Vec<String>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    items
        .into_iter()
        .filter_map(|item| {
            let trimmed = item.trim().to_lowercase();
            if trimmed.is_empty()
                || trimmed.chars().count() > spec.max_item_chars
                || trimmed.chars().any(char::is_control)
                || seen.iter().any(|seen| *seen == trimmed)
            {
                return None;
            }
            seen.push(trimmed.clone());
            Some(trimmed)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_tables_have_the_expected_shape() {
        let server = builtin(&SERVER_SOFTWARE);
        assert!(server.exclude.iter().any(|p| p == "management studio"));
        assert!(
            server
                .categories
                .iter()
                .find(|c| c.id == "database")
                .expect("database")
                .items
                .iter()
                .any(|item| item == "postgresql")
        );
        let security = builtin(&SECURITY_LIBRARIES);
        assert!(
            security
                .categories
                .iter()
                .find(|c| c.id == "crypto")
                .expect("crypto")
                .items
                .iter()
                .any(|item| item == "libssl")
        );
        let governed = builtin(&GOVERNED_SOFTWARE);
        let ids: Vec<&str> = governed.categories.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["agent", "middleware", "runtime"]);
        for spec in ALL_TABLES {
            let table = builtin(spec);
            assert!(
                table
                    .categories
                    .iter()
                    .map(|c| c.items.len())
                    .sum::<usize>()
                    + table.exclude.len()
                    <= spec.max_total_items
            );
        }
    }

    #[test]
    fn active_falls_back_to_builtin_when_nothing_applied() {
        assert!(
            active(&SERVER_SOFTWARE)
                .categories
                .iter()
                .any(|c| c.id == "database")
        );
        assert!(
            active(&SECURITY_LIBRARIES)
                .categories
                .iter()
                .any(|c| c.id == "crypto")
        );
        assert!(
            active(&GOVERNED_SOFTWARE)
                .categories
                .iter()
                .any(|c| c.id == "middleware")
        );
    }

    #[test]
    fn sanitize_drops_blank_duplicate_and_oversized_items() {
        let table = PatternTable {
            version: 2,
            categories: vec![
                PatternCategory {
                    id: " Database ".to_string(),
                    items: vec![
                        "postgresql".to_string(),
                        "POSTGRESQL".to_string(),
                        "  ".to_string(),
                        "x".repeat(SERVER_SOFTWARE.max_item_chars + 1),
                        "redis".to_string(),
                    ],
                },
                PatternCategory {
                    id: "database ".to_string(),
                    items: vec!["mysql".to_string()],
                },
                PatternCategory {
                    id: "web".to_string(),
                    items: vec!["nginx".to_string()],
                },
            ],
            exclude: vec![" Management Studio ".to_string(), "".to_string()],
            fetched_at: String::new(),
        };
        let sanitized = sanitize(&SERVER_SOFTWARE, table);
        assert_eq!(sanitized.categories.len(), 2);
        assert_eq!(sanitized.categories[0].id, "database");
        assert_eq!(
            sanitized.categories[0].items,
            vec!["postgresql".to_string(), "redis".to_string()]
        );
        assert_eq!(sanitized.exclude, vec!["management studio".to_string()]);
    }

    #[test]
    fn a_bad_state_file_is_ignored() {
        let dir = std::env::temp_dir().join("wist-agentd-pattern-tables-bad");
        let _ = std::fs::create_dir_all(&dir);
        let path = path_for(&SERVER_SOFTWARE, &dir);
        std::fs::write(&path, r#"{"version":1,"categories":[]}"#).unwrap();
        assert!(load(&SERVER_SOFTWARE, &dir).is_none());
        std::fs::write(&path, "not json").unwrap();
        assert!(load(&SERVER_SOFTWARE, &dir).is_none());
        // 旧版按表存储的格式（`server_software_version` + `patterns`）不应当作空表应用：
        // 字段名对不上就回落内置最小集，等下一拍网关刷新覆盖。
        std::fs::write(
            &path,
            r#"{"server_software_version":2,"categories":[{"id":"database","patterns":["postgresql"]}],"exclude":[]}"#,
        )
        .unwrap();
        assert!(load(&SERVER_SOFTWARE, &dir).is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn specs_are_unique_and_have_builtin_categories() {
        let mut names: Vec<&str> = Vec::new();
        let mut files: Vec<&str> = Vec::new();
        for spec in ALL_TABLES {
            assert!(!names.contains(&spec.name), "重复表名 {}", spec.name);
            assert!(
                !files.contains(&spec.state_file),
                "重复落盘文件 {}",
                spec.state_file
            );
            names.push(spec.name);
            files.push(spec.state_file);
            assert!(
                !spec.builtin_categories.is_empty(),
                "{} 应当有内置最小集",
                spec.name
            );
        }
        assert_eq!(
            names,
            vec!["server_software", "security_libraries", "governed_software"]
        );
    }

    #[test]
    fn returned_table_parsing_is_strict_and_spec_driven() {
        let good = serde_json::json!({
            "version": 3,
            "categories": [
                {"id": "database", "patterns": ["postgresql"]},
                {"id": "web", "patterns": ["nginx"]}
            ],
            "exclude": ["management studio"]
        });
        let table = parse_returned_table(&SERVER_SOFTWARE, &good).expect("good table");
        assert_eq!(table.version, 3);
        assert_eq!(table.categories.len(), 2);
        assert_eq!(table.exclude, vec!["management studio"]);

        // items_key 由 spec 决定：security_libraries 读 stems。
        let stems = serde_json::json!({
            "version": 1,
            "categories": [{"id": "crypto", "stems": ["libssl"]}]
        });
        let table = parse_returned_table(&SECURITY_LIBRARIES, &stems).expect("stems table");
        assert_eq!(table.categories[0].items, vec!["libssl"]);
        // 非 allow_exclude 的表即使响应带了 exclude 也不接受。
        let with_exclude = serde_json::json!({
            "version": 1,
            "categories": [{"id": "crypto", "stems": ["libssl"]}],
            "exclude": ["x"]
        });
        let table = parse_returned_table(&SECURITY_LIBRARIES, &with_exclude).expect("table");
        assert!(table.exclude.is_empty());

        // 坏形状整表拒收（不静默丢掉某条分类/条目后拿半表上线）。
        for bad in [
            serde_json::json!({"categories": []}),
            serde_json::json!({"version": "1", "categories": []}),
            serde_json::json!({"version": 1, "categories": {}}),
            serde_json::json!({"version": 1, "categories": [{"patterns": ["x"]}]}),
            serde_json::json!({"version": 1, "categories": [{"id": "x", "patterns": [1]}]}),
            serde_json::json!({"version": 1, "categories": [{"id": "x", "patterns": "not-array"}]}),
            serde_json::json!({"version": 1, "categories": [], "exclude": [1]}),
        ] {
            assert!(
                parse_returned_table(&SERVER_SOFTWARE, &bad).is_none(),
                "应该拒收：{bad}"
            );
        }
    }

    #[test]
    fn sanitize_total_cap_counts_exclude_and_clears_disallowed_exclude() {
        let mut table = PatternTable {
            version: 1,
            categories: vec![PatternCategory {
                id: "database".to_string(),
                items: (0..SERVER_SOFTWARE.max_total_items)
                    .map(|i| format!("item{i}"))
                    .collect(),
            }],
            exclude: vec!["management studio".to_string(), "visual studio".to_string()],
            fetched_at: String::new(),
        };
        let sanitized = sanitize(&SERVER_SOFTWARE, table.clone());
        let total = sanitized
            .categories
            .iter()
            .map(|c| c.items.len())
            .sum::<usize>()
            + sanitized.exclude.len();
        assert_eq!(total, SERVER_SOFTWARE.max_total_items);
        assert_eq!(
            sanitized.exclude,
            vec!["management studio".to_string(), "visual studio".to_string()],
            "排除项优先保留"
        );
        assert_eq!(
            sanitized.categories[0].items.len(),
            SERVER_SOFTWARE.max_total_items - 2
        );

        table.categories = vec![PatternCategory {
            id: "crypto".to_string(),
            items: vec!["libssl".to_string()],
        }];
        table.exclude = vec!["not allowed".to_string()];
        let sanitized = sanitize(&SECURITY_LIBRARIES, table);
        assert!(
            sanitized.exclude.is_empty(),
            "非 allow_exclude 表必须清空 exclude"
        );
    }

    #[test]
    fn load_roundtrip_sanitizes_state() {
        let dir = std::env::temp_dir().join("wist-agentd-pattern-tables-load");
        let _ = std::fs::create_dir_all(&dir);
        let path = path_for(&SERVER_SOFTWARE, &dir);
        let state = serde_json::json!({
            "version": 4,
            "categories": [{
                "id": " Database ",
                "items": ["PostgreSQL", "postgresql", "nginx"]
            }],
            "exclude": ["Visual Studio", "  "],
            "fetched_at": "2026-12-29T00:00:00Z"
        });
        std::fs::write(&path, state.to_string()).unwrap();
        let table = load(&SERVER_SOFTWARE, &dir).expect("valid state");
        assert_eq!(table.version, 4);
        assert_eq!(table.categories[0].id, "database");
        assert_eq!(
            table.categories[0].items,
            vec!["postgresql".to_string(), "nginx".to_string()]
        );
        assert_eq!(table.exclude, vec!["visual studio".to_string()]);
        assert_eq!(table.fetched_at, "2026-12-29T00:00:00Z");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn apply_and_active_roundtrip_then_fall_back_to_builtin() {
        // 用独立表名，避免污染静态表（单测并行跑）。
        static CUSTOM: &[(&str, &[&str])] = &[("custom", &["alpha"])];
        let spec = PatternTableSpec {
            name: "test_apply_roundtrip",
            state_file: "test_apply_roundtrip.json",
            items_key: "patterns",
            allow_exclude: false,
            max_item_chars: 64,
            max_total_items: 16,
            max_categories: 4,
            builtin_categories: CUSTOM,
            builtin_exclude: &[],
        };
        let table = PatternTable {
            version: 3,
            categories: vec![PatternCategory {
                id: "custom".to_string(),
                items: vec!["beta".to_string()],
            }],
            exclude: Vec::new(),
            fetched_at: String::new(),
        };
        apply(&spec, Some(&table));
        assert_eq!(active(&spec).version, 3);
        assert_eq!(active(&spec).categories[0].items, vec!["beta"]);
        apply(&spec, None);
        assert_eq!(active(&spec).version, 0);
        assert_eq!(active(&spec).categories[0].items, vec!["alpha"]);
    }
}
