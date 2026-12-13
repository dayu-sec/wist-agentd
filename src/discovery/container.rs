//! Container discovery probe.
//!
//! 本探针同时回答两个问题：「看见了哪些容器」与「哪些运行时**看见了却读不了**」。
//! 后者必须说出来：`Ok` + 空列表会把「非 root 读不到 `/run/containerd`」当成「这台机器
//! 没跑容器」，而下游对这两件事的结论相反（空集 vs 该采而采不了）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput, UnobservedSource};

#[cfg(target_os = "macos")]
mod docker_macos;

/// 「看不见容器运行时」在 [`UnobservedSource::subject`] 里的稳定键。
///
/// 下游（指标记账）按它把「看见了但读不了」挂到 `container_metrics` 域上；
/// 换个字符串就是静默失联，所以定义在这里、只此一份。
pub(crate) const UNOBSERVED_SUBJECT: &str = "container_runtime";

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Probe")]
pub struct ContainerDiscoveryProbe;

impl DiscoveryProbe for ContainerDiscoveryProbe {
    fn name(&self) -> &'static str {
        "container"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        // 这是**内建默认值**：与策展数据 `wist-knowledge/aspect-policies.toml` 里的
        // `default_interval_seconds` 同值，只在拿不到平台下发的策略表（断网 / 网关未配表）时生效。
        // 拿得到表就由表盖过（见 `DiscoveryRuntime` 的到期判定）；改策展值不必改这里。

        std::time::Duration::from_secs(300)
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let discovered_at = now_rfc3339();
        let source = self.source().as_str().to_string();
        let observed_at = discovered_at.clone();
        let origin_id = format!("{}:{}:{}", source, self.name(), observed_at);
        let scan =
            discover_containers_in_roots(&default_container_runtime_roots()).map_err(|err| {
                super::probe_failed(
                    self.name(),
                    self.source(),
                    format!("container discovery failed: {err}"),
                )
            })?;
        let unobserved = scan.unobserved;
        // 只有 macOS 分支会往里 push（宿主问 Docker）；Linux 上它就是只读的。
        #[cfg(target_os = "macos")]
        let mut unobserved = unobserved;

        let mut resources = Vec::with_capacity(scan.containers.len());
        let mut targets = Vec::with_capacity(scan.containers.len());
        for container in scan.containers {
            let resource_id = container.container_id.clone();
            let mut attributes = BTreeMap::new();
            attributes.insert("container.id".to_string(), container.container_id.clone());
            attributes.insert("container.name".to_string(), container.name.clone());
            if let Some(image) = &container.image {
                attributes.insert("container.image".to_string(), image.clone());
            }
            attributes.insert(
                "container.runtime".to_string(),
                container.runtime.to_string(),
            );
            let mut execution_hints = BTreeMap::new();
            execution_hints.insert(
                "container.runtime".to_string(),
                container.runtime.to_string(),
            );
            if let Some(namespace) = &container.runtime_namespace {
                attributes.insert("container.runtime.namespace".to_string(), namespace.clone());
                execution_hints
                    .insert("container.runtime.namespace".to_string(), namespace.clone());
            }
            if let Some(pid) = container.pid {
                execution_hints.insert("pid".to_string(), pid.to_string());
            }
            if let Some(cgroup_path) = &container.cgroup_path {
                execution_hints.insert("cgroup.path".to_string(), cgroup_path.clone());
            }
            if let Some(namespace) = &container.k8s_namespace_name {
                attributes.insert("k8s.namespace.name".to_string(), namespace.clone());
                execution_hints.insert("k8s.namespace.name".to_string(), namespace.clone());
            }
            if let Some(pod_uid) = &container.k8s_pod_uid {
                attributes.insert("k8s.pod.uid".to_string(), pod_uid.clone());
                execution_hints.insert("k8s.pod.uid".to_string(), pod_uid.clone());
            }
            if let Some(pod_name) = &container.k8s_pod_name {
                attributes.insert("k8s.pod.name".to_string(), pod_name.clone());
                execution_hints.insert("k8s.pod.name".to_string(), pod_name.clone());
            }
            if let Some(container_name) = &container.k8s_container_name {
                attributes.insert("k8s.container.name".to_string(), container_name.clone());
                execution_hints.insert("k8s.container.name".to_string(), container_name.clone());
            }

            resources.push(DiscoveredResource {
                resource_id: resource_id.clone(),
                kind: "container".to_string(),
                origin_idx: 0,
                attributes,
                discovered_at: discovered_at.clone(),
                last_seen_at: discovered_at.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            });
            // 发布端口是独立资源：`governed` 会按 `container.id` 把它挂到容器 unit 上
            // （宿主 `service_endpoint` 挂的是 `docker-proxy`，挂不到容器）。
            for port in &container.ports {
                let mut attributes = BTreeMap::from([
                    ("container.id".to_string(), container.container_id.clone()),
                    ("container.name".to_string(), container.name.clone()),
                    ("endpoint.protocol".to_string(), "tcp".to_string()),
                    ("endpoint.bind.ip".to_string(), port.host_ip.clone()),
                    ("endpoint.bind.port".to_string(), port.host_port.to_string()),
                    (
                        "endpoint.container.port".to_string(),
                        port.container_port.to_string(),
                    ),
                ]);
                if let Some(image) = &container.image {
                    attributes.insert("container.image".to_string(), image.clone());
                }
                resources.push(DiscoveredResource {
                    resource_id: format!("{}:port:{}", container.container_id, port.host_port),
                    kind: "container_port".to_string(),
                    origin_idx: 0,
                    attributes,
                    discovered_at: discovered_at.clone(),
                    last_seen_at: discovered_at.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
            }
            targets.push(DiscoveredTarget {
                target_id: container.container_id,
                kind: "container".to_string(),
                origin_idx: 0,
                resource_ref: resource_id,
                execution_hints,
                state: "active".to_string(),
            });
        }

        // macOS：容器在独立的 Linux VM 里，宿主扫不到运行时根目录，只能问 Docker。
        // 与上面同一套资源形状（`container`）+ 每条发布端口一个 `container_port`
        // （数据库自探靠它找到容器里的库）。
        #[cfg(target_os = "macos")]
        match docker_macos::scan_containers() {
            // 这台机器上没有 Docker socket（没装 / 没起）：不是故障，只是没有容器这一路。
            docker_macos::MacContainerScan::NoRuntime => {}
            // socket 在但连不上 / 答不了：**看不见**，不能当成「没有容器」。
            docker_macos::MacContainerScan::Unreadable { socket, detail } => {
                unobserved.push(UnobservedSource {
                    subject: UNOBSERVED_SUBJECT.to_string(),
                    location: socket.display().to_string(),
                    detail,
                });
            }
            docker_macos::MacContainerScan::Observed(docker) => {
                for container in docker {
                    let resource_id = container.id.clone();
                    let attributes = BTreeMap::from([
                        ("container.id".to_string(), container.id.clone()),
                        ("container.name".to_string(), container.name.clone()),
                        ("container.runtime".to_string(), "docker".to_string()),
                        ("container.image".to_string(), container.image.clone()),
                    ]);
                    resources.push(DiscoveredResource {
                        resource_id: resource_id.clone(),
                        kind: "container".to_string(),
                        origin_idx: 0,
                        attributes,
                        discovered_at: discovered_at.clone(),
                        last_seen_at: discovered_at.clone(),
                        health: "healthy".to_string(),
                        source: self.name().to_string(),
                    });
                    // **不**发 `container` target：target 会被映射成 `container_metrics` 采集，
                    // 而 macOS 上容器的 cgroup 在 Linux VM 里，宿主采不到 —— 发了只会得到
                    // 一堆假失败。这里只留资源：它进事实摘要（`container_names`），
                    // 供知识库按 `container:postgres` 门控单元，以及数据库自探拿发布端口。
                    //
                    // 看不到 cgroup 不等于没有容器：上面的 `MacContainerScan::Unreadable`
                    // 已经把「socket 在但读不了」单独报出去了，不靠这里假装空集。

                    for port in &container.ports {
                        let attributes = BTreeMap::from([
                            ("container.id".to_string(), container.id.clone()),
                            ("container.name".to_string(), container.name.clone()),
                            ("container.image".to_string(), container.image.clone()),
                            ("endpoint.protocol".to_string(), "tcp".to_string()),
                            ("endpoint.bind.ip".to_string(), port.host_ip.clone()),
                            ("endpoint.bind.port".to_string(), port.host_port.to_string()),
                            (
                                "endpoint.container.port".to_string(),
                                port.container_port.to_string(),
                            ),
                        ]);
                        resources.push(DiscoveredResource {
                            resource_id: format!("{}:port:{}", container.id, port.host_port),
                            kind: "container_port".to_string(),
                            origin_idx: 0,
                            attributes,
                            discovered_at: discovered_at.clone(),
                            last_seen_at: discovered_at.clone(),
                            health: "healthy".to_string(),
                            source: self.name().to_string(),
                        });
                    }
                }
            }
        }

        for record in &unobserved {
            log::warn!(
                "event=ContainerScanUnreadable subject=\"{}\" location=\"{}\" detail=\"{}\"",
                record.subject,
                record.location,
                record.detail
            );
        }

        Ok(ProbeOutput {
            probe: self.name().to_string(),
            source: self.source(),
            refreshed_at: discovered_at,
            origin: DiscoveryOrigin {
                origin_id,
                probe: self.name().to_string(),
                source,
                observed_at,
            },
            resources,
            targets,
            unobserved,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct ContainerRuntimeRoot {
    runtime: &'static str,
    runtime_namespace: Option<&'static str>,
    path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct ObservedContainer {
    container_id: String,
    name: String,
    /// 镜像引用（`postgres:16.16` / `bitnami/kafka:3.7`）。
    ///
    /// 容器里的软件没有宿主包记录，镜像名是它唯一的稳定身份来源；
    /// 拿不到就留空（不拿容器名猜）。
    image: Option<String>,
    /// 发布到宿主的 TCP 端口（`host_ip:host_port → container_port`）。
    ///
    /// Linux Docker 从 `config.v2.json` / `hostconfig.json` 读；containerd / k8s
    /// 没有这种端口绑定，通常为空。
    ports: Vec<ObservedContainerPort>,
    runtime: &'static str,
    runtime_namespace: Option<String>,
    pid: Option<u32>,
    cgroup_path: Option<String>,
    k8s_namespace_name: Option<String>,
    k8s_pod_uid: Option<String>,
    k8s_pod_name: Option<String>,
    k8s_container_name: Option<String>,
}

/// 一条容器发布端口。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedContainerPort {
    host_ip: String,
    host_port: u16,
    container_port: u16,
}

#[derive(Debug, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct OciRuntimeSpec {
    #[serde(default)]
    linux: Option<OciLinuxSpec>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct OciLinuxSpec {
    #[serde(default)]
    cgroups_path: Option<String>,
}

/// runc 写在任务目录里的 `state.json`（Docker / containerd 都有）。
///
/// pid 字段名随 runc 版本变：1.1+ 是 `init_process_pid`，更老的布局叫 `pid`。
/// **两个字段分开声明**，不用 `alias`：万一以后的版本同时写两个，`alias` 会因
/// duplicate field 解析失败（pid 又丢了），分开声明只是各取所需。
#[derive(Debug, Deserialize)]
struct OciRuntimeState {
    #[serde(default)]
    init_process_pid: Option<u32>,
    #[serde(default)]
    pid: Option<u32>,
}

fn default_container_runtime_roots() -> Vec<ContainerRuntimeRoot> {
    vec![
        ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("k8s.io"),
            path: PathBuf::from("/run/containerd/io.containerd.runtime.v2.task/k8s.io"),
        },
        ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("default"),
            path: PathBuf::from("/run/containerd/io.containerd.runtime.v2.task/default"),
        },
        ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("k8s.io"),
            path: PathBuf::from("/var/run/containerd/io.containerd.runtime.v2.task/k8s.io"),
        },
        ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("default"),
            path: PathBuf::from("/var/run/containerd/io.containerd.runtime.v2.task/default"),
        },
        ContainerRuntimeRoot {
            runtime: "docker",
            runtime_namespace: None,
            path: PathBuf::from("/run/docker/runtime-runc/moby"),
        },
        ContainerRuntimeRoot {
            runtime: "docker",
            runtime_namespace: None,
            path: PathBuf::from("/var/run/docker/runtime-runc/moby"),
        },
    ]
}

/// 一轮容器扫描的结果。
///
/// `containers` 为空有**两种**含义（见 `unobserved`）：确实没有容器（空集），
/// 或者运行时根目录看不了（看不见）。把两者混成一个空列表，下游就只能猜。
struct ContainerScan {
    containers: Vec<ObservedContainer>,
    unobserved: Vec<UnobservedSource>,
}

fn discover_containers_in_roots(roots: &[ContainerRuntimeRoot]) -> io::Result<ContainerScan> {
    let mut containers = BTreeMap::new();
    let mut unobserved = Vec::new();

    for root in roots {
        if !root.path.exists() {
            // 这个运行时根本没装（或没起）：不是「看不见」，也不该进空集之外任何结论。
            continue;
        }
        match read_runtime_root(root) {
            Ok(items) => {
                for container in items {
                    containers
                        .entry(container.container_id.clone())
                        .or_insert(container);
                }
            }
            // 非 root 运行的 agent 读不到 `/run/containerd`（0700）。把整轮探针报失败会让
            // 健康度永久标红，而静默当成「没有容器」又会让采集记账得出相反的结论
            // （空集 vs 该采而采不了）—— 所以如实记成「看不见」。
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                unobserved.push(UnobservedSource {
                    subject: UNOBSERVED_SUBJECT.to_string(),
                    location: root.path.display().to_string(),
                    detail: format!("权限不足，读不到运行时根目录：{err}"),
                });
            }
            Err(err) => return Err(err),
        }
    }

    Ok(ContainerScan {
        containers: containers.into_values().collect(),
        unobserved,
    })
}

fn read_runtime_root(root: &ContainerRuntimeRoot) -> io::Result<Vec<ObservedContainer>> {
    let mut containers = Vec::new();
    // 权限不足**往上抛**：调用方要把它记成「看不见」，不能在这里静默成空列表。
    let entries = match fs::read_dir(&root.path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(containers),
        Err(err) => return Err(err),
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(err) => return Err(err),
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !file_type.is_dir() {
            continue;
        }

        let container_id = entry.file_name().to_string_lossy().trim().to_string();
        if container_id.is_empty() {
            continue;
        }
        let task_dir = entry.path();
        let runtime_spec = read_runtime_spec(&task_dir);
        // Docker 的 `config.v2.json` / `hostconfig.json` 是 Linux 上**唯一**能拿到
        // 发布端口的地方：宿主侧监听属于 `docker-proxy`，它的 cgroup 不在容器里。
        let docker = if root.runtime == "docker" {
            docker_container_metadata(&container_id)
        } else {
            DockerContainerMetadata::default()
        };

        containers.push(ObservedContainer {
            name: discover_container_name(runtime_spec.as_ref())
                .or_else(|| docker.name.clone())
                .unwrap_or_else(|| container_id.clone()),
            image: discover_container_image(runtime_spec.as_ref(), root.runtime, &container_id),
            ports: docker.ports,
            container_id,
            runtime: root.runtime,
            runtime_namespace: root.runtime_namespace.map(str::to_string),
            pid: discover_container_pid(&task_dir),
            cgroup_path: discover_container_cgroup_path(runtime_spec.as_ref()),
            k8s_namespace_name: discover_annotation(
                runtime_spec.as_ref(),
                "io.kubernetes.cri.sandbox-namespace",
            ),
            k8s_pod_uid: discover_annotation(
                runtime_spec.as_ref(),
                "io.kubernetes.cri.sandbox-uid",
            ),
            k8s_pod_name: discover_annotation(
                runtime_spec.as_ref(),
                "io.kubernetes.cri.sandbox-name",
            ),
            k8s_container_name: discover_annotation(
                runtime_spec.as_ref(),
                "io.kubernetes.cri.container-name",
            ),
        });
    }

    Ok(containers)
}

fn discover_container_name(runtime_spec: Option<&OciRuntimeSpec>) -> Option<String> {
    runtime_spec
        .and_then(|spec| {
            [
                "io.kubernetes.cri.container-name",
                "io.containerd.runc.v2.container.metadata.name",
                "org.opencontainers.container.name",
            ]
            .into_iter()
            .find_map(|key| spec.annotations.get(key).cloned())
        })
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn discover_annotation(runtime_spec: Option<&OciRuntimeSpec>, key: &str) -> Option<String> {
    runtime_spec
        .and_then(|spec| spec.annotations.get(key).cloned())
        .filter(|value| !value.trim().is_empty())
}

/// 容器镜像引用：containerd / CRI 写在 annotations，docker 写在宿主的容器配置里。
///
/// 优先 annotations：那是运行时自己写的，不依赖 `/var/lib/docker` 的布局；
/// docker 的 runc 目录里没有镜像名，只能回落到 `config.v2.json` 的 `Config.Image`。
fn discover_container_image(
    runtime_spec: Option<&OciRuntimeSpec>,
    runtime: &str,
    container_id: &str,
) -> Option<String> {
    let from_annotations = runtime_spec
        .and_then(|spec| {
            [
                "io.kubernetes.cri.image-name",
                "io.containerd.image.name",
                "org.opencontainers.image.ref.name",
            ]
            .into_iter()
            .find_map(|key| spec.annotations.get(key).cloned())
        })
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if from_annotations.is_some() {
        return from_annotations;
    }
    if runtime == "docker" {
        return docker_container_image(container_id);
    }
    None
}

fn docker_container_image(container_id: &str) -> Option<String> {
    docker_container_image_in(Path::new(DOCKER_CONTAINERS_ROOT), container_id)
}

/// Docker 容器的名称与发布端口。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct DockerContainerMetadata {
    name: Option<String>,
    ports: Vec<ObservedContainerPort>,
}

/// 从 Docker 的 `config.v2.json` + `hostconfig.json` 读容器名与发布端口。
///
/// 为什么是这两份文件：Linux 上发布端口由宿主 `docker-proxy` 监听，它的 cgroup
/// 在 `docker.service` 里、**不在容器 cgroup**，端点探针无法把端口归到容器。
/// Docker 自己在这两份文件里记录了 `HostPort → ContainerPort` 的绑定，是唯一可靠来源。
fn docker_container_metadata(container_id: &str) -> DockerContainerMetadata {
    docker_container_metadata_in(Path::new(DOCKER_CONTAINERS_ROOT), container_id)
}

fn docker_container_metadata_in(
    containers_root: &Path,
    container_id: &str,
) -> DockerContainerMetadata {
    let dir = containers_root.join(container_id);
    let mut meta = DockerContainerMetadata::default();

    if let Ok(text) = fs::read_to_string(dir.join("config.v2.json"))
        && let Ok(parsed) = serde_json::from_str::<DockerContainerConfig>(&text)
    {
        meta.name = parsed
            .name
            .map(|value| value.trim().trim_start_matches('/').to_string())
            .filter(|value| !value.is_empty());
        if let Some(network) = parsed.network_settings {
            meta.ports = docker_ports_from_bindings(&network.ports);
        }
    }

    // `hostconfig.json` 的 `PortBindings` 是「发布」的权威来源；与
    // `NetworkSettings.Ports` 合并去重（两者通常一致，但 Docker 版本 / 状态重启后可能只留一份）。
    if let Ok(text) = fs::read_to_string(dir.join("hostconfig.json"))
        && let Ok(parsed) = serde_json::from_str::<DockerHostConfig>(&text)
    {
        for port in docker_ports_from_bindings(&parsed.port_bindings) {
            if !meta.ports.iter().any(|known| {
                known.host_ip == port.host_ip
                    && known.host_port == port.host_port
                    && known.container_port == port.container_port
            }) {
                meta.ports.push(port);
            }
        }
    }

    // `container_port` 的 resource_id 按 host_port 生成；同一 host_port 的多条绑定
    // （`0.0.0.0` 与 `::`）只留第一条，否则会产出重复 resource_id。
    let mut seen = BTreeSet::new();
    meta.ports.retain(|port| seen.insert(port.host_port));
    meta
}

fn docker_ports_from_bindings(
    bindings: &BTreeMap<String, Option<Vec<DockerPortBinding>>>,
) -> Vec<ObservedContainerPort> {
    let mut out = Vec::new();
    for (key, values) in bindings {
        let Some(values) = values else {
            continue;
        };
        let Some((port, protocol)) = key.rsplit_once('/') else {
            continue;
        };
        if !protocol.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let Ok(container_port) = port.trim().parse::<u16>() else {
            continue;
        };
        for binding in values {
            let Ok(host_port) = binding.host_port.trim().parse::<u16>() else {
                continue;
            };
            let host_ip = binding.host_ip.trim();
            out.push(ObservedContainerPort {
                host_ip: if host_ip.is_empty() {
                    "0.0.0.0".to_string()
                } else {
                    host_ip.to_string()
                },
                host_port,
                container_port,
            });
        }
    }
    out
}

/// Docker 的 data-root 默认在 `/var/lib/docker`；可配成别的目录时这里读不到
/// （拿不到就留空，不拿容器名猜）。
const DOCKER_CONTAINERS_ROOT: &str = "/var/lib/docker/containers";

/// 按容器 ID 直接读 Docker 元数据里的名字。
///
/// 给「容器探针没开 / 没覆盖到」的调用方用：名字是凭据身份的稳定口径，不能因为一个
/// 可选探针被关掉就退化（现场就是这么变成「审批用容器 ID、自探用地址」的）。
/// k8s / containerd 不走这条（没有 docker 目录），由调用方用 annotations 兜。
pub(crate) fn docker_container_name(container_id: &str) -> Option<String> {
    let container_id = container_id.trim();
    if container_id.is_empty() {
        return None;
    }
    docker_container_metadata_in(Path::new(DOCKER_CONTAINERS_ROOT), container_id).name
}

/// 从 `<data-root>/containers/<id>/config.v2.json` 的 `Config.Image` 取镜像引用。
///
/// 单独抽成“根目录可传”的形态，是为了能单测解析与缺失/损坏文件的行为 —— 否则这段
/// 只能靠现场 Docker 才能验证。
fn docker_container_image_in(containers_root: &Path, container_id: &str) -> Option<String> {
    let text =
        fs::read_to_string(containers_root.join(container_id).join("config.v2.json")).ok()?;
    let parsed: DockerContainerConfig = serde_json::from_str(&text).ok()?;
    parsed
        .config
        .and_then(|config| config.image)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[derive(Debug, Deserialize)]
struct DockerContainerConfig {
    #[serde(default, rename = "Config")]
    config: Option<DockerContainerConfigInner>,
    #[serde(default, rename = "Name")]
    name: Option<String>,
    #[serde(default, rename = "NetworkSettings")]
    network_settings: Option<DockerNetworkSettings>,
}

#[derive(Debug, Deserialize)]
struct DockerContainerConfigInner {
    #[serde(default, rename = "Image")]
    image: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DockerNetworkSettings {
    #[serde(default, rename = "Ports")]
    ports: BTreeMap<String, Option<Vec<DockerPortBinding>>>,
}

#[derive(Debug, Deserialize)]
struct DockerHostConfig {
    #[serde(default, rename = "PortBindings")]
    port_bindings: BTreeMap<String, Option<Vec<DockerPortBinding>>>,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
struct DockerPortBinding {
    #[serde(default, rename = "HostIp")]
    host_ip: String,
    #[serde(default, rename = "HostPort")]
    host_port: String,
}

/// 容器 init 进程的宿主 pid。
///
/// 两个来源都要认：
/// - containerd（shim v2）在任务目录写 `init.pid`；
/// - **Docker 只写 `state.json`**，pid 在 `init_process_pid`（更老的 runc 是 `pid`）。
///
/// 只读 `init.pid` 会让 Docker 容器拿不到 pid：采集侧只产出 `container.runtime`
/// 这类身份 hint（注册表里没有），于是「状态 succeeded、一条序列都没有」。
fn discover_container_pid(task_dir: &std::path::Path) -> Option<u32> {
    read_pid_file(&task_dir.join("init.pid"))
        .or_else(|| read_runtime_state_pid(&task_dir.join("state.json")))
}

fn read_pid_file(path: &std::path::Path) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    text.trim().parse::<u32>().ok()
}

fn read_runtime_state_pid(path: &std::path::Path) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    let state: OciRuntimeState = serde_json::from_str(&text).ok()?;
    state.init_process_pid.or(state.pid)
}

fn discover_container_cgroup_path(runtime_spec: Option<&OciRuntimeSpec>) -> Option<String> {
    runtime_spec
        .and_then(|spec| {
            spec.linux
                .as_ref()
                .and_then(|linux| linux.cgroups_path.clone())
        })
        .filter(|value| !value.trim().is_empty())
}

fn read_runtime_spec(task_dir: &std::path::Path) -> Option<OciRuntimeSpec> {
    let config_path = task_dir.join("config.json");
    let text = fs::read_to_string(config_path).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        ContainerRuntimeRoot, OciRuntimeSpec, discover_container_image, discover_container_pid,
        discover_containers_in_roots,
    };

    #[test]
    fn docker_image_falls_back_to_the_container_config() {
        let root = temp_dir("docker-image");
        let container = root.join("containers").join("abc123");
        fs::create_dir_all(&container).expect("mkdir");
        fs::write(
            container.join("config.v2.json"),
            r#"{"Config":{"Image":" docker.io/library/postgres:16.16 "}}"#,
        )
        .expect("write config");
        assert_eq!(
            super::docker_container_image_in(&root.join("containers"), "abc123"),
            Some("docker.io/library/postgres:16.16".to_string())
        );

        // 缺失 / 损坏 / 空镜像名：一律留空，不拿容器名猜。
        assert_eq!(
            super::docker_container_image_in(&root.join("containers"), "missing"),
            None
        );
        fs::write(container.join("config.v2.json"), b"{not json").expect("write bad");
        assert_eq!(
            super::docker_container_image_in(&root.join("containers"), "abc123"),
            None
        );
        fs::write(
            container.join("config.v2.json"),
            r#"{"Config":{"Image":"   "}}"#,
        )
        .expect("write empty");
        assert_eq!(
            super::docker_container_image_in(&root.join("containers"), "abc123"),
            None
        );
    }

    #[test]
    fn docker_metadata_reads_name_and_published_ports() {
        let root = temp_dir("docker-ports");
        let container = root.join("containers").join("abc123");
        fs::create_dir_all(&container).expect("mkdir");
        fs::write(
            container.join("config.v2.json"),
            r#"{
  "Name": "/wist-field-stack-web",
  "Config": {"Image": "example/web:1"},
  "NetworkSettings": {
    "Ports": {
      "443/tcp": [{"HostIp":"0.0.0.0","HostPort":"8443"}],
      "80/tcp": null
    }
  }
}"#,
        )
        .expect("write config");
        // 与 config 里的同一条绑定重复：合并后只应剩一条。
        fs::write(
            container.join("hostconfig.json"),
            r#"{
  "PortBindings": {
    "443/tcp": [
      {"HostIp":"0.0.0.0","HostPort":"8443"},
      {"HostIp":"::","HostPort":"8443"}
    ]
  }
}"#,
        )
        .expect("write hostconfig");

        let meta = super::docker_container_metadata_in(&root.join("containers"), "abc123");
        assert_eq!(meta.name.as_deref(), Some("wist-field-stack-web"));
        assert_eq!(
            meta.ports,
            vec![super::ObservedContainerPort {
                host_ip: "0.0.0.0".to_string(),
                host_port: 8443,
                container_port: 443,
            }],
            "同一 host_port 的 IPv4/IPv6 绑定只能留一条"
        );
    }

    #[test]
    fn unpublished_container_ports_are_not_emitted() {
        let root = temp_dir("docker-no-ports");
        let container = root.join("containers").join("pg123");
        fs::create_dir_all(&container).expect("mkdir");
        fs::write(
            container.join("config.v2.json"),
            r#"{
  "Name": "/cost-pg",
  "Config": {"Image": "postgres:16.16"},
  "NetworkSettings": {"Ports": {"5432/tcp": null}}
}"#,
        )
        .expect("write config");

        let meta = super::docker_container_metadata_in(&root.join("containers"), "pg123");
        assert_eq!(meta.name.as_deref(), Some("cost-pg"));
        assert!(
            meta.ports.is_empty(),
            "没有 HostPort 的端口不是发布端口：{:?}",
            meta.ports
        );
    }

    #[test]
    fn container_name_without_annotations_is_unknown() {
        // 交给调用方用 Docker `Name` / 容器 ID 兜底；这里不能编一个名字。
        assert_eq!(super::discover_container_name(None), None);
    }

    #[test]
    fn container_image_comes_from_the_runtime_annotations() {
        let spec = OciRuntimeSpec {
            linux: None,
            annotations: std::collections::BTreeMap::from([(
                "io.containerd.image.name".to_string(),
                "docker.io/library/postgres:16.16".to_string(),
            )]),
        };
        assert_eq!(
            discover_container_image(Some(&spec), "containerd", "abc"),
            Some("docker.io/library/postgres:16.16".to_string())
        );
    }

    #[test]
    fn container_without_an_image_annotation_reports_none() {
        let spec = OciRuntimeSpec {
            linux: None,
            annotations: std::collections::BTreeMap::new(),
        };
        // 非 docker 运行时没有回退路径：拿不到就留空，不猜。
        assert_eq!(
            discover_container_image(Some(&spec), "containerd", "abc"),
            None
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("warp-insight-container-discovery-{name}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// Docker（moby）的任务目录**只有 `state.json`**，没有 `init.pid`：
    /// pid 在 `init_process_pid`。只读 `init.pid` 会让容器指标「绿着但没有数据」。
    #[test]
    fn docker_state_json_supplies_the_init_pid() {
        let dir = temp_dir("docker-state-pid");
        fs::write(
            dir.join("state.json"),
            r#"{"id":"abc123","init_process_pid":1512199,"init_process_start":276678649}"#,
        )
        .expect("write state.json");

        assert_eq!(discover_container_pid(&dir), Some(1512199));
    }

    /// 更老的 runc 把 pid 写在 `pid` 字段里，也要认。
    #[test]
    fn legacy_runc_state_pid_field_is_accepted() {
        let dir = temp_dir("legacy-state-pid");
        fs::write(dir.join("state.json"), r#"{"id":"abc123","pid":4242}"#)
            .expect("write state.json");

        assert_eq!(discover_container_pid(&dir), Some(4242));
    }

    /// containerd（shim v2）写 `init.pid`：它与 `state.json` 同时存在时以它为准。
    #[test]
    fn init_pid_file_wins_over_state_json() {
        let dir = temp_dir("init-pid-wins");
        fs::write(dir.join("init.pid"), "42\n").expect("write init.pid");
        fs::write(dir.join("state.json"), r#"{"init_process_pid":9999}"#)
            .expect("write state.json");

        assert_eq!(discover_container_pid(&dir), Some(42));
    }

    #[test]
    fn a_state_without_a_usable_pid_yields_none() {
        let dir = temp_dir("no-pid");
        assert_eq!(discover_container_pid(&dir), None, "两个文件都不在");

        fs::write(dir.join("state.json"), r#"{"id":"abc123"}"#).expect("write state.json");
        assert_eq!(discover_container_pid(&dir), None, "state.json 里没有 pid");

        fs::write(dir.join("state.json"), b"{not json").expect("write bad state.json");
        assert_eq!(discover_container_pid(&dir), None, "state.json 损坏");

        fs::write(dir.join("init.pid"), "not-a-pid").expect("write init.pid");
        assert_eq!(
            discover_container_pid(&dir),
            None,
            "init.pid 非数字时不能当成 0"
        );
    }

    /// 两个字段同时在时取 `init_process_pid`（新布局），不因 duplicate field 整份解析失败。
    #[test]
    fn both_state_pid_fields_prefer_init_process_pid() {
        let dir = temp_dir("both-state-pid");
        fs::write(
            dir.join("state.json"),
            r#"{"id":"abc123","init_process_pid":1512199,"pid":4242}"#,
        )
        .expect("write state.json");

        assert_eq!(discover_container_pid(&dir), Some(1512199));
    }

    /// 真实回归点：Docker 的运行时目录只有 `state.json`，
    /// 整条发现链路（读目录 → 元数据 → hint 组装）必须把 pid 带进 `ObservedContainer`。
    #[test]
    fn docker_runtime_root_reads_the_pid_from_state_json() {
        let core = temp_dir("docker-root-pid");
        let task_root = core.join("moby");
        let container = task_root.join("abc123");
        fs::create_dir_all(&container).expect("container dir");
        fs::write(
            container.join("state.json"),
            r#"{"id":"abc123","init_process_pid":4242}"#,
        )
        .expect("write state.json");

        let scan = discover_containers_in_roots(&[ContainerRuntimeRoot {
            runtime: "docker",
            runtime_namespace: None,
            path: task_root,
        }])
        .expect("discover containers");

        assert_eq!(scan.containers.len(), 1);
        let observed = &scan.containers[0];
        assert_eq!(observed.runtime, "docker");
        assert_eq!(observed.container_id, "abc123");
        assert_eq!(
            observed.pid,
            Some(4242),
            "只有 state.json 时也必须拿到 pid（否则容器指标会静默为空）"
        );
    }

    #[test]
    fn discover_containers_returns_empty_when_roots_missing() {
        // 运行时**没装**（根目录不存在）不是「看不见」：这就是空集，不能给采集记账
        // 报一条「该采而采不了」的理由。
        let scan = discover_containers_in_roots(&[ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("k8s.io"),
            path: PathBuf::from("/path/that/does/not/exist"),
        }])
        .expect("discover containers");

        assert!(scan.containers.is_empty());
        assert!(scan.unobserved.is_empty(), "{:?}", scan.unobserved);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_runtime_root_is_reported_not_silently_empty() {
        // 非 root 运行的 agent 读不到 /run/containerd（0700）。两件错事都不能做：
        // 把整轮探测报失败（健康度会永久标红），或静默当成「没有容器」
        // （采集记账会把「该采而采不了」说成空集，现场永远查不出来）。
        use std::os::unix::fs::PermissionsExt;

        let root = temp_dir("unreadable-root");
        let task_root = root.join("k8s.io");
        fs::create_dir_all(task_root.join("container-a")).expect("container a");
        let mut perms = fs::metadata(&task_root).expect("metadata").permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&task_root, perms).expect("chmod");
        // root（CI 容器里常见）绕过权限位：这时「看不见」不成立，直接跳过。
        let readable = fs::read_dir(&task_root).is_ok();

        let result = discover_containers_in_roots(&[ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("k8s.io"),
            path: task_root.clone(),
        }]);

        // 恢复权限，免得临时目录删不掉。
        let mut perms = fs::metadata(&task_root).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&task_root, perms).expect("chmod back");

        if readable {
            return;
        }
        let scan = result.expect("permission denied must not fail the probe");
        assert!(scan.containers.is_empty());
        assert_eq!(scan.unobserved.len(), 1, "{:?}", scan.unobserved);
        assert_eq!(scan.unobserved[0].subject, super::UNOBSERVED_SUBJECT);
        assert_eq!(scan.unobserved[0].location, task_root.display().to_string());
        assert!(
            scan.unobserved[0].detail.contains("权限"),
            "{}",
            scan.unobserved[0].detail
        );
    }

    #[test]
    fn discover_containers_reads_known_runtime_roots() {
        let root = temp_dir("runtime-root");
        let task_root = root.join("k8s.io");
        fs::create_dir_all(task_root.join("container-a")).expect("container a");
        fs::create_dir_all(task_root.join("container-b")).expect("container b");
        fs::write(
            task_root.join("container-a").join("config.json"),
            r#"{
              "annotations": {
                "io.kubernetes.cri.container-name": "nginx",
                "io.kubernetes.cri.sandbox-namespace": "default",
                "io.kubernetes.cri.sandbox-uid": "pod-uid-1",
                "io.kubernetes.cri.sandbox-name": "nginx-pod"
              },
              "linux": {
                "cgroups_path": "/kubepods/test-a"
              }
            }"#,
        )
        .expect("config json");
        fs::write(task_root.join("container-a").join("init.pid"), "1234\n").expect("init pid");

        let scan = discover_containers_in_roots(&[ContainerRuntimeRoot {
            runtime: "containerd",
            runtime_namespace: Some("k8s.io"),
            path: task_root,
        }])
        .expect("discover containers");
        let containers = scan.containers;
        assert!(scan.unobserved.is_empty(), "{:?}", scan.unobserved);

        assert_eq!(containers.len(), 2);
        assert_eq!(containers[0].container_id, "container-a");
        assert_eq!(containers[0].name, "nginx");
        assert_eq!(containers[0].runtime, "containerd");
        assert_eq!(containers[0].runtime_namespace.as_deref(), Some("k8s.io"));
        assert_eq!(containers[0].pid, Some(1234));
        assert_eq!(
            containers[0].cgroup_path.as_deref(),
            Some("/kubepods/test-a")
        );
        assert_eq!(containers[0].k8s_namespace_name.as_deref(), Some("default"));
        assert_eq!(containers[0].k8s_pod_uid.as_deref(), Some("pod-uid-1"));
        assert_eq!(containers[0].k8s_pod_name.as_deref(), Some("nginx-pod"));
        assert_eq!(containers[0].k8s_container_name.as_deref(), Some("nginx"));
        assert_eq!(containers[1].container_id, "container-b");
        assert_eq!(containers[1].name, "container-b");
    }

    #[test]
    fn discover_containers_deduplicates_same_container_id() {
        let root = temp_dir("dedupe");
        let containerd_root = root.join("containerd");
        let docker_root = root.join("docker");
        fs::create_dir_all(containerd_root.join("same-id")).expect("containerd task");
        fs::create_dir_all(docker_root.join("same-id")).expect("docker task");

        let scan = discover_containers_in_roots(&[
            ContainerRuntimeRoot {
                runtime: "containerd",
                runtime_namespace: Some("k8s.io"),
                path: containerd_root,
            },
            ContainerRuntimeRoot {
                runtime: "docker",
                runtime_namespace: None,
                path: docker_root,
            },
        ])
        .expect("discover containers");
        let containers = scan.containers;

        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].container_id, "same-id");
        assert_eq!(containers[0].runtime, "containerd");
    }
}
