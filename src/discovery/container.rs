//! Container discovery probe.
//!
//! 本探针同时回答两个问题：「看见了哪些容器」与「哪些运行时**看见了却读不了**」。
//! 后者必须说出来：`Ok` + 空列表会把「非 root 读不到 `/run/containerd`」当成「这台机器
//! 没跑容器」，而下游对这两件事的结论相反（空集 vs 该采而采不了）。

use std::collections::BTreeMap;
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
    runtime: &'static str,
    runtime_namespace: Option<String>,
    pid: Option<u32>,
    cgroup_path: Option<String>,
    k8s_namespace_name: Option<String>,
    k8s_pod_uid: Option<String>,
    k8s_pod_name: Option<String>,
    k8s_container_name: Option<String>,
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

        containers.push(ObservedContainer {
            name: discover_container_name(runtime_spec.as_ref(), &container_id)
                .unwrap_or_else(|| container_id.to_string()),
            image: discover_container_image(runtime_spec.as_ref(), root.runtime, &container_id),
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

fn discover_container_name(
    runtime_spec: Option<&OciRuntimeSpec>,
    container_id: &str,
) -> Option<String> {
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
        .filter(|value| !value.trim().is_empty())
        .or_else(|| Some(container_id.to_string()))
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

/// Docker 的 data-root 默认在 `/var/lib/docker`；可配成别的目录时这里读不到
/// （拿不到就留空，不拿容器名猜）。
const DOCKER_CONTAINERS_ROOT: &str = "/var/lib/docker/containers";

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
}

#[derive(Debug, Deserialize)]
struct DockerContainerConfigInner {
    #[serde(default, rename = "Image")]
    image: Option<String>,
}

fn discover_container_pid(task_dir: &std::path::Path) -> Option<u32> {
    let init_pid_path = task_dir.join("init.pid");
    let pid_text = fs::read_to_string(init_pid_path).ok()?;
    pid_text.trim().parse::<u32>().ok()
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
        ContainerRuntimeRoot, OciRuntimeSpec, discover_container_image,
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
