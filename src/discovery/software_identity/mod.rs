//! 治理软件的身份解析框架（跨平台）。
//!
//! 采集侧先按「部署位」编出候选（可执行路径 / `.app` bundle / 镜像 tag），
//! 再由**平台解析器**把候选映射成**声称身份**（包名 / 版本 / 来源）。
//! 渲染层（`discovery::governed`）与中心契约只认 [`SoftwareClaim`]，不认平台差异。
//!
//! ## 口径
//!
//! - 身份是**声称值**：来自平台自己的记录（包库 / bundle 元数据 / 镜像 tag），
//!   不是执行探测出来的。
//! - **读不到就不猜**：没有记录、工具不可用、权限不足都返回 `None`（渲染层记 `unknown`），
//!   不要拿目录名或 exe 名编一个名字/版本。
//! - 解析器有独立的可用性状态（[`SoftwareResolver::status`]）：空结果是「没识别出来」，
//!   非 `ok` 是「这个平台查不了」——两者不能混。
//!
//! ## 扩展一个新平台
//!
//! 1. 在本目录新建 `<platform>.rs`，实现 [`SoftwareResolver`]：
//!    - [`SoftwareResolver::prepare`] 拿本轮**全部** [`ResolveTarget`] 做一次批量查询
//!      （dpkg-query / 注册表 + Appx / plist），结果进实现自己的缓存（TTL 由实现定）；
//!    - [`SoftwareResolver::resolve`] 只读本地索引回答单条，**不再起外部进程**；
//!    - 只认自己负责的 [`TargetKind`]，别的直接 `None`。
//! 2. 在 [`default_resolvers`] 里按 `cfg!(target_os = ...)` 注册。
//! 3. 新的平台锚点（如 Windows 的 `windows_service`）在 `governed.rs::anchor_of` 里产出；
//!    这里只提供 [`TargetKind::Service`]，不关心锚点怎么来的。
//!
//! ## 当前实现
//!
//! | 平台 | 解析器 | 状态 |
//! | --- | --- | --- |
//! | Linux | `linux::LinuxPackageResolver`（dpkg / rpm 路径反查 + systemd `ExecStart`） | 可用 |
//! | macOS | `macos::MacosBundleResolver`（`.app` 的 `Info.plist`） | 可用（仅 `.app`；brew / launchd 待接） |
//! | Windows | `windows::WindowsFileVersionResolver`（PE 版本资源，**优先**）→ `windows::WindowsInstalledResolver`（Uninstall 注册表 + Appx，`install_location` 前缀匹配回退） | 已实现（未实机验证） |

pub(crate) mod linux;
pub(crate) mod macos;
pub(crate) mod windows;

/// 要解析的目标形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TargetKind {
    /// 可执行文件路径或文件名（Linux `/usr/sbin/nginx`、macOS bundle 内可执行、Windows 完整路径）。
    Executable,
    /// 应用包路径（macOS `.app`）。
    Bundle,
    /// 服务名（systemd 单元 / Windows SCM 服务等部署位自己的名字）。
    Service,
}

/// 一次解析请求：渲染层按部署位给出候选，解析器决定能不能认。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ResolveTarget<'a> {
    pub kind: TargetKind,
    pub value: &'a str,
}

impl<'a> ResolveTarget<'a> {
    pub(crate) fn executable(value: &'a str) -> Self {
        Self {
            kind: TargetKind::Executable,
            value,
        }
    }

    pub(crate) fn bundle(value: &'a str) -> Self {
        Self {
            kind: TargetKind::Bundle,
            value,
        }
    }

    pub(crate) fn service(value: &'a str) -> Self {
        Self {
            kind: TargetKind::Service,
            value,
        }
    }
}

/// 声称身份的来源（落到中心契约的 `GovernedSoftware.source`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimSource {
    /// 平台包库归属（Linux dpkg / rpm）。
    PathPackage,
    /// 平台自己声明的元数据（macOS `.app` 的 `Info.plist`）。
    BundleMetadata,
    /// 容器镜像 tag（平台无关，由渲染层直接给出，不走平台解析器）。
    ImageTag,
    /// Windows Uninstall 注册表（`windows::WindowsInstalledResolver`）。
    /// 非 Windows 构建不构造这两个变量。
    #[allow(dead_code)]
    RegistryUninstall,
    /// Windows Appx / MSIX（`windows::WindowsInstalledResolver`）。
    #[allow(dead_code)]
    Appx,
    /// Windows 可执行文件 PE 版本资源（`windows::WindowsFileVersionResolver`）。
    /// 不依赖装法：便携/bundled 的 exe 也能自报名字与版本。
    #[allow(dead_code)]
    FileVersion,
}

impl ClaimSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PathPackage => "path_package",
            // 历史口径：`.app` 自报的元数据从 0.x 起写 `probe`，中心已经按它存库，
            // 不随框架改名（语义就是「部署位自己声明的」，不是包管理器反查的）。
            Self::BundleMetadata => "probe",
            Self::ImageTag => "image_tag",
            Self::RegistryUninstall => "registry_uninstall",
            Self::Appx => "appx",
            Self::FileVersion => "file_version",
        }
    }
}

/// 一条被认出来的「声称身份」。取不到就整体 `None`，不产出半截字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SoftwareClaim {
    /// 声称的包名 / 软件名（写入契约 `package_name`）。
    pub package_name: String,
    /// 规范产品 id（跨平台归一用的键，写入契约 `product_id`；归一不出就是空串）。
    pub product_id: String,
    /// 声称版本（原样，允许空串）。
    pub version: String,
    pub source: ClaimSource,
}

impl SoftwareClaim {
    pub(crate) fn new(
        package_name: impl Into<String>,
        version: impl Into<String>,
        source: ClaimSource,
    ) -> Self {
        Self {
            package_name: package_name.into(),
            product_id: String::new(),
            version: version.into(),
            source,
        }
    }

    /// 按包名/软件名自动派生 `product_id`（保守归一，见 [`normalize_product_id`]）。
    /// 归一不出来就留空，不编一个 id。
    pub(crate) fn with_normalized_product_id(mut self) -> Self {
        self.product_id = normalize_product_id(&self.package_name).unwrap_or_default();
        self
    }
}

/// 把平台给出的名字归一成**产品 id**（跨平台聚合用的键）。
///
/// 规则保守、可解释（不做知识库级别的同义词映射）：
/// 1. 小写、去首尾空白，先去掉括号里的注释（架构 / 语言等）；
/// 2. 按非字母数字拆词；
/// 3. 去掉尾部版本词：纯数字（`16`）、`v`/`r` + 数字（`v2`、`r8`）；
/// 4. 用 `-` 连接剩下的词；空结果返回 `None`（不猜）。
///
/// 例：`postgresql-16` → `postgresql`；`PostgreSQL 16 (x64)` → `postgresql`；
/// `Google Chrome` → `google-chrome`；`python3` → `python3`（无分隔符不拆，避免猜错）。
pub(crate) fn normalize_product_id(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_lowercase();
    if lowered.is_empty() {
        return None;
    }
    let mut cleaned = String::with_capacity(lowered.len());
    let mut depth = 0usize;
    for ch in lowered.chars() {
        match ch {
            '(' | '[' | '【' => depth += 1,
            ')' | ']' | '】' => depth = depth.saturating_sub(1),
            _ if depth == 0 => cleaned.push(ch),
            _ => {}
        }
    }
    let mut tokens: Vec<&str> = cleaned
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    while tokens.last().is_some_and(|token| is_version_token(token)) {
        tokens.pop();
    }
    if tokens.is_empty() {
        return None;
    }
    Some(tokens.join("-"))
}

fn is_version_token(token: &str) -> bool {
    let digits = token
        .strip_prefix('v')
        .or_else(|| token.strip_prefix('r'))
        .unwrap_or(token);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

/// 平台身份解析器。
pub(crate) trait SoftwareResolver {
    /// 诊断用的平台标识（`linux-package` / `macos-bundle` / `windows-installed`）。
    fn platform(&self) -> &'static str;

    /// 本轮解析是否可用：`ok` / `missing_tool` / `unsupported` / `permission`。
    ///
    /// 不可用是「这个平台查不了」，不是「没有软件」——只进诊断，不影响渲染（渲染照旧
    /// 把认不出的记为 `unknown`）。
    fn status(&self) -> &'static str {
        "ok"
    }

    /// 一次给齐本轮要查的全部目标（调用方已去重）。实现可在这里批量建索引。
    fn prepare(&self, _targets: &[ResolveTarget<'_>]) {}

    /// 查一个目标。`prepare` 之后应只读本地索引，不再起外部进程。
    fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim>;
}

/// 平台解析器集合：按注册顺序依次尝试，先命中的为准。
pub(crate) struct ResolverSet<'a> {
    resolvers: Vec<Box<dyn SoftwareResolver + 'a>>,
}

impl<'a> ResolverSet<'a> {
    pub(crate) fn new(resolvers: Vec<Box<dyn SoftwareResolver + 'a>>) -> Self {
        Self { resolvers }
    }

    /// 把本轮全部候选一次性交给各解析器（批量查询的入口）。
    pub(crate) fn prepare(&self, targets: &[ResolveTarget<'_>]) {
        if targets.is_empty() {
            return;
        }
        for resolver in &self.resolvers {
            resolver.prepare(targets);
        }
    }

    /// 解析一个目标：按注册顺序取第一个命中。
    pub(crate) fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
        self.resolvers
            .iter()
            .find_map(|resolver| resolver.resolve(target))
    }

    /// 各解析器的 `(platform, status)`，供诊断 / 日志与单测使用。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn statuses(&self) -> Vec<(&'static str, &'static str)> {
        self.resolvers
            .iter()
            .map(|resolver| (resolver.platform(), resolver.status()))
            .collect()
    }
}

/// 当前平台的默认解析器集合（按编译期 `cfg!` 选，别的平台实现不会注册）。
pub(crate) fn default_resolvers() -> ResolverSet<'static> {
    let mut resolvers: Vec<Box<dyn SoftwareResolver>> = Vec::new();
    if cfg!(target_os = "linux") {
        resolvers.push(Box::new(linux::LinuxPackageResolver::new()));
    }
    if cfg!(target_os = "macos") {
        resolvers.push(Box::new(macos::MacosBundleResolver::new()));
    }
    if cfg!(windows) {
        // PE 自报优先：exe 自己的 ProductName 比外层安装器的 `InstallLocation` 更接近
        // “这个部署位实际跑的是哪个软件”（如 iWebEditor 内嵌的 nginx.exe）。
        // PE 认不出（系统 exe / 无版本资源）时再回落到注册表 + Appx。
        resolvers.push(Box::new(windows::WindowsFileVersionResolver::new()));
        resolvers.push(Box::new(windows::WindowsInstalledResolver::new()));
    }
    ResolverSet::new(resolvers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct RecordingResolver {
        platform: &'static str,
        status: &'static str,
        seen: Rc<RefCell<Vec<String>>>,
        hit: Option<(&'static str, &'static str)>,
    }

    impl SoftwareResolver for RecordingResolver {
        fn platform(&self) -> &'static str {
            self.platform
        }

        fn status(&self) -> &'static str {
            self.status
        }

        fn prepare(&self, targets: &[ResolveTarget<'_>]) {
            self.seen
                .borrow_mut()
                .extend(targets.iter().map(|target| target.value.to_string()));
        }

        fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
            self.hit.and_then(|(name, version)| {
                (target.value == "hit")
                    .then(|| SoftwareClaim::new(name, version, ClaimSource::PathPackage))
            })
        }
    }

    #[test]
    fn prepare_broadcasts_all_targets_to_every_resolver() {
        let first_seen = Rc::new(RefCell::new(Vec::new()));
        let second_seen = Rc::new(RefCell::new(Vec::new()));
        let set = ResolverSet::new(vec![
            Box::new(RecordingResolver {
                platform: "first",
                status: "ok",
                seen: Rc::clone(&first_seen),
                hit: None,
            }),
            Box::new(RecordingResolver {
                platform: "second",
                status: "missing_tool",
                seen: Rc::clone(&second_seen),
                hit: None,
            }),
        ]);
        set.prepare(&[
            ResolveTarget::bundle("/Applications/A.app"),
            ResolveTarget::executable("/usr/sbin/nginx"),
        ]);
        let expected = vec![
            "/Applications/A.app".to_string(),
            "/usr/sbin/nginx".to_string(),
        ];
        assert_eq!(*first_seen.borrow(), expected);
        assert_eq!(*second_seen.borrow(), expected);
        // 空候选不该惊动解析器（没有要查的就不触发外部命令）。
        set.prepare(&[]);
        assert_eq!(first_seen.borrow().len(), 2);
        assert_eq!(
            set.statuses(),
            vec![("first", "ok"), ("second", "missing_tool")]
        );
    }

    #[test]
    fn resolve_returns_the_first_hit_in_registration_order() {
        let miss = Box::new(RecordingResolver {
            platform: "miss",
            status: "ok",
            seen: Rc::new(RefCell::new(Vec::new())),
            hit: None,
        });
        let hit = Box::new(RecordingResolver {
            platform: "hit",
            status: "ok",
            seen: Rc::new(RefCell::new(Vec::new())),
            hit: Some(("nginx", "1.24")),
        });
        let set = ResolverSet::new(vec![miss, hit]);
        let claim = set.resolve(&ResolveTarget::executable("hit"));
        assert_eq!(
            claim,
            Some(SoftwareClaim::new(
                "nginx",
                "1.24",
                ClaimSource::PathPackage
            ))
        );
        assert_eq!(set.resolve(&ResolveTarget::executable("nope")), None);
    }

    #[test]
    fn default_resolvers_register_the_current_platform() {
        let statuses = default_resolvers().statuses();
        if cfg!(windows) {
            let platforms: Vec<&str> = statuses.iter().map(|(platform, _)| *platform).collect();
            assert_eq!(platforms, vec!["windows-file-version", "windows-installed"]);
            return;
        }
        assert_eq!(
            statuses.len(),
            1,
            "当前平台应先注册一个解析器：{statuses:?}"
        );
        let (platform, _) = statuses[0];
        if cfg!(target_os = "linux") {
            assert_eq!(platform, "linux-package");
        } else if cfg!(target_os = "macos") {
            assert_eq!(platform, "macos-bundle");
        }
    }

    #[test]
    fn claim_source_strings_are_stable_wire_values() {
        assert_eq!(ClaimSource::PathPackage.as_str(), "path_package");
        assert_eq!(ClaimSource::BundleMetadata.as_str(), "probe");
        assert_eq!(ClaimSource::ImageTag.as_str(), "image_tag");
        assert_eq!(
            ClaimSource::RegistryUninstall.as_str(),
            "registry_uninstall"
        );
        assert_eq!(ClaimSource::Appx.as_str(), "appx");
        assert_eq!(ClaimSource::FileVersion.as_str(), "file_version");
    }

    #[test]
    fn product_id_normalization_strips_version_words_but_not_attached_digits() {
        // 跨平台同一产品的常见写法归到同一个产品 id。
        assert_eq!(
            normalize_product_id("postgresql-16").as_deref(),
            Some("postgresql")
        );
        assert_eq!(
            normalize_product_id("PostgreSQL 16 (x64)").as_deref(),
            Some("postgresql")
        );
        assert_eq!(
            normalize_product_id("PostgreSQL@16").as_deref(),
            Some("postgresql")
        );
        assert_eq!(
            normalize_product_id("Google Chrome").as_deref(),
            Some("google-chrome")
        );
        assert_eq!(normalize_product_id("kafka 3.7").as_deref(), Some("kafka"));
        // 无分隔符粘连的数字不拆（拆了就变成猜）：python3 保持原样。
        assert_eq!(normalize_product_id("python3").as_deref(), Some("python3"));
        // v/r 前缀的版本词也剥掉；但普通单词不误伤。
        assert_eq!(normalize_product_id("Redis v7.2").as_deref(), Some("redis"));
        assert_eq!(normalize_product_id("redis").as_deref(), Some("redis"));
    }

    #[test]
    fn product_id_normalization_refuses_empty_input() {
        assert_eq!(normalize_product_id(""), None);
        assert_eq!(normalize_product_id("   "), None);
        assert_eq!(normalize_product_id("16"), None);
        assert_eq!(normalize_product_id("(x64)"), None);
    }

    #[test]
    fn claim_derives_product_id_from_its_package_name() {
        let claim = SoftwareClaim::new("postgresql-16", "16.4", ClaimSource::PathPackage)
            .with_normalized_product_id();
        assert_eq!(claim.product_id, "postgresql");
        assert_eq!(claim.package_name, "postgresql-16");
    }
}
