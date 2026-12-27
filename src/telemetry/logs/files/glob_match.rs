//! 文件族目标解析：显式路径 / 目录 / glob。
//!
//! 约束（见 `log-file-input-spec.md` 与 W1 方案）：
//! - 只支持**绝对路径**；`~` 不展开；
//! - `*` 不跨目录（`GlobBuilder::literal_separator(true)`），不支持 `**`；
//! - 只扫 pattern 的**固定前缀目录**，按剩余组件逐层 `read_dir`，深度 = 剩余组件数；
//! - 目录目标 = 该目录下**直接子文件**（不递归）；
//! - pattern 无匹配不是失败；目录不可读是失败（`Err`）；
//! - 符号链接在最终判定时**跟随**（容器日志的 `/var/log/containers/*.log` 就是 symlink）。
//!
//! 上限：`max_paths` 是**扫描**上限（不是跟踪上限）。超过上限时留下哪几条取决于
//! `read_dir` 顺序（未定义）—— 但这不会丢文件：每轮重扫会换一批，最终都会进跟踪集。

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use globset::{GlobBuilder, GlobMatcher};
use wist_contracts::work::ContainerFilters;

use super::discovery;

/// 一次解析的结果。
///
/// `deselected` 里放的是「**目标匹配上了、但被选择层剔掉**」的现存路径。它存在的理由：
/// 策展人收紧 `filters` / `exclude_globs` 后，已跟踪的容器日志必须**立刻停读** ——
/// 这类文件持续增长，靠“排空到 EOF”永远排不完，现场表现就是「取消了选择却还在采」。
/// 而轮转/删除后的旧名字不会出现在枚举结果里，所以不会误伤原有的排空逻辑。
#[derive(Debug)]
pub(crate) struct FamilySelection {
    pub selected: Vec<PathBuf>,
    pub deselected: BTreeSet<String>,
    /// 本轮被**配置**剔除的现存路径数（后缀筛 + 容器过滤器；`exclude_globs` 不计）。
    pub filtered: usize,
    /// 本轮命中**硬黑名单**（凭据 / 系统敏感路径）而剔除的现存路径数。
    /// 与 `filtered` 分开：那是配置主动剔，这是安全兜底，现场含义完全不同。
    pub sensitive: usize,
    /// 本轮因**非文本**（`.gz` / 二进制等）自动跳过的现存路径数。
    /// 这不是“配置剔错了”，分开计数才不会让人把正常跳过当成少采。
    pub non_text: usize,
    /// 本轮因为**取不到容器身份**而作判定的候选数（包含式不命中 / 排除式保留都在内）。
    ///
    /// 为什么单独计数：身份来自 `config.v2.json`，权限 / 驱动 / 容器创建中都会让它读不到，
    /// 而两种维度的降级方向相反 —— 不报出来就无从区分“配置真生效”与“静默 no-op”。
    pub identity_unknown: usize,
}

impl FamilySelection {
    /// 本轮没有扫描（不到重扫间隔）：全空。
    pub fn none() -> Self {
        Self {
            selected: Vec::new(),
            deselected: BTreeSet::new(),
            filtered: 0,
            sensitive: 0,
            non_text: 0,
            identity_unknown: 0,
        }
    }
}

/// 解析一个文件族目标。
///
/// `filters` / `suffixes` 在**发现阶段**求值（展开 → 剔 exclude → 剔后缀 → 剔 filters），
/// 读取器不参与：它只决定“哪些文件进工作集”，不影响 tail / checkpoint / 轮转。
///
/// 后缀 / 过滤器剔掉的**现存路径都会进 `deselected`**：它们持续增长时靠“排空到 EOF”
/// 永远排不完，必须在当轮就停（与 `filters` 同一条纪律）。
pub(super) async fn resolve_family_paths(
    target: &Path,
    exclude_globs: &[String],
    suffixes: &[String],
    filters: &ContainerFilters,
    max_paths: usize,
) -> io::Result<FamilySelection> {
    let target_text = target.display().to_string();
    reject_recursive_glob(&target_text)?;
    // 选择层（排除项 + 后缀 + 结构化过滤器）在**收集时**求值：`max_paths` 必须只数“留下的”。
    //
    // 否则目录里候选很多时会先被截断、再被过滤 —— 留下的可能远少于上限（甚至为空），
    // 而“超过上限”又被当成正常状态，没人会发现少采了。
    let gate = SelectionGate::new(exclude_globs, suffixes, filters)?;
    let selected = if has_glob(&target_text) {
        resolve_glob(&target_text, max_paths, &gate).await?
    } else {
        resolve_explicit_or_dir(target, max_paths, &gate).await?
    };
    Ok(gate.finish(selected))
}

/// 这个**候选路径**的文件名是否命中后缀筛（空表 = 全收）。
///
/// 只看文件名，所以不能拿去判“显式单文件目标”—— 那是“我就要这个文件”，
/// 与“在这个目录里挑”是两件事（调用点分开）。
fn suffix_matches(path: &Path, suffixes: &[String]) -> bool {
    if suffixes.is_empty() {
        return true;
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| wist_contracts::work::file_name_matches_suffixes(name, suffixes))
}

/// `**` 不支持：整棵树递归展开不在方案内（深度与代价都不可控）。
fn reject_recursive_glob(target: &str) -> io::Result<()> {
    if target.contains("**") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recursive glob `**` is not supported",
        ));
    }
    Ok(())
}

/// **硬黑名单**（不可配置）：即使目录 / 后缀 / 显式目标指到这里，也永不读。
///
/// 与网关的目录级黑名单是**同一张表的两层**（网关判“目录在哪”，这里判“具体哪个文件”）：
/// 一个目录里同时有 `app.log` 与 `id_rsa` 时，网关那一层管不到后者。
/// 为什么不可配：读到私钥/口令就出事，不该随现场的目录配置变化。
pub(crate) fn sensitive_path_reason(path: &Path) -> Option<&'static str> {
    const DENIED_SEGMENTS: &[&str] = &[
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".password-store",
    ];
    for component in path.components() {
        if let std::path::Component::Normal(name) = component {
            let name = name.to_string_lossy();
            if DENIED_SEGMENTS.iter().any(|denied| {
                if cfg!(windows) {
                    denied.eq_ignore_ascii_case(&name)
                } else {
                    *denied == name
                }
            }) {
                return Some("凭据目录");
            }
        }
    }

    let text = path.to_string_lossy();
    #[cfg(windows)]
    if let Some(reason) = windows_sensitive_path_reason(&text) {
        return Some(reason);
    }
    for prefix in ["/proc", "/sys", "/dev", "/run/secrets"] {
        if is_at_or_under(&text, prefix) {
            return Some("伪文件系统 / 密钥挂载");
        }
    }
    // 与网关的**目录级**黑名单（`wist_gateway::app::log_source::sensitive_dir_reason`）对齐：
    // agentd 是最后一道，运营把 `/etc` 之类加进 roots 后，目录目标会在这里逐个文件求值，
    // 这一层不能比网关更松。
    for prefix in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/ssh",
        "/var/lib/docker",
    ] {
        if is_at_or_under(&text, prefix) {
            return Some("系统口令 / 提权配置 / 容器运行时数据");
        }
    }

    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    if name.starts_with("id_rsa")
        || name.starts_with("id_dsa")
        || name.starts_with("id_ecdsa")
        || name.starts_with("id_ed25519")
    {
        return Some("SSH 私钥");
    }
    if matches!(
        name.as_str(),
        ".netrc"
            | ".pgpass"
            | ".my.cnf"
            | ".git-credentials"
            | ".bash_history"
            | ".sh_history"
            | ".zsh_history"
            | ".mysql_history"
            | ".psql_history"
            | ".lesshst"
            | ".viminfo"
    ) {
        return Some("凭据文件");
    }
    for extension in [".env", ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"] {
        if name.ends_with(extension) {
            return Some("私钥 / 证书材料");
        }
    }
    None
}

/// Windows 本地凭据/系统秘密根目录。全部按小写、`/` 归一后做片段匹配，
/// 覆盖 `\\?\` 前缀、大小写混写和任意盘符（Windows 安装在 D: 同样要拦）。
#[cfg(windows)]
fn windows_sensitive_path_reason(text: &str) -> Option<&'static str> {
    let normalized = text.replace('\\', "/").to_ascii_lowercase();
    let normalized = normalized.strip_prefix("//?/").unwrap_or(&normalized);
    for fragment in [
        "/windows/system32/config",
        "/windows/ntds",
        "/microsoft/credentials",
        "/microsoft/protect",
        "/microsoft/crypto",
    ] {
        let with_separator = format!("{fragment}/");
        if normalized.ends_with(fragment) || normalized.contains(&with_separator) {
            return Some("Windows 系统秘密 / 注册表 / 凭据材料");
        }
    }
    let name = normalized.rsplit('/').next().unwrap_or_default();
    if matches!(name, "ntuser.dat" | "usrclass.dat") {
        return Some("Windows 注册表配置单元");
    }
    None
}

/// `path` 是否等于 `prefix` 或位于其下（`/etc/ssh` 命中 `/etc/ssh/x`，不命中 `/etc/sshfs`）。
fn is_at_or_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// 硬黑名单判定：**显示路径与真实路径任一命中都拦**。
///
/// 发现阶段会跟随符号链接（`collect_file` / `walk_entry` 用的是 `fs::metadata`），
/// 只判显示路径会被 `app.log -> ~/.ssh/id_rsa` 这类链接绕过；真实路径由调用方在
/// 异步上下文里 `canonicalize` 后传进来。
fn sensitive_reason(path: &Path, real: Option<&Path>) -> Option<&'static str> {
    sensitive_path_reason(path).or_else(|| real.and_then(sensitive_path_reason))
}

/// 明显**非文本**的扩展名：发现阶段自动跳过（不需要策划去写 `exclude_globs`）。
///
/// 判据是“这类后缀按定义就不是可读文本”。`.log.1` / `.log.2` 这类**轮转出来的纯文本**
/// 不在此列（它们不是 `.gz`），所以**不配后缀**（目录目标全收）时能采到轮转文件。
/// 注意：一旦配了后缀（如 `suffixes=["log"]`），`app.log.1` 因不以 `.log` 结尾会被
/// 后缀筛先剔掉 —— 那是后缀筛的字面语义，不是这张表决定的。
const NON_TEXT_EXTENSIONS: &[&str] = &[
    // 压缩 / 归档
    "gz", "bz2", "xz", "zst", "lz4", "z", "tgz", "tar", "zip", "7z", "rar", "jar", "war",
    // 可执行 / 目标文件
    "exe", "dll", "so", "dylib", "bin", "o", "a", "class", "pyc", "obj",
    // 数据库 / 抓包 / 转储
    "sqlite", "sqlite3", "db", "mdb", "pcap", "pcapng", "core", "dmp", "img", "iso",
    // 媒体（误放进日志目录时）
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "pdf", "woff", "woff2", "ttf", "otf", "mp3",
    "mp4",
];

/// 非文本扩展名判定（返回命中的扩展名，用于日志）。
fn non_text_extension(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let (_, extension) = name.rsplit_once('.')?;
    NON_TEXT_EXTENSIONS
        .iter()
        .find(|candidate| **candidate == extension)
        .copied()
}

/// 发现阶段的**选择层**：排除 glob + 文件名后缀 + 结构化过滤器，并在收集过程中累计自观测计数。
///
/// 为什么是结构体而不是内联闭包：判定要用到「排除项 + 后缀 + 过滤器 + 计数器」四份状态，
/// 而遍历把它当引用传入（同一轮里会被反复调用），所以计数用互斥量做内部可变性 ——
/// 与旧实现的 `Mutex` + 闭包逐字等价，只是把「判定」和「记账」收进同一处。
pub(super) struct SelectionGate<'a> {
    filters: &'a ContainerFilters,
    suffixes: &'a [String],
    excludes: Vec<GlobMatcher>,
    deselected: Mutex<BTreeSet<String>>,
    stats: Mutex<SelectionStats>,
}

/// 选择层自观测：配置剔除 / 敏感命中 / 非文本跳过 / 身份读不到 分开计数。
#[derive(Debug, Default, Clone, Copy)]
struct SelectionStats {
    filtered: usize,
    sensitive: usize,
    non_text: usize,
    identity_unknown: usize,
}

impl<'a> SelectionGate<'a> {
    pub(super) fn new(
        exclude_globs: &[String],
        suffixes: &'a [String],
        filters: &'a ContainerFilters,
    ) -> io::Result<Self> {
        Ok(Self {
            filters,
            suffixes,
            excludes: compile_excludes(exclude_globs)?,
            deselected: Mutex::new(BTreeSet::new()),
            stats: Mutex::new(SelectionStats::default()),
        })
    }

    /// **目录 / glob 发现出来**的候选：先过后缀，再过排除项与过滤器。
    ///
    /// 后缀未命中也记 `deselected` + `filtered`：已跟踪的文件会因此**当轮停读**，
    /// 否则“收紧后缀”对一个一直在长的文件永远不生效（排空永远追不上写入）。
    pub(super) fn keep_discovered(&self, path: &Path, real: Option<&Path>) -> bool {
        if !suffix_matches(path, self.suffixes) {
            self.bump(|stats| stats.filtered += 1);
            self.reject(path);
            return false;
        }
        self.keep(path, real)
    }

    /// 显式单文件目标：**不按后缀筛**（那是“我就要这个文件”，不是“在目录里挑”）。
    ///
    /// 这条候选进不进工作集；被剔掉的现存路径记进 `deselected`。
    fn keep(&self, path: &Path, real: Option<&Path>) -> bool {
        // 硬黑名单在**所有其它规则之前**：连“显式点名要这个文件”也不放行。
        // 显示路径与真实路径都要看：symlink 的目标同样可能是凭据材料。
        if let Some(reason) = sensitive_reason(path, real) {
            log::debug!(
                "log source: skipping sensitive path ({reason}): {}",
                path.display()
            );
            self.bump(|stats| stats.sensitive += 1);
            self.reject(path);
            return false;
        }
        // 非文本（`.gz` / `.tar` / `.pcap` …）自动跳过：它们永远不是日志正文，
        // 不该要求配目录的人再去写一遍排除项。
        if let Some(extension) =
            non_text_extension(path).or_else(|| real.and_then(non_text_extension))
        {
            log::debug!(
                "log source: skipping non-text file (`.{extension}`): {}",
                path.display()
            );
            self.bump(|stats| stats.non_text += 1);
            self.reject(path);
            return false;
        }
        if self.is_excluded(path) {
            // 排除项**不**计入 `filtered`：那个计数回答“选择层剔了多少”（后缀 + 过滤器）。
            self.reject(path);
            return false;
        }
        let verdict = container_filters_verdict(self.filters, path);
        if verdict.identity_unknown() {
            self.bump(|stats| stats.identity_unknown += 1);
        }
        if verdict.keeps() {
            return true;
        }
        self.bump(|stats| stats.filtered += 1);
        self.reject(path);
        false
    }

    fn is_excluded(&self, path: &Path) -> bool {
        // globset 的 pattern 用 `/`；Windows 的路径是 `\`，不归一化就永远匹配不上。
        let candidate = path.to_string_lossy().replace('\\', "/");
        self.excludes
            .iter()
            .any(|matcher| matcher.is_match(candidate.as_str()))
    }

    fn reject(&self, path: &Path) {
        self.deselected
            .lock()
            .expect("deselected set")
            .insert(path.display().to_string());
    }

    fn bump(&self, update: impl FnOnce(&mut SelectionStats)) {
        update(&mut self.stats.lock().expect("selection stats"));
    }

    /// 收尾（不消耗 gate）：供增量引擎在**一轮内多次**枚举目录时使用。
    pub(super) fn finish_ref(&self, selected: Vec<PathBuf>) -> FamilySelection {
        let stats = *self.stats.lock().expect("selection stats");
        FamilySelection {
            selected,
            deselected: self.deselected.lock().expect("deselected set").clone(),
            filtered: stats.filtered,
            sensitive: stats.sensitive,
            non_text: stats.non_text,
            identity_unknown: stats.identity_unknown,
        }
    }

    /// 收尾：把本轮留下的路径与自观测计数拼成结果。
    fn finish(self, selected: Vec<PathBuf>) -> FamilySelection {
        self.finish_ref(selected)
    }
}

/// 容器日志文件名 `<pod>_<namespace>_<container>-<id>.log` 里选源要用的部分。
///
/// 为什么能无歧义解析：kubelet 在 `/var/log/containers/` 下为每个活容器放一条 symlink，
/// pod / namespace / container 三段都是 RFC1123 label（**不含 `_`**），而 container id
/// 是不带 `-` 的十六进制串 —— 所以「从右切最后一个 `-` 拿 id，剩下的按 `_` 切三段」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContainerLogName<'a> {
    pod: &'a str,
    namespace: &'a str,
    container: &'a str,
}

fn parse_container_log_name(path: &Path) -> Option<ContainerLogName<'_>> {
    let (pod, namespace, container) = split_container_labels(container_log_stem(path)?)?;
    Some(ContainerLogName {
        pod,
        namespace,
        container,
    })
}

/// 去掉 `.log` 与 `-<id>` 之后的 `<pod>_<ns>_<container>`。
///
/// `-` 之后必须有东西（空 id 不是容器日志），这样 `a_b_c-.log` 不会被当成候选。
fn container_log_stem(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".log")?;
    let (head, id) = stem.rsplit_once('-')?;
    if id.is_empty() {
        return None;
    }
    Some(head)
}

/// 按 `_` 切三段：第三段吃掉剩余部分，任何一段为空都是坏形状。
fn split_container_labels(head: &str) -> Option<(&str, &str, &str)> {
    let mut parts = head.splitn(3, '_');
    let pod = parts.next()?;
    let namespace = parts.next()?;
    let container = parts.next()?;
    if pod.is_empty() || namespace.is_empty() || container.is_empty() {
        return None;
    }
    Some((pod, namespace, container))
}

/// 选择层的判定结果。多出两个 `IdentityUnknown` 态，是为了让“身份读不到”可被计数：
/// 它与“确实不匹配”在现场是两回事（前者是读 `config.v2.json` 失败）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterVerdict {
    Keep,
    Drop,
    /// 排除式因取不到身份而**保留**（安全侧）。
    KeepIdentityUnknown,
    /// 包含式因取不到身份而**不命中**。
    DropIdentityUnknown,
}

impl FilterVerdict {
    fn keeps(self) -> bool {
        matches!(self, Self::Keep | Self::KeepIdentityUnknown)
    }

    fn identity_unknown(self) -> bool {
        matches!(self, Self::KeepIdentityUnknown | Self::DropIdentityUnknown)
    }

    /// 维度内判定的结果：命中保留、不命中剔除。
    fn of_match(matched: bool) -> Self {
        if matched { Self::Keep } else { Self::Drop }
    }

    /// 取不到容器身份时的降级：包含式（`name_in`）要求“证明确实是它” → 不命中；
    /// 排除式不能因为读不到配置就把日志全丢了 → 保留。
    fn unknown_identity(requires_identity: bool) -> Self {
        if requires_identity {
            Self::DropIdentityUnknown
        } else {
            Self::KeepIdentityUnknown
        }
    }
}

/// 过滤器求值：空过滤器 = 全收。
///
/// 两道维度各有各的适用面：
/// * `namespace_in` / `pod_not_in` 只对 **k8s 命名**（`<pod>_<ns>_<container>-<id>.log`）有意义；
///   名字解析不出来 = 不是这个载体上的候选，直接不收（与旧行为一致）。
/// * `name_in` / `name_not_in` 对两种载体都适用：k8s 取文件名第三段，Docker 取
///   `config.v2.json` 里的 `Name`（见 [`crate::telemetry::container_ref`]）。
///
/// 取不到容器身份时的三态是**刻意不对称**的，见 [`FilterVerdict::unknown_identity`]。
fn container_filters_verdict(filters: &ContainerFilters, path: &Path) -> FilterVerdict {
    if filters.is_empty() {
        return FilterVerdict::Keep;
    }
    let k8s = parse_container_log_name(path);
    if let Some(verdict) = k8s_dimension_verdict(filters, k8s) {
        return verdict;
    }
    if !uses_name_dimension(filters) {
        // 只用 k8s 维度时，非 k8s 命名的候选一律不收（旧行为）。
        return FilterVerdict::of_match(k8s.is_some());
    }
    name_dimension_verdict(filters, path, k8s)
}

/// k8s 维度（`namespace_in` / `pod_not_in`）：只认 `<pod>_<ns>_<container>-<id>.log`。
///
/// `Some` = 这一维度已经否决了这条候选；`None` = 它没意见，交给名字维度。
fn k8s_dimension_verdict(
    filters: &ContainerFilters,
    k8s: Option<ContainerLogName<'_>>,
) -> Option<FilterVerdict> {
    if filters.namespace_in.is_empty() && filters.pod_not_in.is_empty() {
        return None;
    }
    let Some(name) = k8s else {
        return Some(FilterVerdict::Drop);
    };
    let namespace_ok =
        filters.namespace_in.is_empty() || list_contains(&filters.namespace_in, name.namespace);
    let pod_allowed = !list_contains(&filters.pod_not_in, name.pod);
    if namespace_ok && pod_allowed {
        None
    } else {
        Some(FilterVerdict::Drop)
    }
}

/// 名字维度（`name_in` / `name_not_in`）：两种载体都适用。
///
/// 黑名单优先于白名单的含义不变：命中任一黑名单即剔，白名单只在“没被剔”之后才要求命中。
fn name_dimension_verdict(
    filters: &ContainerFilters,
    path: &Path,
    k8s: Option<ContainerLogName<'_>>,
) -> FilterVerdict {
    let requires_identity = !filters.name_in.is_empty();
    let Some(container) = resolve_container_name(path, k8s) else {
        return FilterVerdict::unknown_identity(requires_identity);
    };
    if requires_identity && !list_contains(&filters.name_in, &container) {
        return FilterVerdict::Drop;
    }
    if list_contains(&filters.name_not_in, &container) {
        return FilterVerdict::Drop;
    }
    FilterVerdict::Keep
}

fn uses_name_dimension(filters: &ContainerFilters) -> bool {
    !filters.name_in.is_empty() || !filters.name_not_in.is_empty()
}

/// 容器名：k8s 取文件名第三段；Docker 读 `config.v2.json`（读不到就是“身份未知”）。
fn resolve_container_name(path: &Path, k8s: Option<ContainerLogName<'_>>) -> Option<String> {
    if let Some(name) = k8s {
        return Some(name.container.to_string());
    }
    crate::telemetry::container_ref::for_source_path(path.to_str()?).map(|found| found.name)
}

/// 白名单 / 黑名单都是**整名**匹配（大小写敏感）：k8s 名字永远小写，折叠只会把写错的值当能用。
fn list_contains(list: &[String], value: &str) -> bool {
    list.iter().any(|item| item == value)
}

/// 目标里有没有 glob 元字符。
pub(crate) fn has_glob(target: &str) -> bool {
    let normalized = target.replace('\\', "/");
    // `\\?\...` / `\\.\...` 的 `?` / `.` 是设备前缀，不是通配符。只有 Windows
    // 扩展长度路径要跳过这两个字节；普通 `\` 分隔符路径同样先归一化。
    let body =
        if cfg!(windows) && (normalized.starts_with("//?/") || normalized.starts_with("//./")) {
            &normalized[4..]
        } else {
            normalized.as_str()
        };
    body.contains(['*', '?', '['])
}

/// Windows 本地文件日志目标：盘符绝对路径（`C:\...` / `C:/...`）、UNC
/// （`\\server\share\...`）或扩展长度前缀（`\\?\C:\...` / `\\?\UNC\server\share\...`）。
///
/// 仅用于 agentd 这层的路径分隔符归一决策；授权目标是否可执行由
/// `wist_contracts::work::is_executable_source`（0.24.2+）统一判定，不另建策略。
/// 这个判定不改变显式授权边界：
/// 只接受绝对目标，拒绝 `**`、相对路径、设备命名空间与服务器/共享名里的通配符。
pub fn is_windows_file_target(target: &str) -> bool {
    if target.is_empty() || target.contains("**") {
        return false;
    }
    let normalized = target.replace('\\', "/");
    let invalid_name = |name: &str| name.is_empty() || has_glob(name);

    if let Some(rest) = normalized.strip_prefix("//?/") {
        let lower = rest.to_ascii_lowercase();
        if lower.starts_with("unc/") {
            let rest = &rest[4..];
            let mut parts = rest.split('/');
            let server = parts.next().unwrap_or_default();
            let share = parts.next().unwrap_or_default();
            return !invalid_name(server) && !invalid_name(share);
        }
        let bytes = rest.as_bytes();
        return bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/';
    }
    if normalized.starts_with("//") {
        // `//` 开头才是 UNC；`///` 不是 Windows 绝对路径。设备命名空间 `//./` 拒绝。
        if normalized.starts_with("///") || normalized.starts_with("//./") {
            return false;
        }
        let Some(rest) = normalized.strip_prefix("//") else {
            return false;
        };
        let mut parts = rest.split('/');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        return !invalid_name(server) && !invalid_name(share);
    }
    let bytes = target.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Windows 目标路径的持久化形态：`/` → `\`（不改变 UNC / 扩展前缀）。
/// 用于输入折算，避免同一文件的 `C:/logs/app.log` 与 `C:\logs\app.log`
/// 成为两个 checkpoint / source_path 键。
pub fn normalize_windows_file_target(target: &str) -> String {
    if cfg!(windows) {
        target.replace('/', "\\")
    } else {
        target.to_string()
    }
}

/// 目录目标下探的**最大深度**（子目录层数）。
///
/// 现场常见的日志形状是 `host/YYYY/MM/DD/access.log`（4 层）。8 层足够覆盖
/// 站点 / 应用 / 环境 / 年 / 月 / 日这类组合，同时保证遍历代价有界。
pub(crate) const DEFAULT_MAX_DIR_DEPTH: usize = 8;

/// 一次扫描最多访问的目录项数（**含被筛掉的**：子目录、非文本、后缀不命中）。
///
/// 递归扫描必须对“一个塞满 `.gz` / 归档的目录”设上限，否则每 15s 一轮的遍历
/// 会变成无底洞（这些文件不占 `max_paths` 名额，光看“留下的文件数”拦不住）。
/// 5 万项足以覆盖 14 个站点 × 一年按日切分的树（约 1.5 万项）。
pub(crate) const DEFAULT_MAX_SCAN_ENTRIES: usize = 50_000;

/// 目录或显式文件（两者都不含 glob 元字符）。
///
/// 后缀筛只作用于**目录展开出来的**候选：显式单文件是“我就要这个文件”，不按后缀再筛一道。
async fn resolve_explicit_or_dir(
    target: &Path,
    max_paths: usize,
    gate: &SelectionGate<'_>,
) -> io::Result<Vec<PathBuf>> {
    let metadata = match tokio::fs::metadata(target).await {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    if metadata.is_dir() {
        return list_dir_files(target, max_paths, gate).await;
    }
    // 显式单文件：不按后缀筛（只过排除项 / 过滤器）。真实路径一并交给选择层：
    // 目标是 symlink 时，凭据黑名单要按它指向的真实文件判定。
    let real = tokio::fs::canonicalize(target).await.ok();
    if gate.keep(target, real.as_deref()) {
        Ok(vec![target.to_path_buf()])
    } else {
        Ok(Vec::new())
    }
}

/// 一轮目录遍历的自观测。`visited` 会计入被筛掉的目录项（子目录 / 非文本 / 后缀不命中）。
#[derive(Default)]
struct DirWalkStats {
    visited: usize,
    /// 成功 `read_dir` 的目录数（自观测用）。
    dirs_read: usize,
    /// 因超过 [`DEFAULT_MAX_DIR_DEPTH`] 被整棵剪掉的子目录数。
    depth_pruned: usize,
    /// 被剪掉的第一个子目录（给 warn 一个可定位的例子）。
    first_depth_pruned: Option<PathBuf>,
    /// 条目预算耗尽：本轮有目录项没被访问。
    budget_exhausted: bool,
}

/// 目录目标：**有界递归**收集普通文件（文件 symlink 照旧跟随）。
///
/// 为什么必须递归：现场日志按 `host/YYYY/MM/DD/access.log` 分层（nginx / 业务日志
/// 常见形状）。只看直接子文件时，配了根目录却一条都发现不了（子目录里的文件永远
/// 进不了匹配集）。
///
/// 边界（都是防止遍历失控）：
/// - 深度上限 [`DEFAULT_MAX_DIR_DEPTH`]，剪掉时计数并 warn；
/// - **不跟随目录 symlink**（防环、也不让遍历跑出目标根）；文件 symlink 仍跟随；
/// - 命中**硬黑名单**的目录整棵剪掉（凭据目录 / 伪文件系统 / 容器运行时数据）；
/// - 单次扫描访问的目录项上限 [`DEFAULT_MAX_SCAN_ENTRIES`]；
/// - `max_paths` 仍只数**留下的**普通文件。
async fn list_dir_files(
    dir: &Path,
    max_paths: usize,
    gate: &SelectionGate<'_>,
) -> io::Result<Vec<PathBuf>> {
    let mut out = BTreeSet::new();
    let mut stats = DirWalkStats::default();
    let started = std::time::Instant::now();
    walk_dir(
        dir,
        0,
        max_paths,
        DEFAULT_MAX_SCAN_ENTRIES,
        &mut stats,
        &mut out,
        gate,
    )
    .await?;
    // 自观测：改造前后都用这一组数对比（见 discovery/metrics.rs）。
    discovery::metrics::global().record_scan(
        stats.dirs_read as u64,
        stats.visited as u64,
        started.elapsed().as_millis() as u64,
    );
    // 深度剪枝与条目预算都是**静默少采**的源头：必须留一行能回答
    // “为什么 9 层那个目录的文件没进采集”的 warn。
    if stats.depth_pruned > 0 {
        let example = stats.first_depth_pruned.as_deref().unwrap_or(dir).display();
        log::warn!(
            "log source: {} subdirectories deeper than {DEFAULT_MAX_DIR_DEPTH} levels were skipped under {} (e.g. {example}); their files will not be collected",
            stats.depth_pruned,
            dir.display(),
        );
    }
    if stats.budget_exhausted {
        log::warn!(
            "log source: directory scan hit the {DEFAULT_MAX_SCAN_ENTRIES}-entry budget under {}; \
             some files were not discovered this round (narrow the directory or raise the cap)",
            dir.display()
        );
    }
    Ok(out.into_iter().collect())
}

/// `list_dir_files` 的递归体。
#[allow(clippy::too_many_arguments)]
async fn walk_dir(
    dir: &Path,
    depth: usize,
    max_paths: usize,
    max_entries: usize,
    stats: &mut DirWalkStats,
    out: &mut BTreeSet<PathBuf>,
    gate: &SelectionGate<'_>,
) -> io::Result<()> {
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        // 目标根不存在 = 没匹配（与显式路径一致）；子目录被删 = 跳过。
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        // 子目录读不了（权限 / 竞态）不拖垮整个目标：跳过，下一轮再看。
        Err(err) if depth > 0 => {
            log::debug!(
                "log source: skipping unreadable subdir {}: {err}",
                dir.display()
            );
            return Ok(());
        }
        // 目标根本身读不了：这是配置 / 权限问题，必须报出来。
        Err(err) => return Err(err),
    };
    stats.dirs_read += 1;
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            // 子目录读到一半出错（权限 / 竞态删除）也不拖垮整个目标。
            Err(err) if depth > 0 => {
                log::debug!(
                    "log source: skipping unreadable subdir {}: {err}",
                    dir.display()
                );
                break;
            }
            // 目标根本身出错：如实上报。
            Err(err) => return Err(err),
        };
        if out.len() >= max_paths {
            break;
        }
        // 已经拿到了一条却没资格访问 = 确实被预算截断了（不是“刚好用完”）。
        if stats.visited >= max_entries {
            stats.budget_exhausted = true;
            break;
        }
        stats.visited += 1;
        let path = entry.path();
        // `file_type()` 大多来自 dirent 的 `d_type`，不用额外 `stat`。
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if file_type.is_dir() {
            if depth >= DEFAULT_MAX_DIR_DEPTH {
                stats.depth_pruned += 1;
                stats.first_depth_pruned.get_or_insert_with(|| path.clone());
                continue;
            }
            if sensitive_path_reason(&path).is_some() {
                // 凭据目录 / 伪文件系统 / 容器运行时数据：整棵不进去。
                continue;
            }
            Box::pin(walk_dir(
                &path,
                depth + 1,
                max_paths,
                max_entries,
                stats,
                out,
                gate,
            ))
            .await?;
            continue;
        }
        // 目录 symlink 不进（`file_type` 不跟随，因此会落到这里；`collect_file` 用
        // `metadata` 判普通文件，指向目录的链接自然被挡下）。
        collect_file(&path, out, gate).await;
    }
    Ok(())
}

/// 跟随 symlink 后确实是普通文件、命中后缀、且通过选择层时收进集合。
///
/// 断链 / 无权限的单条目直接跳过，不拖垮整个目录。**非普通文件永远不收**
/// （FIFO / socket / 指向目录的 symlink）：这是目录采集的固定语义，与后缀无关。
pub(super) async fn collect_file(
    path: &Path,
    out: &mut BTreeSet<PathBuf>,
    gate: &SelectionGate<'_>,
) {
    let Ok(metadata) = tokio::fs::metadata(path).await else {
        return;
    };
    if !metadata.is_file() {
        return;
    }
    // 真实路径交给选择层：`app.log -> ~/.ssh/id_rsa` 这类 symlink 只看名字会漏判。
    let real = tokio::fs::canonicalize(path).await.ok();
    if gate.keep_discovered(path, real.as_deref()) {
        out.insert(path.to_path_buf());
    }
}

/// 按 pattern 的固定前缀逐层展开。
async fn resolve_glob(
    pattern: &str,
    max_paths: usize,
    gate: &SelectionGate<'_>,
) -> io::Result<Vec<PathBuf>> {
    let (base, wildcard_components) = split_pattern(pattern);
    if wildcard_components.is_empty() {
        // 没有元字符（调用方已判定有 glob，这里只做防御）：按显式路径处理。
        return resolve_explicit_or_dir(&base, max_paths, gate).await;
    }
    let mut out = BTreeSet::new();
    walk_components(&base, &wildcard_components, max_paths, &mut out, gate).await?;
    Ok(out.into_iter().collect())
}

/// 把 pattern 拆成「固定前缀目录 + 从第一个含元字符的组件起的剩余段」。
///
/// 固定前缀仍以 `/` 为根拼回去 —— 只扫前缀、不扫整棵树，是这条采集路径的代价边界。
/// 把用 `/` 拼出来的前缀还原成**本机分隔符**的路径。
///
/// 为什么必须还原：`PathBuf::from("D:/logs")` 在 Windows 上 `display()` 出来还是
/// `D:/logs`，而"直接配置一个文件"得到的路径是 `D:\logs`。同一个文件于是有两个
/// 字符串形态——checkpoint 键、去重集合、上送的 `source_path` 全按字符串比较，
/// 结果就是同一文件被当成两个、或断点查不到。glob 展开必须与直接路径**同形**。
fn native_path(text: &str) -> PathBuf {
    let mut out = String::with_capacity(text.len() + 1);
    for ch in text.chars() {
        out.push(if ch == '/' {
            std::path::MAIN_SEPARATOR
        } else {
            ch
        });
    }
    PathBuf::from(out)
}

fn split_pattern(pattern: &str) -> (PathBuf, Vec<String>) {
    // pattern 的分隔符语义一律按 `/`；但配置里 Windows 路径常写 `D:\\logs\\*.log`，
    // 所以先归一化，否则整条 pattern 会变成一个"含通配符的组件"，前缀变成根目录 → 扫不到任何东西。
    let normalized = pattern.replace('\\', "/");
    let components: Vec<&str> = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    // `\\?\...` / `\\.\...` 归一化后的第一个组件就是字面量 `?` / `.`；
    // 这里的 `?` 是设备前缀，不是 glob 的“单字符通配符”，不能当成 wildcard 起点。
    let glob_search_start = usize::from(
        cfg!(windows) && (normalized.starts_with("//?/") || normalized.starts_with("//./")),
    );
    let first_glob = components
        .iter()
        .enumerate()
        .skip(glob_search_start)
        .find(|(_, component)| has_glob(component))
        .map(|(index, _)| index)
        .unwrap_or(components.len());
    let prefix = components[..first_glob].join("/");
    // 形态判定要按"第一个组件是不是盘符"来区分，而不是只看有没有前导斜杠：
    // 契约要求绝对路径，但历史上相对 pattern 是按根目录（`/`）解析的，
    // 这条行为不能因为这次归一化被悄悄改掉。
    let has_drive_prefix = components
        .first()
        .is_some_and(|component| component.len() == 2 && component.ends_with(':'));
    let has_windows_prefix = cfg!(windows)
        && (normalized.starts_with("//?/")
            || normalized.starts_with("//./")
            || (normalized.starts_with("//") && !normalized.starts_with("///")));
    let base = if has_windows_prefix {
        // `\\server\share\logs\*.log` / `\\?\C:\logs\*.log`：前导双反斜杠是
        // UNC/扩展长度前缀的一部分，绝不能像 Unix 的 `//` 一样折成一个斜杠。
        // 去掉空组件后再以 `//` 还原：`//?/C:/logs` → `\\?\C:\logs`，
        // `//server/share/logs` → `\\server\share\logs`。
        // 只有 `C:` / `\\?\C:` 的固定前缀是驱动器相对的：`C:` 不是 `C:\`，
        // 必须补回根分隔符，否则 `C:\*.log` 会扫描 agent 当前目录。
        let rooted_prefix = if prefix.ends_with(':') {
            format!("{prefix}/")
        } else {
            prefix.to_string()
        };
        native_path(&format!("//{rooted_prefix}"))
    } else if normalized.starts_with('/') {
        native_path(&format!("/{prefix}"))
    } else if has_drive_prefix {
        // 盘符前缀（`D:/logs`）：PathBuf 在 Windows 上按盘符处理。
        let rooted_prefix = if prefix.ends_with(':') {
            format!("{prefix}/")
        } else {
            prefix.to_string()
        };
        native_path(&rooted_prefix)
    } else if prefix.is_empty() {
        PathBuf::from(if cfg!(windows) { "\\" } else { "/" })
    } else {
        // 相对 pattern：沿用"以根为基准"的老行为。
        native_path(&format!("/{prefix}"))
    };
    (
        base,
        components[first_glob..]
            .iter()
            .map(|component| (*component).to_string())
            .collect(),
    )
}

/// glob 的固定前缀目录（与文件族实际扫描使用同一套 `split_pattern` 口径）。
///
/// 诊断用它决定 `read_dir` 哪个目录；不能在诊断侧另写一个只找 `/` 的实现，
/// 否则 Windows 的 `C:\logs\sub\*.log` 会被当成根目录而报错。
pub(crate) fn glob_base_dir(target: &str) -> PathBuf {
    split_pattern(target).0
}

/// 逐层展开剩余组件；`out` 到上限即停（上限只数**留下的**）。
async fn walk_components(
    base: &Path,
    remaining: &[String],
    max_paths: usize,
    out: &mut BTreeSet<PathBuf>,
    gate: &SelectionGate<'_>,
) -> io::Result<()> {
    if remaining.is_empty() || out.len() >= max_paths {
        return Ok(());
    }
    let matcher = compile_glob(remaining[0].as_str())?;
    // 固定前缀不存在 = 没匹配；无权限 / 其它 IO 错误要报出来。
    let Some(mut entries) = open_dir(base).await? else {
        return Ok(());
    };
    while let Some(entry) = entries.next_entry().await? {
        if out.len() >= max_paths {
            break;
        }
        walk_entry(&entry, &matcher, remaining, max_paths, out, gate).await?;
    }
    Ok(())
}

/// 一个目录项的分派：最后一层收文件，否则只在目录上下探。
async fn walk_entry(
    entry: &tokio::fs::DirEntry,
    matcher: &GlobMatcher,
    remaining: &[String],
    max_paths: usize,
    out: &mut BTreeSet<PathBuf>,
    gate: &SelectionGate<'_>,
) -> io::Result<()> {
    let Some((path, metadata)) = matched_child(entry, matcher).await else {
        return Ok(());
    };
    if remaining.len() > 1 {
        if metadata.is_dir() {
            Box::pin(walk_components(
                &path,
                &remaining[1..],
                max_paths,
                out,
                gate,
            ))
            .await?;
        }
        return Ok(());
    }
    if metadata.is_file() {
        // 同 `collect_file`：symlink 的真实路径也要过黑名单。
        let real = tokio::fs::canonicalize(&path).await.ok();
        if gate.keep_discovered(&path, real.as_deref()) {
            out.insert(path);
        }
    }
    Ok(())
}

/// 条目名匹配、且元数据可读（跟随 symlink）时返回路径与元数据。
///
/// 断链 symlink / 读取中被删：`None` 单条目跳过，不拖垮整个遍历。
async fn matched_child(
    entry: &tokio::fs::DirEntry,
    matcher: &GlobMatcher,
) -> Option<(PathBuf, std::fs::Metadata)> {
    let name = entry.file_name();
    if !matcher.is_match(name.to_string_lossy().as_ref()) {
        return None;
    }
    let path = entry.path();
    let metadata = tokio::fs::metadata(&path).await.ok()?;
    Some((path, metadata))
}

/// 打开目录：固定前缀不存在当「没匹配」（`Ok(None)`），其它 IO 错误如实上报。
async fn open_dir(dir: &Path) -> io::Result<Option<tokio::fs::ReadDir>> {
    match tokio::fs::read_dir(dir).await {
        Ok(entries) => {
            // glob 路径只记目录打开次数（逐条目打点太贵，见 discovery/metrics.rs）。
            discovery::metrics::global().record_dir_opened();
            Ok(Some(entries))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// 编译一段 glob（组件或排除项）。`*` 不跨目录：`literal_separator(true)`。
fn compile_glob(pattern: &str) -> io::Result<GlobMatcher> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        // Windows 文件名大小写不敏感；`*.log` 必须能匹配 `APP.LOG`，否则显式
        // 授权了目录却静默漏采。其它平台的匹配语义保持原样。
        .case_insensitive(cfg!(windows))
        .build()
        .map(|glob| glob.compile_matcher())
        .map_err(|err| invalid_glob(pattern, err))
}

fn compile_excludes(patterns: &[String]) -> io::Result<Vec<GlobMatcher>> {
    patterns
        .iter()
        .map(|pattern| compile_glob(pattern))
        .collect()
}

fn invalid_glob(pattern: &str, err: globset::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid glob pattern {pattern:?}: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-agentd-glob-{name}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// glob 展开出来的路径必须与"直接配置的路径"**同形**：Windows 上是反斜杠。
    /// 否则同一个文件会有两个字符串键（checkpoint / 去重 / 上送 source_path 全按字符串比）。
    #[test]
    fn expanded_paths_use_the_native_separator() {
        let parsed = native_path("D:/logs/app.log");
        let text = parsed.display().to_string();
        if cfg!(windows) {
            assert!(!text.contains('/'), "Windows 上不该留正斜杠：{text}");
        } else {
            assert!(text.ends_with("/logs/app.log"), "{text}");
        }
        // `/` 开头的 rooted 路径也归一
        let rooted = native_path("/var/log/x").display().to_string();
        assert!(rooted.contains(std::path::MAIN_SEPARATOR));
    }

    fn names(paths: &[PathBuf]) -> Vec<String> {
        paths
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().to_string())
            .collect()
    }

    /// 只关心“留下的”：把 `FamilySelection` 收窄成路径列表（保留 `io::Result` 便于断言报错）。
    async fn resolve_selected(
        target: &Path,
        excludes: &[String],
        filters: &ContainerFilters,
        max_paths: usize,
    ) -> io::Result<Vec<PathBuf>> {
        resolve_selected_with_suffixes(target, excludes, &[], filters, max_paths).await
    }

    /// 同上，但带后缀筛选。
    async fn resolve_selected_with_suffixes(
        target: &Path,
        excludes: &[String],
        suffixes: &[String],
        filters: &ContainerFilters,
        max_paths: usize,
    ) -> io::Result<Vec<PathBuf>> {
        let selection =
            resolve_family_paths(target, excludes, suffixes, filters, max_paths).await?;
        Ok(selection.selected)
    }

    fn no_filters() -> ContainerFilters {
        ContainerFilters::default()
    }

    fn filters(namespaces: &[&str], pods: &[&str]) -> ContainerFilters {
        ContainerFilters {
            namespace_in: namespaces.iter().map(|v| v.to_string()).collect(),
            pod_not_in: pods.iter().map(|v| v.to_string()).collect(),
            ..Default::default()
        }
    }

    fn name_filters(name_in: &[&str], name_not_in: &[&str]) -> ContainerFilters {
        ContainerFilters {
            name_in: name_in.iter().map(|v| v.to_string()).collect(),
            name_not_in: name_not_in.iter().map(|v| v.to_string()).collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn expands_a_glob_and_sorts_the_result() {
        let dir = temp_dir("expand");
        fs::write(dir.join("b.log"), "b\n").unwrap();
        fs::write(dir.join("a.log"), "a\n").unwrap();
        fs::write(dir.join("ignore.txt"), "x\n").unwrap();

        let pattern = dir.join("*.log");
        let paths = resolve_selected(&pattern, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["a.log", "b.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sensitive_files_are_never_selected() {
        // 目录里同时有业务日志与凭据材料：只应选中 `app.log`。
        let dir = temp_dir("sensitive");
        fs::create_dir_all(dir.join(".ssh")).unwrap();
        fs::write(dir.join("app.log"), "ok\n").unwrap();
        fs::write(dir.join("id_rsa"), "key\n").unwrap();
        fs::write(dir.join("cert.pem"), "cert\n").unwrap();
        fs::write(dir.join(".env"), "SECRET=1\n").unwrap();
        fs::write(dir.join(".ssh/config"), "Host *\n").unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["app.log"], "{paths:?}");

        // 显式点名敏感文件也不放行（硬黑名单在“显式目标不筛后缀”之前）。
        let explicit = resolve_selected(&dir.join("id_rsa"), &[], &no_filters(), 512)
            .await
            .unwrap();
        assert!(explicit.is_empty(), "显式目标也不能绕过硬黑名单");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensitive_path_rules_cover_credentials_but_not_sibling_names() {
        for path in [
            "/home/app/.ssh/id_rsa",
            "/home/app/.aws/credentials",
            "/data/.kube/config",
            "/data/cert.pem",
            "/data/app.key",
            "/data/store.p12",
            "/data/.env",
            "/data/app.env",
            "/data/.pgpass",
            "/root/.bash_history",
            "/home/app/.mysql_history",
            "/proc/1/environ",
            "/run/secrets/db",
            // 系统口令 / 提权配置 / 容器运行时：与网关目录级黑名单对齐。
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/app",
            "/etc/ssh/ssh_host_rsa_key",
            "/var/lib/docker/containers/abc/abc.log",
        ] {
            assert!(
                sensitive_path_reason(Path::new(path)).is_some(),
                "{path} 应当命中硬黑名单"
            );
        }
        // 前缀相似的兄弟目录/文件不能误伤。
        for path in [
            "/var/log/app/app.log",
            "/home/app/logs/stdout.log",
            "/home/app/logs",
            "/root/app/logs/stdout.log",
            "/data/procfs/app.log",
            "/data/environment.log",
            "/data/pem.log",
            // 前缀相似但不能误伤：`/etc/sshfs` 不在 `/etc/ssh` 下，普通 `docker` 目录也不拦。
            "/data/docker/app.log",
            "/etc/sshfs/app.log",
            "/data/shadow.log",
        ] {
            assert!(
                sensitive_path_reason(Path::new(path)).is_none(),
                "{path} 不应命中硬黑名单"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_sensitive_system_and_credential_roots_are_denied_case_insensitively() {
        for path in [
            r"C:\Windows\System32\config\SAM",
            r"C:\Windows\System32\config\SYSTEM",
            r"C:\Windows\System32\config\SECURITY",
            r"d:\windows\system32\config\RegBack\sam",
            r"\\?\C:\Windows\NTDS\NTDS.dit",
            r"C:\Users\alice\AppData\Roaming\Microsoft\Credentials\abc",
            r"C:\Users\alice\AppData\Roaming\Microsoft\Protect\S-1-5-21",
            r"D:\Users\alice\AppData\Local\Microsoft\Credentials\abc",
            r"C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\key",
            r"C:\Users\alice\.KUBE\config",
            r"C:\Users\alice\.SSH\config",
            r"\\?\C:\Users\alice\ntuser.dat",
        ] {
            assert!(
                sensitive_path_reason(Path::new(path)).is_some(),
                "{path} 应当命中 Windows 硬黑名单"
            );
        }
        for path in [
            r"C:\logs\app.log",
            r"C:\Users\alice\Documents\SAM.log",
            r"C:\ProgramData\Contoso\credentials.log",
            r"C:\ProgramData\Contoso\Microsoft\Credentials.log",
            r"D:\backup\app\config.log",
        ] {
            assert!(
                sensitive_path_reason(Path::new(path)).is_none(),
                "{path} 不应被误伤"
            );
        }
    }

    #[tokio::test]
    async fn non_text_files_are_skipped_automatically() {
        // 压缩包 / 抓包 / 不在扩展名表里的二进制，都不该进工作集；
        // `.log.1` 是**轮转出来的纯文本**，必须照常采。
        let dir = temp_dir("non-text");
        fs::write(dir.join("app.log"), "a\n").unwrap();
        fs::write(dir.join("app.log.1"), "b\n").unwrap();
        fs::write(dir.join("app.log.gz"), [0x1f, 0x8b, 0x08, 0x00]).unwrap();
        fs::write(dir.join("dump.pcap"), [0x0a, 0x0d, 0x0d, 0x0a]).unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["app.log", "app.log.1"], "{paths:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 显式点名一个非文本文件也不采：`non_text_extension` 在 `keep` 里，
    /// 与“显式目标不按后缀筛”无关。
    #[tokio::test]
    async fn an_explicit_non_text_target_is_not_selected() {
        let dir = temp_dir("explicit-gz");
        let gz = dir.join("app.log.gz");
        fs::write(&gz, [0x1f, 0x8b, 0x08, 0x00]).unwrap();

        let paths = resolve_selected(&gz, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert!(paths.is_empty(), "显式点名的 `.gz` 也不能采：{paths:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 配了后缀时，轮转出来的 `app.log.1` 不以 `.log` 结尾 → 被后缀筛剔掉。
    /// 这是后缀筛的**字面语义**（`file_name_matches_suffixes`），不是 bug，但要被钉住，
    /// 否则“为什么 `.log.1` 没采”会被当成回归。不配后缀（目录全收）时则照常采。
    #[tokio::test]
    async fn a_suffix_filter_excludes_rotated_numeric_tails() {
        let dir = temp_dir("suffix-rotation");
        fs::write(dir.join("app.log"), "a\n").unwrap();
        fs::write(dir.join("app.log.1"), "b\n").unwrap();
        fs::write(dir.join("app.txt"), "c\n").unwrap();
        let suffixes = vec!["log".to_string()];

        let filtered = resolve_selected_with_suffixes(&dir, &[], &suffixes, &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&filtered), vec!["app.log"], "{filtered:?}");

        let all = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(
            names(&all),
            vec!["app.log", "app.log.1", "app.txt"],
            "不配后缀时目录全收"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// symlink 指向凭据文件：名字看着是日志，但真实路径命中黑名单 → 不采。
    /// 这条是“只判显示路径会被绕过”的回归锁。
    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_to_a_sensitive_file_is_not_selected() {
        let dir = temp_dir("symlink-file");
        let secrets = temp_dir("symlink-file-secrets");
        let secret = secrets.join("id_rsa");
        fs::write(&secret, "KEY\n").unwrap();
        fs::write(dir.join("app.log"), "ok\n").unwrap();
        // 文件名完全正常，只有真实目标敏感。
        std::os::unix::fs::symlink(&secret, dir.join("app.log.1")).unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["app.log"], "{paths:?}");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&secrets);
    }

    /// glob 跨过一个指向凭据目录的 symlink：显示路径里没有 `.ssh`，但真实路径有。
    #[cfg(unix)]
    #[tokio::test]
    async fn a_glob_crossing_a_symlinked_sensitive_dir_is_not_selected() {
        let dir = temp_dir("symlink-dir");
        let secrets = temp_dir("symlink-dir-secrets");
        let ssh = secrets.join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(ssh.join("app.log"), "secret\n").unwrap();
        // `/tmp/.../creds -> .../.ssh`，名字不含 `.ssh`。
        std::os::unix::fs::symlink(&ssh, dir.join("creds")).unwrap();

        let pattern = dir.join("*").join("app.log");
        let paths = resolve_selected(&pattern, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert!(paths.is_empty(), "symlink 目录下的凭据不能被采：{paths:?}");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&secrets);
    }

    #[tokio::test]
    async fn a_wildcard_directory_segment_expands_one_level() {
        // Docker 容器日志：`containers/<id>/<id>-json.log*` —— 通配在**中间段**（容器 id 是目录名）。
        // 目录里的 `linux-docker-container-stdout` 就靠这个形态，它必须能展开，
        // 否则那条来源会静默采到 0 个文件。
        let dir = temp_dir("two-level");
        for id in ["aaa", "bbb"] {
            let sub = dir.join(id);
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join(format!("{id}-json.log")), "{\n").unwrap();
            fs::write(sub.join(format!("{id}-json.log.1")), "{\n").unwrap();
        }
        // 同层但名字不匹配的文件不应被收。
        fs::write(dir.join("notes.txt"), "x\n").unwrap();

        let pattern = dir.join("*").join("*-json.log*");
        let paths = resolve_selected(&pattern, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(
            names(&paths),
            vec![
                "aaa-json.log",
                "aaa-json.log.1",
                "bbb-json.log",
                "bbb-json.log.1"
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn excludes_match_full_paths() {
        let dir = temp_dir("exclude");
        fs::write(dir.join("a.log"), "a\n").unwrap();
        fs::write(dir.join("b.log"), "b\n").unwrap();

        let pattern = dir.join("*.log");
        let excludes = vec![format!("{}/*b.log", dir.display())];
        let paths = resolve_selected(&pattern, &excludes, &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["a.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_directory_target_walks_nested_directories() {
        // 现场形状：`host/YYYY/MM/DD/access.log`。配根目录就必须能下探子目录，
        // 否则一条都发现不了（自定义采集目录的默认形状）。
        let dir = temp_dir("dir-target-nested");
        fs::write(dir.join("a.log"), "a\n").unwrap();
        let nested = dir
            .join("api.example.com")
            .join("2026")
            .join("12")
            .join("02");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("access.log"), "b\n").unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["a.log", "access.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_directory_target_stops_at_the_depth_cap() {
        let dir = temp_dir("dir-target-depth");
        // 在深度上限内（顶层算 0 层）：`d1/.../d8` 下的文件要能采到。
        let mut ok_dir = dir.clone();
        for level in 1..=DEFAULT_MAX_DIR_DEPTH {
            ok_dir = ok_dir.join(format!("d{level}"));
        }
        fs::create_dir_all(&ok_dir).unwrap();
        fs::write(ok_dir.join("deep.log"), "deep\n").unwrap();
        // 再深一层就超出上限：不采，但也不能报错。
        let too_deep = ok_dir.join("d9");
        fs::create_dir_all(&too_deep).unwrap();
        fs::write(too_deep.join("ignored.log"), "ignored\n").unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["deep.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nested_sensitive_directories_are_pruned() {
        // 递归不能把凭据目录也扫进去：命中硬黑名单的目录整棵跳过。
        let dir = temp_dir("dir-target-sensitive");
        let ssh = dir.join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(ssh.join("id_rsa.log"), "secret\n").unwrap();
        let logs = dir.join("app").join("logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("app.log"), "ok\n").unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["app.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_subdirectory_is_not_followed() {
        // 目录 symlink 可能是环（`loop -> .`），也可能是跑出目标根的跳板：一律不跟。
        // 文件 symlink 仍按普通文件处理。
        let dir = temp_dir("dir-target-symlink");
        let real = dir.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("a.log"), "a\n").unwrap();
        std::os::unix::fs::symlink(&real, dir.join("loop")).unwrap();
        std::os::unix::fs::symlink(real.join("a.log"), dir.join("alias.log")).unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["alias.log", "a.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_symlink_inside_a_nested_directory_is_followed() {
        // 递归只对**目录** symlink 说不；文件 symlink 仍是正常候选。
        let dir = temp_dir("dir-nested-file-symlink");
        let nested = dir.join("host").join("2026");
        fs::create_dir_all(&nested).unwrap();
        let real = dir.join("real-target.log");
        fs::write(&real, "x\n").unwrap();
        std::os::unix::fs::symlink(&real, nested.join("alias.log")).unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["alias.log", "real-target.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_text_files_in_nested_directories_are_filtered() {
        // 递归出来的文件仍然要走发现阶段的过滤：`.gz` 不因为藏在子目录里就被收。
        let dir = temp_dir("dir-nested-non-text");
        let nested = dir.join("host").join("2026");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("app.log"), "x\n").unwrap();
        fs::write(nested.join("app.log.gz"), [0x1f, 0x8b, 0x08, 0x00]).unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["app.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_nested_directory_does_not_fail_the_scan() {
        use std::os::unix::fs::PermissionsExt;
        // root 无视目录权限，这条断言在 root 下没有意义（CI 的 runner 不是 root）。
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = temp_dir("dir-unreadable");
        let blocked = dir.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(blocked.join("secret.log"), "x\n").unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let open = dir.join("open");
        fs::create_dir_all(&open).unwrap();
        fs::write(open.join("app.log"), "ok\n").unwrap();

        // 一个读不了的子目录不能拖垮整个目标，其他子目录照常采。
        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .expect("unreadable subdir must not fail the scan");
        assert_eq!(names(&paths), vec!["app.log"]);

        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_scan_stops_at_the_entry_budget_and_reports_it() {
        let dir = temp_dir("dir-budget");
        for index in 0..5 {
            fs::write(dir.join(format!("{index}.log")), "x\n").unwrap();
        }
        let filters = no_filters();
        let gate = SelectionGate::new(&[], &[], &filters).unwrap();
        let mut out = BTreeSet::new();
        let mut stats = DirWalkStats::default();
        // 只给 2 个目录项的预算：必须停下来，并且报“确实被截断”。
        walk_dir(&dir, 0, 512, 2, &mut stats, &mut out, &gate)
            .await
            .unwrap();

        assert_eq!(stats.visited, 2);
        assert!(stats.budget_exhausted, "还有条目没访问：必须标成预算耗尽");
        assert_eq!(out.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_subdirectory_at_the_depth_cap_is_counted_as_pruned() {
        let dir = temp_dir("dir-depth-pruned");
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("x.log"), "x\n").unwrap();
        let filters = no_filters();
        let gate = SelectionGate::new(&[], &[], &filters).unwrap();
        let mut out = BTreeSet::new();
        let mut stats = DirWalkStats::default();
        // 从“已经处在第 8 层”的位置再下探：`sub` 必须被剪掉并计数。
        walk_dir(
            &dir,
            DEFAULT_MAX_DIR_DEPTH,
            512,
            512,
            &mut stats,
            &mut out,
            &gate,
        )
        .await
        .unwrap();

        assert_eq!(stats.depth_pruned, 1);
        assert_eq!(stats.first_depth_pruned.as_deref(), Some(sub.as_path()));
        assert!(out.is_empty(), "被剪掉的子树里的文件不能进集合");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn suffixes_narrow_a_directory_to_matching_file_names() {
        let dir = temp_dir("dir-suffixes");
        fs::write(dir.join("app.log"), "a\n").unwrap();
        fs::write(dir.join("app.txt"), "b\n").unwrap();
        fs::write(dir.join("dump.dat"), "c\n").unwrap();
        fs::write(dir.join("app.log.1"), "d\n").unwrap();

        // 空后缀表 = 全收（普通文件）。
        let all = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(
            names(&all),
            vec!["app.log", "app.log.1", "app.txt", "dump.dat"]
        );

        // 带前导点与不带的写法等价；`app.log.1` 不命中 `log`（必须是完整后缀）。
        let picked = resolve_selected_with_suffixes(
            &dir,
            &[],
            &[".log".to_string(), "txt".to_string()],
            &no_filters(),
            512,
        )
        .await
        .unwrap();
        assert_eq!(names(&picked), vec!["app.log", "app.txt"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn suffixes_also_narrow_a_glob_target() {
        let dir = temp_dir("glob-suffixes");
        fs::write(dir.join("a.log"), "a\n").unwrap();
        fs::write(dir.join("a.csv"), "b\n").unwrap();

        let paths = resolve_selected_with_suffixes(
            &dir.join("a.*"),
            &[],
            &["log".to_string()],
            &no_filters(),
            512,
        )
        .await
        .unwrap();
        assert_eq!(names(&paths), vec!["a.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_directory_target_never_collects_non_files() {
        // 目录里什么都有：FIFO / socket / 指向目录的 symlink / 断链 symlink。
        // 采集端只收**跟随 symlink 后的普通文件**，其余一律跳过（不是报错）。
        let dir = temp_dir("nf");
        fs::write(dir.join("app.log"), "a\n").unwrap();
        fs::create_dir_all(dir.join("subdir")).unwrap();
        std::os::unix::fs::symlink(dir.join("subdir"), dir.join("link-to-dir.log")).unwrap();
        std::os::unix::fs::symlink(dir.join("gone.log"), dir.join("broken.log")).unwrap();
        let fifo = dir.join("pipe.log");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: 只创建一个临时目录里的 FIFO，与任何并发无关。
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        // socket 也是普通目录项，但不是普通文件：`metadata.is_file()` 为 false。
        // Unix socket 路径上限很短（SUN_LEN ≈ 104）：临时目录名过长时建不出来，
        // 这一段就跳过（FIFO 已覆盖同一条 `is_file()` 判定）。
        let socket = dir.join("sock.log");
        let _listener = (socket.to_string_lossy().len() < 100)
            .then(|| std::os::unix::net::UnixListener::bind(&socket).expect("bind unix socket"));

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["app.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_explicit_file_target_ignores_the_suffix_filter() {
        // 显式单文件是“我就要这个文件”，与“在这个目录里挑”是两件事。
        let dir = temp_dir("explicit-suffix");
        let file = dir.join("app.conf");
        fs::write(&file, "a\n").unwrap();

        let paths =
            resolve_selected_with_suffixes(&file, &[], &["log".to_string()], &no_filters(), 512)
                .await
                .unwrap();
        assert_eq!(names(&paths), vec!["app.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn no_match_is_empty_not_an_error() {
        let dir = temp_dir("no-match");
        let paths = resolve_selected(&dir.join("*.log"), &[], &no_filters(), 512)
            .await
            .unwrap();
        assert!(paths.is_empty());
        let missing = dir.join("missing-dir").join("*.log");
        assert!(
            resolve_selected(&missing, &[], &no_filters(), 512)
                .await
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn honors_the_path_cap() {
        let dir = temp_dir("cap");
        for index in 0..5 {
            fs::write(dir.join(format!("{index}.log")), "x\n").unwrap();
        }
        let paths = resolve_selected(&dir.join("*.log"), &[], &no_filters(), 3)
            .await
            .unwrap();
        assert_eq!(paths.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn follows_symlinks_to_files() {
        let dir = temp_dir("symlink");
        let target = dir.join("real.log");
        fs::write(&target, "x\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link.log")).unwrap();

        let paths = resolve_selected(&dir.join("*.log"), &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["link.log", "real.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_recursive_globs() {
        let dir = temp_dir("recursive");
        let err = resolve_family_paths(&dir.join("**.log"), &[], &[], &no_filters(), 512)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("**"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_invalid_exclude_is_reported() {
        let dir = temp_dir("bad-exclude");
        fs::write(dir.join("a.log"), "a\n").unwrap();
        let err = resolve_family_paths(
            &dir.join("*.log"),
            &["[".to_string()],
            &[],
            &no_filters(),
            512,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = fs::remove_dir_all(&dir);
    }

    // ── W2：容器选源过滤器 ────────────────────────────────────────────

    #[test]
    fn parses_pod_and_namespace_out_of_a_container_log_name() {
        // pod 带 hash、container 带连字符 —— 只有 id 不含 `-`，所以从右切是对的。
        let path =
            Path::new("/var/log/containers/web-7d9f8c6b5-x2k4l_prod_nginx-sidecar-a1b2c3.log");
        let name = parse_container_log_name(path).expect("parse");
        assert_eq!(name.pod, "web-7d9f8c6b5-x2k4l");
        assert_eq!(name.namespace, "prod");
        // 第三段是容器名：`name_in` / `name_not_in` 用的就是它。
        assert_eq!(name.container, "nginx-sidecar");

        // 不像容器日志的一律解析不出来（不能靠猜）。
        assert!(parse_container_log_name(Path::new("/var/log/containers/README")).is_none());
        assert!(parse_container_log_name(Path::new("/var/log/containers/a.log")).is_none());
        assert!(parse_container_log_name(Path::new("/var/log/containers/a_b.log")).is_none());
    }

    #[tokio::test]
    async fn container_filters_select_by_namespace_and_skip_listed_pods() {
        let dir = temp_dir("filters");
        for name in [
            "web-1_prod_nginx-aaa.log",
            "api-1_prod_api-bbb.log",
            "jobs-1_batch_cron-ccc.log",
            "debug-1_prod_debug-ddd.log",
        ] {
            fs::write(dir.join(name), "x\n").unwrap();
        }

        let pattern = dir.join("*.log");
        let paths = resolve_selected(&pattern, &[], &filters(&["prod"], &["debug-1"]), 512)
            .await
            .unwrap();
        assert_eq!(
            names(&paths),
            vec!["api-1_prod_api-bbb.log", "web-1_prod_nginx-aaa.log"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_container_names_are_dropped_only_when_filters_are_present() {
        let dir = temp_dir("filters-noncontainer");
        fs::write(dir.join("web-1_prod_nginx-aaa.log"), "x\n").unwrap();
        fs::write(dir.join("stray.log"), "x\n").unwrap();

        let pattern = dir.join("*.log");
        // 没有过滤器：一个都不碰（W1 行为不变）。
        let all = resolve_selected(&pattern, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&all), vec!["stray.log", "web-1_prod_nginx-aaa.log"]);

        // 有过滤器：解析不出 pod/ns 的不当候选（选源根就是容器目录）。
        let filtered = resolve_selected(&pattern, &[], &filters(&["prod"], &[]), 512)
            .await
            .unwrap();
        assert_eq!(names(&filtered), vec!["web-1_prod_nginx-aaa.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn filters_compose_with_exclude_globs() {
        let dir = temp_dir("filters-exclude");
        for name in ["web-1_prod_nginx-aaa.log", "api-1_prod_api-bbb.log"] {
            fs::write(dir.join(name), "x\n").unwrap();
        }
        let pattern = dir.join("*.log");
        let excludes = vec![format!("{}/*api*.log", dir.display())];
        let paths = resolve_selected(&pattern, &excludes, &filters(&["prod"], &[]), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["web-1_prod_nginx-aaa.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn selection_happens_before_the_scan_cap() {
        // 目录里候选比上限多、且绝大部分会被过滤掉：上限必须只数**留下的**，
        // 否则会出现“先截断再过滤 → 留下的远少于上限（甚至为空）”，
        // 而 `max_files` 触顶又被当成正常状态，没人会发现少采了。
        let dir = temp_dir("cap-before-filter");
        for index in 0..40 {
            let name = format!("noise-{index:02}_batch_cron-{index:02}.log");
            fs::write(dir.join(&name), "x\n").unwrap();
        }
        let keep = "web-1_prod_nginx-aaa.log";
        fs::write(dir.join(keep), "x\n").unwrap();

        // 上限 = 1：只能是那条通过过滤的。
        let filtered = resolve_selected(&dir, &[], &filters(&["prod"], &[]), 1)
            .await
            .unwrap();
        assert_eq!(names(&filtered), vec![keep], "过滤要先于截断");

        // 排除项同理：它也不能吃掉扫描名额。
        let excludes = vec![format!("{}/*noise*", dir.display())];
        let excluded = resolve_selected(&dir, &excludes, &no_filters(), 1)
            .await
            .unwrap();
        assert_eq!(names(&excluded), vec![keep], "排除项也要先于截断");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn selection_accepts_two_namespaces_and_three_pods() {
        // 验收场景（2 ns × 3 pod）：按 ns 白名单 + pod 黑名单挑，不靠改 pattern。
        let dir = temp_dir("two-ns-three-pods");
        let fixtures = [
            "web-1_prod_nginx-a1.log",
            "api-1_prod_api-b1.log",
            "debug-1_prod_debug-c1.log",
            "web-2_kube-system_dns-d1.log",
            "api-2_kube-system_cni-e1.log",
            "job-1_batch_cron-f1.log",
        ];
        for name in fixtures {
            fs::write(dir.join(name), "x\n").unwrap();
        }
        let paths = resolve_selected(
            &dir,
            &[],
            &filters(&["prod", "kube-system"], &["debug-1"]),
            512,
        )
        .await
        .unwrap();
        assert_eq!(
            names(&paths),
            vec![
                "api-1_prod_api-b1.log",
                "api-2_kube-system_cni-e1.log",
                "web-1_prod_nginx-a1.log",
                "web-2_kube-system_dns-d1.log",
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn explicit_file_targets_are_also_subject_to_filters() {
        // 过滤器不区分“glob 还是显式路径”：显式文件如果名字不符容器约定，
        // 一律不当候选（否则一个 `/var/log/containers/app.log` 会静默采进去）。
        let dir = temp_dir("explicit-filter");
        let plain = dir.join("app.log");
        fs::write(&plain, "x\n").unwrap();
        let kept = dir.join("web-1_prod_nginx-a1.log");
        fs::write(&kept, "x\n").unwrap();

        assert!(
            resolve_selected(&plain, &[], &filters(&["prod"], &[]), 512)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            names(
                &resolve_selected(&kept, &[], &filters(&["prod"], &[]), 512)
                    .await
                    .unwrap()
            ),
            vec!["web-1_prod_nginx-a1.log"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn filters_are_exact_and_case_sensitive() {
        let dir = temp_dir("filters-exact");
        fs::write(dir.join("web-1_prod_nginx-a1.log"), "x\n").unwrap();
        let pattern = dir.join("*.log");

        // 大小写不同 = 不同名字（不折叠）：k8s 名字永远小写，折叠反而会把写错的值当能用。
        assert!(
            resolve_selected(&pattern, &[], &filters(&["PROD"], &[]), 512)
                .await
                .unwrap()
                .is_empty()
        );
        // 黑名单也是**整名**匹配，不是前缀/子串：`web` 不会误伤 `web-1`。
        assert_eq!(
            resolve_selected(&pattern, &[], &filters(&[], &["web"]), 512)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            resolve_selected(&pattern, &[], &filters(&[], &["web-1"]), 512)
                .await
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_name_parsing_covers_the_awkward_shapes() {
        // 大小写：kubelet 永远写小写 `.log`；`.LOG` 不当容器日志。
        assert!(parse_container_log_name(Path::new("/var/log/containers/a_b_c-d.LOG")).is_none());
        // 轮转件（`*.log.1` / `*.log-20261023`）不在选源约定里。
        assert!(parse_container_log_name(Path::new("/var/log/containers/a_b_c-d.log.1")).is_none());
        // 段数不够 / 有空段。
        assert!(parse_container_log_name(Path::new("/var/log/containers/a_b-c.log")).is_none());
        assert!(parse_container_log_name(Path::new("/var/log/containers/_b_c-d.log")).is_none());
        // 容器段为空同样是坏形状：`name_in` / `name_not_in` 靠的就是这一段。
        assert!(parse_container_log_name(Path::new("/var/log/containers/a_b_-d.log")).is_none());
        // 四段以上：第三段把剩下的吃掉（容器名里不可能有 `_`，真出现就是格式变了）。
        let odd = parse_container_log_name(Path::new("/var/log/containers/a_b_c_d-e.log"))
            .expect("still parses");
        assert_eq!(odd.pod, "a");
        assert_eq!(odd.namespace, "b");
        assert_eq!(odd.container, "c_d", "容器名段要完整吃掉剩余部分");
    }

    // ── M1.5：容器名过滤（k8s 文件名 / Docker config.v2.json）─────────────

    #[tokio::test]
    async fn container_name_filters_select_k8s_containers_by_the_third_segment() {
        let dir = temp_dir("name-k8s");
        for name in [
            "web-1_prod_nginx-aaa.log",
            "web-1_prod_sidecar-bbb.log",
            "api-1_prod_nginx-ccc.log",
        ] {
            fs::write(dir.join(name), "x\n").unwrap();
        }
        let pattern = dir.join("*.log");

        let selected = resolve_selected(&pattern, &[], &name_filters(&["nginx"], &[]), 512)
            .await
            .unwrap();
        assert_eq!(
            names(&selected),
            vec!["api-1_prod_nginx-ccc.log", "web-1_prod_nginx-aaa.log"]
        );

        let selected = resolve_selected(&pattern, &[], &name_filters(&[], &["sidecar"]), 512)
            .await
            .unwrap();
        assert_eq!(
            names(&selected),
            vec!["api-1_prod_nginx-ccc.log", "web-1_prod_nginx-aaa.log"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Docker 载体：名字只在 `config.v2.json` 里；读不到时包含式不命中、排除式保留。
    #[cfg(unix)]
    #[tokio::test]
    async fn container_name_filters_read_docker_identity_and_treat_unknown_asymmetric() {
        let root = temp_dir("name-docker");
        let id_known = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111";
        let id_unknown = "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222";
        for (id, config) in [(id_known, Some(r#"{"Name":"/mysql"}"#)), (id_unknown, None)] {
            let dir = root.join("containers").join(id);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("{id}-json.log")), "{}\n").unwrap();
            if let Some(config) = config {
                fs::write(dir.join("config.v2.json"), config).unwrap();
            }
        }
        let pattern = root.join("containers").join("*").join("*-json.log");

        let selected = resolve_selected(&pattern, &[], &name_filters(&["mysql"], &[]), 512)
            .await
            .unwrap();
        assert_eq!(selected.len(), 1, "取不到身份的不能被当成 mysql");
        assert!(selected[0].to_string_lossy().contains(id_known));

        let selected = resolve_selected(&pattern, &[], &name_filters(&[], &["mysql"]), 512)
            .await
            .unwrap();
        assert_eq!(selected.len(), 1, "排除式不能因读不到配置而丢日志");
        assert!(selected[0].to_string_lossy().contains(id_unknown));

        // 选择层的自观测：剔了多少、其中多少是“身份读不到”要能分开报。
        let selection =
            resolve_family_paths(&pattern, &[], &[], &name_filters(&["mysql"], &[]), 512)
                .await
                .expect("selection");
        assert_eq!(selection.filtered, 1, "身份未知的那个要被算作被剔");
        assert_eq!(selection.identity_unknown, 1);

        let selection =
            resolve_family_paths(&pattern, &[], &[], &name_filters(&[], &["mysql"]), 512)
                .await
                .expect("selection");
        assert_eq!(selection.filtered, 1, "mysql 被剔掉");
        assert_eq!(
            selection.identity_unknown, 1,
            "排除式保留了它，但仍然要计入“身份读不到”"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ── 重构后拆出的内聚单元（过滤器判定 / pattern 拆分 / 遍历原子）──────

    const K8S_LOG: &str = "/var/log/containers/web-1_prod_nginx-a1.log";

    /// 既不是 k8s 命名、也没有 `containers` 段：两条身份通道都读不到。
    const PLAIN_LOG: &str = "/tmp/wist-agentd-fixture/agent.log";

    fn verdict(filters: &ContainerFilters, path: &str) -> FilterVerdict {
        container_filters_verdict(filters, Path::new(path))
    }

    /// 判定矩阵：k8s / 非 k8s 命名 × 两道维度 × 空过滤器。
    #[test]
    fn verdict_matrix_separates_mismatch_from_unknown_identity() {
        // 空过滤器 = 全收，连“不是容器日志”的路径也收。
        assert_eq!(verdict(&no_filters(), K8S_LOG), FilterVerdict::Keep);
        assert_eq!(verdict(&no_filters(), PLAIN_LOG), FilterVerdict::Keep);

        // k8s 维度：namespace 白名单命中 / 不命中；pod 黑名单整名匹配（不是前缀）。
        let k8s_cases = [
            (filters(&["prod"], &[]), FilterVerdict::Keep),
            (filters(&["batch"], &[]), FilterVerdict::Drop),
            (filters(&[], &["web-1"]), FilterVerdict::Drop),
            (filters(&[], &["web"]), FilterVerdict::Keep),
        ];
        for (filters, expected) in k8s_cases {
            assert_eq!(verdict(&filters, K8S_LOG), expected);
        }

        // 名字维度：k8s 取文件名第三段。
        let name_cases = [
            (name_filters(&["nginx"], &[]), FilterVerdict::Keep),
            (name_filters(&[], &["nginx"]), FilterVerdict::Drop),
        ];
        for (filters, expected) in name_cases {
            assert_eq!(verdict(&filters, K8S_LOG), expected);
        }

        // 非 k8s 命名：k8s 维度当“不是候选”，名字维度退化成“身份未知”的两种降级。
        let unknown = [
            (filters(&["prod"], &[]), FilterVerdict::Drop),
            (
                name_filters(&["nginx"], &[]),
                FilterVerdict::DropIdentityUnknown,
            ),
            (
                name_filters(&[], &["nginx"]),
                FilterVerdict::KeepIdentityUnknown,
            ),
        ];
        for (filters, expected) in unknown {
            assert_eq!(verdict(&filters, PLAIN_LOG), expected);
        }
    }

    #[test]
    fn pattern_splitting_stops_at_the_first_wildcard_component() {
        // 元字符识别：`*` / `?` / `[` 才算 glob。
        assert!(has_glob("*.log") && has_glob("app?.log") && has_glob("[ab].log"));
        assert!(!has_glob("/var/log/app.log") && !has_glob("/var/log/app.log.1"));

        let (base, rest) = split_pattern("/var/log/containers/*/*-json.log");
        assert_eq!(base, PathBuf::from("/var/log/containers"));
        assert_eq!(rest, vec!["*".to_string(), "*-json.log".to_string()]);

        // 元字符出现在中间段时，前缀仍必须是绝对路径（不能被拼成相对路径）。
        let (base, rest) = split_pattern("/var/lib/docker/containers/[0-9a-f]*/*-json.log");
        assert_eq!(base, PathBuf::from("/var/lib/docker/containers"));
        assert_eq!(
            rest,
            vec!["[0-9a-f]*".to_string(), "*-json.log".to_string()]
        );

        // 没有元字符：整条都是固定前缀，剩余为空（调用方走显式路径分支）。
        let (base, rest) = split_pattern("/var/log/app.log");
        assert_eq!(base, PathBuf::from("/var/log/app.log"));
        assert!(rest.is_empty());

        // 重复 / 结尾的 `/` 不影响拆分。
        let (base, rest) = split_pattern("//var//log//*.log");
        if cfg!(windows) {
            // Windows 上 `//host/share` 是 UNC，不能折成单斜杠。
            assert_eq!(base, PathBuf::from(r"\\var\log"));
        } else {
            assert_eq!(base, PathBuf::from("/var/log"));
        }
        assert_eq!(rest, vec!["*.log".to_string()]);
    }

    #[test]
    fn windows_style_pattern_is_normalized_before_splitting() {
        // 配置里写 `D:\logs\app\*.log`：不归一化的话整条会变成一个"含通配符的组件"，
        // 前缀退化成根目录 → 扫不到任何文件（这条在 Windows 上是真实故障）。
        let (base, rest) = split_pattern(r"D:\logs\app\*.log");
        assert_eq!(base, PathBuf::from("D:/logs/app"));
        assert_eq!(rest, vec!["*.log".to_string()]);

        // 相对 pattern 仍以根为基准（历史行为，不能被这次归一化悄悄改掉）。
        let (base, rest) = split_pattern("logs/*.log");
        assert_eq!(base, PathBuf::from("/logs"));
        assert_eq!(rest, vec!["*.log".to_string()]);

        #[cfg(windows)]
        {
            let (base, rest) = split_pattern(r"\\fileserver\share\logs\*.log");
            assert_eq!(base, PathBuf::from(r"\\fileserver\share\logs"));
            assert_eq!(rest, vec!["*.log".to_string()]);

            let (base, rest) = split_pattern(r"\\?\C:\very\long\logs\*.log");
            assert_eq!(base, PathBuf::from(r"\\?\C:\very\long\logs"));
            assert_eq!(rest, vec!["*.log".to_string()]);

            let (base, rest) = split_pattern(r"\\?\UNC\fileserver\share\logs\*.log");
            assert_eq!(base, PathBuf::from(r"\\?\UNC\fileserver\share\logs"));
            assert_eq!(rest, vec!["*.log".to_string()]);

            // 驱动器根 glob：`C:` 是 drive-relative，必须还原成 `C:\` / `\\?\C:\`。
            let (base, rest) = split_pattern(r"C:\*.log");
            assert_eq!(base, PathBuf::from(r"C:\"));
            assert!(base.is_absolute(), "{base:?}");
            assert_eq!(rest, vec!["*.log".to_string()]);

            let (base, rest) = split_pattern(r"\\?\C:\*.log");
            assert_eq!(base, PathBuf::from(r"\\?\C:\"));
            assert_eq!(rest, vec!["*.log".to_string()]);

            assert_eq!(
                super::glob_base_dir(r"C:\logs\sub\*.log"),
                PathBuf::from(r"C:\logs\sub")
            );
            assert_eq!(
                super::glob_base_dir(r"\\?\C:\logs\*.log"),
                PathBuf::from(r"\\?\C:\logs")
            );

            // `\\?\` 的前缀 `?` 不是通配符：显式长文件路径不能进文件族分支。
            assert!(!has_glob(r"\\?\C:\very\long\logs\app.log"));
            assert!(has_glob(r"\\?\C:\very\long\logs\*.log"));
            assert!(has_glob(r"\\?\C:\very\long\logs\app?.log"));
        }
    }

    #[test]
    fn windows_file_target_validation_is_absolute_only() {
        for target in [
            r"C:\inetpub\logs\LogFiles\W3SVC1\*.log",
            r"C:/inetpub/logs/LogFiles/W3SVC1/*.log",
            r"D:\very\long\path\to\app.log",
            r"\\fileserver\share\logs\*.log",
            r"\\?\C:\very\long\logs\*.log",
            r"\\?\UNC\fileserver\share\logs\*.log",
            r"\\?\unc\fileserver\share\logs\*.log",
            r"C:\",
            r"\\server\share",
        ] {
            assert!(is_windows_file_target(target), "{target} 应该合法");
        }
        for target in [
            "",
            r"logs\*.log",
            r".\logs\*.log",
            r"C:logs\*.log",
            r"\\.\C:\logs\*.log",
            r"C:\logs\**\*.log",
            r"\\server\share\**\*.log",
            r"\\bad*server\share\*.log",
            r"\\server\bad*share\*.log",
            r"\\server",
            r"\\?\C:\logs\**\*.log",
            r"\\?\UNC\server\*.log",
            r"//./pipe/foo.log",
        ] {
            assert!(
                !is_windows_file_target(target),
                "{target} 不应该被判为可执行目标"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_targets_are_normalized_to_backslashes() {
        assert_eq!(
            normalize_windows_file_target(r"C:/logs/sub/*.log"),
            r"C:\logs\sub\*.log"
        );
        assert_eq!(
            normalize_windows_file_target("//?/C:/very/long/app.log"),
            r"\\?\C:\very\long\app.log"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn extended_length_windows_glob_resolves_case_insensitively() {
        let dir = temp_dir("win-extended");
        fs::write(dir.join("APP.LOG"), "line\n").unwrap();
        let absolute = dir.to_string_lossy().into_owned();
        let pattern = PathBuf::from(format!(r"\\?\{absolute}\*.log"));
        let paths = resolve_selected(&pattern, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["APP.LOG"], "{paths:?}");

        let explicit = PathBuf::from(format!(r"\\?\{absolute}\APP.LOG"));
        assert!(!has_glob(explicit.to_string_lossy().as_ref()));
        let paths = resolve_selected(&explicit, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["APP.LOG"], "{paths:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_log_name_splitting_rejects_bad_shapes() {
        let path = Path::new("/x").join("a_b_c-d1.log");
        assert_eq!(container_log_stem(&path), Some("a_b_c"));
        // 空 id / 缺 id 段 / 轮转件 / 大小写不同的后缀都不是容器日志。
        for name in ["a_b_c-.log", "a_b_c.log", "a_b_c-d.log.1", "a_b_c-d.LOG"] {
            let path = Path::new("/x").join(name);
            assert!(container_log_stem(&path).is_none(), "{name}");
        }

        assert_eq!(split_container_labels("a_b_c"), Some(("a", "b", "c")));
        // 第三段吃掉剩余部分：真出现多余 `_` 就是格式变了，不猜。
        assert_eq!(split_container_labels("a_b_c_d"), Some(("a", "b", "c_d")));
        for head in ["a_b", "_b_c", "a_b_"] {
            assert!(split_container_labels(head).is_none(), "{head}");
        }
    }

    #[test]
    fn component_globs_do_not_cross_separators_and_report_bad_patterns() {
        let matcher = compile_glob("*").expect("compile");
        assert!(matcher.is_match("a.log"));
        assert!(!matcher.is_match("nested/a.log"), "`*` 不跨目录");
        #[cfg(windows)]
        assert!(compile_glob("*.log").expect("compile").is_match("APP.LOG"));
        #[cfg(not(windows))]
        assert!(!compile_glob("*.log").expect("compile").is_match("APP.LOG"));

        let err = compile_glob("[").expect_err("invalid glob");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains('['), "{err}");
    }

    #[tokio::test]
    async fn opening_a_missing_directory_is_not_an_error() {
        let dir = temp_dir("open-dir");
        assert!(open_dir(&dir.join("missing")).await.expect("io").is_none());
        assert!(open_dir(&dir).await.expect("io").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_file_in_an_intermediate_component_is_not_descended_into() {
        let dir = temp_dir("intermediate-file");
        // 同名层里既有文件也有目录：文件不该被当成目录下探。
        fs::write(dir.join("aaa"), "x\n").unwrap();
        fs::create_dir_all(dir.join("bbb")).unwrap();
        fs::write(dir.join("bbb").join("b-json.log"), "x\n").unwrap();

        let paths = resolve_selected(&dir.join("*").join("*-json.log"), &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["b-json.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn broken_symlinks_are_skipped_not_fatal() {
        let dir = temp_dir("broken-link");
        fs::write(dir.join("real.log"), "x\n").unwrap();
        std::os::unix::fs::symlink(dir.join("missing.log"), dir.join("dangling.log")).unwrap();

        let paths = resolve_selected(&dir, &[], &no_filters(), 512)
            .await
            .unwrap();
        assert_eq!(names(&paths), vec!["real.log"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_path_cap_is_global_across_wildcard_levels() {
        let dir = temp_dir("cap-two-levels");
        for id in ["aaa", "bbb", "ccc"] {
            let sub = dir.join(id);
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join(format!("{id}-json.log")), "x\n").unwrap();
        }

        let paths = resolve_selected(&dir.join("*").join("*-json.log"), &[], &no_filters(), 2)
            .await
            .unwrap();
        assert_eq!(paths.len(), 2, "上限是整个 pattern 的，不是每层各算一份");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn exclude_drops_are_deselected_but_not_counted_as_filtered() {
        let dir = temp_dir("exclude-stats");
        for name in ["keep-1_prod_nginx-a.log", "skip-1_prod_nginx-b.log"] {
            fs::write(dir.join(name), "x\n").unwrap();
        }
        let excludes = vec![format!("{}/*skip-1*", dir.display())];

        let selection = resolve_family_paths(&dir, &excludes, &[], &filters(&["prod"], &[]), 512)
            .await
            .expect("selection");
        assert_eq!(names(&selection.selected), vec!["keep-1_prod_nginx-a.log"]);
        assert_eq!(
            selection.filtered, 0,
            "排除项只进 deselected，不计入结构化过滤器"
        );
        assert_eq!(selection.identity_unknown, 0);
        assert_eq!(
            selection.deselected.len(),
            1,
            "被剔的现存路径要能被“立刻停读”看见"
        );
        assert!(
            selection
                .deselected
                .iter()
                .any(|path| path.contains("skip-1"))
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
