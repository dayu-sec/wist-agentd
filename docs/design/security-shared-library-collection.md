# 安全相关共享库采集（Linux）

> 状态：**决策记录 + 已实现**（2026-12-22）。
> 实现：`src/discovery/library.rs`、`src/discovery/package.rs`（Linux 分支）、
> `src/discovery/package_index.rs`（与 `governed.rs` 共用的包索引）。
> 平台能力总览：[`platform-collection-capabilities.md`](./platform-collection-capabilities.md) §2.1。

## 1. 要解决的问题

Agent 采集资产时缺了一类组件：**涉及安全的动态库**（OpenSSL 的 `libssl.so.*` /
`libcrypto.so.*`、GnuTLS、libssh、zlib、libxml2…）。

- 共享库是 CVE 高发区（`openssl` 单包就有数百条 advisory），且经常被业务自带一份
  （官方镜像 / tarball / 私有路径），包管理器归属查不到（见
  `wist-software-kb/docs/spike-2026-11.md` 的 F1 / F8）。
- 原设计决策（`wist-design/doc/design/foundation/software-asset-scope.md` §1.1）把共享库
  标为「不覆盖」的已知盲区；本次按白名单收口，2026-12-22 修订该行。
- 现有 `package` 探针在 Linux 上整体 `unobserved`；`governed_software[]` 只覆盖可执行文件，
  没有 `.so` 条目。

## 2. 决策

| # | 决策 | 理由 |
|---|---|---|
| D1 | **白名单采集**，且只收档 1 + 档 2（见 §3）；glibc 一族本期不收 | 全量 `.so` 噪声大；白名单可控、可审计 |
| D2 | **双来源取并集**：`ldconfig -p`（已安装）+ `/proc/<pid>/maps`（运行中加载） | `ldconfig` 只看链接器缓存，捞不到私有路径副本；`/proc` 能补，并给出「谁在加载」证据 |
| D3 | 白名单放**知识库** `security-libraries.toml`（`security_libraries_version`），随三张模式表经 `POST /api/v1/agent/knowledge-tables:poll` 下发（已迁移）；agentd 代码只保留兜底内置最小集 | 白名单是策展结论，改名单不应发 root 守护进程；与 `server-software.toml` 同一姿态，旧网关/空载回落到内置值 |
| D4 | **复用 `package` 发现面**，resource `kind = "library"` | `DISCOVERY_ASPECTS` 是跨仓闭集；项目既有「软件与补丁不新开面，复用 `package`」约定，不触发契约/知识库/网关/jumo 联动 |

### 考虑过的替代方案

- **新开 `library` 发现面**：要给 `DISCOVERY_ASPECTS`（11 → 12）、`aspect-policies.toml`、
  网关校验、jumo 模型、atlas 表/页面同时改，跨 5+ 仓；首版不做。将来若需要独立授权/策略周期，
  再按 `service` 那次（7 → 8）的先例升级。
- **只靠 `ldconfig -p`**：漏掉不在链接器缓存里的私有副本（业务自带 `libssl.so.3`）；
  因此加 `/proc/<pid>/maps`。
- **白名单放知识库**（首版未做，2026-12-29 已迁）：需策略表 schema 扩展与网关下发链路；
  现新增 `security-libraries.toml` + 统一端点 `/api/v1/agent/knowledge-tables:poll`（与另两张模式表一次下发）。

### 实现约束（来自闭集与兼容性）

- 不新开发现面：`package` 探针名不变（守卫测试要求探针名 ⊂ `DISCOVERY_ASPECTS`）。
- 只在 Linux 启用；macOS / Windows 继续显式 `unobserved`（不是空集）。

## 3. 白名单

白名单数据在 `wist-knowledge/security-libraries.toml`，由网关校验后经
`POST /api/v1/agent/knowledge-tables:poll` 下发，agentd `control::pattern_table`
落盘到 `state/security_libraries.json`；未下发 / 旧网关 / 拉取失败时用代码内置最小集
（与迁移前硬编码列表一致）。

匹配键是库族前缀（`library_stem` 截到 `.so` 之前，如 `libssl.so.3` → `libssl`）。
边界规则：前缀后只能是结束、`-` 或 `_`；**不**把数字当通配（否则 `libz` 会吃掉图证明器
`libz3.so`）。带数字后缀的真实名字显式写进白名单（`libpng16` / `libpng12` / `libpcre2-8` /
`libssl3` / `libssh2` 等）。`libssl` 命中 `libssl.so.3` 但不命中 `libssl3.so`（后者由显式的
`libssl3` 归类为 crypto，实为 NSS）；`libz` 不命中 `libzstd` / `libz3`，`libc` 不命中 `libcurl`。

### 档 1｜明确的安全核心库

| 类别 | 库族 |
|---|---|
| crypto（TLS/密码学） | `libssl`、`libcrypto`、`libssl3`（NSS）、`libgnutls`、`libgcrypt`、`libmbedtls`、`libmbedcrypto`、`libmbedx509`、`libwolfssl`、`libnss3`、`libnssutil3`、`libsmime3`、`libnspr4`、`libnettle`、`libhogweed`、`libgmp`、`libsodium`、`libp11-kit`、`libtasn1`、`libgpg-error`、`libcryptopp`、`libbotan`、`libtomcrypt` |
| ssh | `libssh`、`libssh2` |
| network（TLS 客户端） | `libcurl`、`libnghttp2`、`libnghttp3` |

### 档 2｜常见 CVE 入口库

| 类别 | 库族 |
|---|---|
| compression | `libz`、`libbz2`、`liblzma`、`libzstd`、`liblz4`、`libbrotlienc`、`libbrotlidec`、`libbrotlicommon`、`libsnappy` |
| xml | `libxml2`、`libxslt`、`libexpat` |
| auth | `libkrb5`、`libk5crypto`、`libgssapi_krb5`、`libldap`、`liblber`、`libsasl2`、`libpam`、`libpolkit-gobject-1`、`libcap`、`libaudit`、`libselinux`、`libseccomp` |
| image | `libpng`、`libpng16`、`libpng12`、`libjpeg`、`libturbojpeg`、`libtiff`、`libwebp`、`libfreetype` |
| database | `libsqlite3` |
| regex | `libpcre`、`libpcre2-8`、`libpcre2-16`、`libpcre2-32`、`libpcre2-posix` |

### 明确不收

- **glibc 一族**（`libc`、`libpthread`、`libdl`、`librt`、`libutil`、`libresolv`）：
  版本与发行版强绑定、每个进程都加载，首版不混入。
- 白名单外的库不采（系统 GUI 库、语言运行时私有库、`libstdc++` / `libgcc_s` 等）。

## 4. 采集流程

```text
ldconfig -p ──parse──▶ (soname, path) ──classify(active 白名单)──┐
                                                            ├─▶ 按 realpath 合并（loaded_by 并入）
/proc/<pid>/maps ─parse paths──▶ (path, process comm) ───────┘
        │
        ▼
  元数据（ELF 架构 / size / realpath）+ 包归属（dpkg/rpm）
        │
        ▼
  版本：package ──▶ embedded_banner（仅 OpenSSL 家族）──▶ unknown
        │
        ▼
  ProbeOutput（resources kind=library + summary；失败进 unobserved）
```

### 4.1 两个来源

- **`ldconfig -p`**（已安装）：逐行解析 `\t<soname> (<arch>) => <path>`；只保留路径在磁盘上
  且是普通文件的条目（坏链接 / 已卸载残留丢弃）。
- **`/proc/<pid>/maps`**（运行中加载）：遍历数字 PID，读 `maps` 与 `comm`；解析每行前 5 个
  字段后的 pathname（pathname 可含空格）；**跳过 ` (deleted)` 映射**（文件不在磁盘上，
  避免同路径重建新文件时误归属）；按白名单匹配 basename。
  - 已在 `ldconfig` 结果里的按 realpath 合并，把进程名并入 `library.loaded_by`；
  - 不在 `ldconfig` 里的私有路径副本新建条目（soname 取 basename）。
  - 进程已退出（`NotFound`）跳过；`PermissionDenied` 等计入不可读数量。

### 4.2 采集成本与上限

- 刷新间隔沿用 `package` 的 1800s。
- 条目明细上限 **256**；超过截断并标 `library.truncated = true`，摘要 `count` / `digest`
  仍覆盖全集（与 Windows `package` 探针同一口径）。
- `library.loaded_by` 每条最多列 **8** 个进程名（完整数量看
  `library.loaded_process_count`）。

## 5. 数据模型

在 `DiscoverySnapshot.resources` 里，`kind = "library"`、`source = "package"`。

### 5.1 明细资源

| attribute | 说明 |
|---|---|
| `library.name` | soname（ldconfig 名，如 `libssl.so.3`；仅 maps 命中时为 basename） |
| `library.path` | 发现路径（ldconfig 路径或 maps 路径） |
| `library.real_path` | realpath（与 `path` 不同时才写） |
| `library.category` | 白名单类别：`crypto` / `ssh` / `network` / `compression` / `xml` / `auth` / `image` / `database` / `regex` |
| `library.arch` | ELF 头解析（`x86_64` / `aarch64` / `i386` / `arm` / `ppc` / `ppc64` / `s390x` / `riscv32` / `riscv64` / `loongarch64`；认不出不写） |
| `library.size_bytes` | 文件大小 |
| `library.package_name` | 包归属名（如 `libssl3`），取不到不写 |
| `library.version` | 版本（见 §6），取不到不写 |
| `library.version_source` | `package` / `embedded_banner` / `unknown` |
| `library.loaded` | `true` / `false` / `unknown`：是否看到被进程加载。`proc_maps_status` 不为 `ok`（视图不完整）且未命中时为 `unknown`，不写成 `false` |
| `library.loaded_process_count` | 加载它的进程名去重数量（仅 loaded 时写） |
| `library.loaded_by` | 最多 8 个进程名，逗号分隔，按字典序（仅 loaded 时写） |

### 5.2 摘要资源

资源 id 采用 `<host_id>:library:<realpath sha256 前 12 位>`：按文件身份稳定，列表增删或
同一个文件经 `ldconfig` / `/proc/maps` 得到不同 soname 命名时，id 都不会漂移。

`resource_id = <host_id>:library:summary`，attributes：

- `library.kind = "summary"`、`library.name = "library-summary"`、
  `library.summary_kind = "digest"`
- `library.count`、`library.digest`（`sha256:`，稳定且与顺序无关，含 real_path /
  package_name / version / loaded 布尔；不用 soname，避免双源命名抖动）、
  `library.truncated`、`library.listing_cap = 256`
- `library.ldconfig_status`：`ok` / `missing_tool` / `run_failed`
- `library.proc_maps_status`：`ok` / `partial` / `unavailable`
- `library.package_index_status`：`ok` / `missing_tool` / `unsupported` / `not_run`

## 6. 版本口径与「unknown ≠ empty」

1. **包归属**：共享 `discovery::package_index`（`resolve_with_status("library", paths)`）。
   - `dpkg`：读 `/var/lib/dpkg/status` 得 package→version，再 `dpkg-query -S <paths...>` 批量
     反查 path→package；输出可能带多架构限定符（`libssl3t64:amd64: /usr/lib/...`），解析时
     剥掉 `:arch` 再查版本；
   - `rpm`：没有批量路径查询，逐路径 `rpm -qf --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}'`；
   - 命中写 `library.package_name` + `library.version`，`version_source = "package"`。
2. **OpenSSL 家族兜底**：无包归属时，对 `libssl` / `libcrypto` 读文件前 8 MiB 找
   `OpenSSL <version>` 横幅（跳过 `OpenSSL Project` 这类非版本串），命中写
   `version_source = "embedded_banner"`。
3. **其余**：`version_source = "unknown"`，不写 `library.version`，**不拿 soname 主版本冒充版本**。
4. 包管理器版本是发行版完整版本（如 `3.0.13-0ubuntu3`），用于漏洞区间比较时按生态；
   这是「已安装」口径。运行中实际加载版本的区分要靠 `library.loaded` + 后续 `version_running`
   （当前 `/proc/maps` 只证明加载路径，不解析映射内存里的 ELF 版本字符串）。

## 7. 失败与未知语义（`unobserved`）

| 情形 | 表现 |
|---|---|
| `ldconfig` 找不到（PATH / `/sbin` / `/usr/sbin` 都没有） | `unobserved`：`subject = "library"`，`location = "ldconfig -p"`；不产摘要 |
| `ldconfig -p` 执行失败 | 同上，`subject = "library"`，`detail` 说明执行失败 |
| `/proc/<pid>/maps` 部分不可读（非 root / 进程退出） | `proc_maps_status = partial`，`unobserved`：`subject = "library.proc_maps"` |
| `/proc` 整体不可读 | `proc_maps_status = unavailable`，`unobserved`：`subject = "library.proc_maps"` |
| `dpkg` / `rpm` 都没有 | `package_index_status = missing_tool`，条目保留但 `version_source = unknown`；`unobserved`：`subject = "library.package_index"` |
| 两个来源都没成 | 资源与摘要都不产，只报 `unobserved`（避免 `count=0` 被读成「没有共享库」） |

## 8. 平台与范围边界

- **仅 Linux**。macOS / Windows 继续走原有 `package` 行为（Windows 的包清单不含 DLL 白名单；
  macOS 仍 `unobserved`）。
- **不是全量包清单**：Linux `package` 面的 `kind = library` 只报白名单共享库；已装软件清单（dpkg/rpm）另在 `kind = package` 里按 `server-software.toml` 过滤上报（见 `platform-collection-capabilities.md` §2.2），同样不是全量。
- **容器**：`/proc/<pid>/maps` 是采集进程所在 PID 命名空间的视角；容器内进程的库路径按容器
  命名空间读取（未做容器内文件系统映射）。
- **非 root**：`/proc` 只能看到自己的进程 → `proc_maps_status = partial`；
  `ldconfig -p` 可正常枚举已安装库。
- **静态安装的私有副本**：既不在 ldconfig 缓存、又从未被加载的私有 `.so` 看不到（限制，不是空集）。

## 9. 后续演进

1. ~~白名单迁 `wist-knowledge`~~（2026-12-29 已做：`security-libraries.toml` + `:poll` 下发）。
2. 若下游要进 atlas 软件资产表 / 漏洞命中 / 页面：评估按 `service` 先例新开 `library` 面，
   或在 atlas 适配器里消费 `kind = "library"`。
3. macOS `.dylib`（系统库在 dyld shared cache 中无独立文件，需另找数据源）与 Windows DLL
   白名单。
4. glibc 一族是否纳入（涉及发行版回移植版本比较）。
5. 运行中版本解析（`version_running`）与进程→库显式关系（当前只有 `loaded_by` 名字）。

## 10. 验证

- 单测（`cargo test --lib discovery::library`）：白名单族边界/全表无遮挡、glibc 不收、
  `ldconfig -p` 解析（重复/尾部空白/垃圾行）、`/proc/maps` 解析（含路径含空格、跳过
  `(deleted)`、无 pathname 行）、ELF 架构（含大端）、OpenSSL 横幅扫描、digest 稳定性、
  realpath 合并、资源 id 稳定性、loaded 三态（`true`/`false`/`unknown`）、loaded_by 截断、
  恰好上限不截断、无命中零摘要、targets 对应、unobserved 透传与包索引缺失。
- Linux 探针测试：`discovery::package::tests::linux_reports_security_libraries_or_an_explicit_unobserved`。
- **Linux 实机验证（2026-12-22，Ubuntu 24.04.4 / kernel 6.8，`root@10.11.0.14`）**：
  命中 53 条（`ldconfig_status=ok` / `proc_maps_status=ok` / `package_index_status=ok`），
  53 条版本全部由 `dpkg` 解析成功（如 `libssl.so.3` → `libssl3t64 3.0.13-0ubuntu3.15`），
  探针单次刷新耗时约 **480ms**；全量 `cargo test --lib` 在 Linux 上 **2701 passed / 0 failed**。
- 文档同步：`docs/design/platform-collection-capabilities.md` §2.1/§8、
  `wist-design/doc/design/foundation/software-asset-scope.md` §1.1、
  `wist-design/doc/design/center/models/software-normalization-and-vuln-enrichment.md` §8.3。
- 包索引单测（`discovery::package_index`）：空输入与相对路径不误报 `missing_tool`。

## 11. 代码与文档索引

| 内容 | 位置 |
|---|---|
| 白名单、采集、渲染、单测 | `src/discovery/library.rs` |
| `package` 探针平台分派（Linux 分支） | `src/discovery/package.rs` |
| 包版本索引（共享） | `src/discovery/package_index.rs`（由 `governed.rs` 与 `library.rs` 共用） |
| 模块注册 | `src/discovery/mod.rs` |
| 平台能力总览 | [`platform-collection-capabilities.md`](./platform-collection-capabilities.md) |
| 软件资产范围决策 | `wist-design/doc/design/foundation/software-asset-scope.md` |
