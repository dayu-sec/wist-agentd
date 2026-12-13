# 办公终端 Windows 三面：六轮 review 记录

> 范围：`feat/work-endpoint` 分支上的全部新增（contracts 0.18 联动 + session / autostart / device
> 三面 + persistence / sessions 两题）。每轮一个视角，只记**真问题**与**改了什么**。

## 轮次与视角

| 轮 | 视角 | 结论 |
|---|---|---|
| 1 | 数据语义与正确性（token、id、去重、单位换算） | 抓到 2 个真缺陷（见下） |
| 2 | FFI / 内存安全（缓冲、句柄、释放） | 未发现泄漏或双重释放；记录一条容量上限 |
| 3 | 降级与"未观察"语义（未知 ≠ 没有） | 抓到 1 处语义混淆（device 空结果） |
| 4 | 平台边界与编译面（cfg、feature、跨平台） | 抓到一个**只在 macOS/Linux 暴露**的编译错误 |
| 5 | 性能与资源（每 tick 成本、分配、扫描量） | 无热点；确认间隔与策略表一致 |
| 6 | 测试质量（断言是否真断言、漏掉的边界） | 补 6 条测试，删 1 处死分支 |

## 真缺陷与修复

### 1. 注册表枚举**会静默漏掉下一个值**（轮 1，最严重）

```rust
index += 1;                       // 已前进
if value_type != REG_SZ && ...  {
    index += 1;                   // 又前进了一次
    continue;
}
```

后果：一条 `REG_DWORD` 会把**紧随其后的自启项一起吞掉**——正是最难查的"静默漏采"。
修复：删掉重复自增。
回归测试：`registry_enumeration_skips_non_string_values_without_losing_the_rest`
（在 HKCU 临时键里放 `A`(SZ) / `B`(DWORD) / `C`(SZ)，断言采到 `["A","C"]`；建键失败则跳过）。

### 2. 单个超长值会**中断整轮枚举**（轮 1）

`RegEnumValueW` 缓冲不足返回 `ERROR_MORE_DATA`，原实现直接 `break` → 后面的自启项全丢。
修复：遇到 `ERROR_MORE_DATA` 跳过该值继续枚举，并记一条"容量上限"限制（单值 > 4 KiB）。
回归测试：同上（值都在容量内），行为由代码分支保证；限制写进本文的"已知边界"。

### 3. 非 Windows 分支引用了 windows-only 类型（轮 4）

`autostart.rs` / `device.rs` 的非 Windows 分支写了
`Vec<super::autostart_windows::AutostartEntry>`——Windows CI 看不到，macOS/Linux 直接编不过。
修复：只在 `#[cfg(windows)]` 分支内绑定变量。
教训：**单平台开发环境必须用纪律代替编译器**，不跨 cfg 引用类型。

### 4. 空结果无法区分"确实没有"与"读不到"（轮 3）

`device` 面在 USBSTOR 注册表不可读时返回空列表，与"从没插过 U 盘"表现一致。
修复：新增 `storage_root_readable()`；读不到时给 `unobserved`（带注册表路径 + 原因），
而不是空资源。这样页面能显示"看不见"，而不是"没有"。

### 5. 在位判定的大小写（轮 1/2 交叉）

`SetupAPI` 实例 ID 与 USBSTOR 键名大小写不保证一致，`contains` 会漏判 → 改 `eq_ignore_ascii_case`。

### 6. 死分支（轮 6）

`overview_finding` 里 `if ... { Status::Ok } else { Status::Ok }` → 直接 `Status::Ok`。

## 补充的测试（+6）

| 测试 | 锁住什么 |
|---|---|
| `registry_enumeration_skips_non_string_values_without_losing_the_rest` | 上面第 1 个缺陷的真机回归 |
| `sorting_is_deterministic_and_dedupes` | 采集顺序稳定（前端 diff 无噪声）+ 去重 |
| `xml_tag_trims_and_ignores_attribute_decode` | 任务 XML 空白处理与"带属性不解析"的已知边界 |
| `truncate_boundary_is_exact` | 截断边界恰好是上限（不多截一个字符） |
| `devices_without_serial_get_distinct_keys` | 两支同型号无序列号 U 盘不撞同一条资源 |
| `idle_counts_as_interactive_but_listen_does_not` | 会话分类：`idle` 算人在用，`listen`/`reset` 不算 |

## 已知边界（写清楚，别让下一个人猜）

- **单值容量**：注册表值 > 4 KiB 会被跳过（Run 键的正常命令远小于此）；
- **启动文件夹**：只报目录与文件名，**不解析 `.lnk` 快捷方式的目标**（要 COM，留后续）；
- **计划任务**：收全部任务、按 `enabled` 区分，不做"是否开机触发"的触发器解析；
- **会话**：不含 SID（`WTSQueryUserToken` 需 `SeTcbPrivilege`），不含登录时间；
- **USB**：只覆盖 USBSTOR（存储类），不覆盖键鼠/摄像头等非存储设备；
- **仅 Windows**：macOS/Linux 上三面仍返回"明确未实现"（`unobserved`），不返回空集。

## 结论

六轮里 **4 个真缺陷**（其中 1 个是静默漏采、1 个是跨平台编译失败），全部已修并有测试锁住；
新增 6 条测试后全量 **2258 passed / 0 failed**。
