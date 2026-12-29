//! 暴露面（Windows）：**此刻有谁在等连接、防火墙在哪一层**。
//!
//! 与 Linux 版同一题（`exposure`，证据型、不做安全判定）：
//!
//! | 节 | 来源 |
//! |---|---|
//! | `exposure.listeners` | `discovery::endpoint::discover_service_endpoints()`（`GetExtendedTcpTable` / UDP 表，带 PID 与进程名；同一端口多进程会标 `shared_socket`） |
//! | `exposure.firewall` | 注册表 `...\SharedAccess\Parameters\FirewallPolicy\{Domain,Standard,Public}Profile` 的 `EnableFirewall` |
//! | `exposure.smb_shares` | `NetShareEnum`（level 2，只读；列出共享名、路径、类型/权限与使用数） |
//!
//! 边界（写进 limits，不假装覆盖）：
//! - 快照一次；生命周期短于一次枚举的连接看不到；
//! - 只看本机；容器/嵌套命名空间不在本报告；
//! - SMB 共享只列本机共享配置；不读取共享中的文件内容；

use std::net::Ipv4Addr;

use crate::discovery::endpoint::ObservedServiceEndpoint;
use crate::doctor::Status;
use crate::exposure_extended_fact::ExposureScanOutcome;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};
use crate::sys_sockets;
use wist_contracts::extended_fact::ExposureListenerFact;

const MAX_LISTED: usize = 200;

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<ExposureScanOutcome, String> {
    let limit = request.top.max(1).min(MAX_LISTED);
    let (listeners_finding, listeners) = listeners_finding(limit);
    Ok(ExposureScanOutcome {
        findings: vec![
            listeners_finding,
            firewall_finding(),
            smb_shares_finding(limit),
        ],
        listeners,
    })
}

fn listeners_finding(limit: usize) -> (Finding, Vec<ExposureListenerFact>) {
    match crate::discovery::endpoint::discover_service_endpoints() {
        Ok(endpoints) => listeners_finding_from(endpoints, limit),
        Err(err) => (
            Finding::new(
                "exposure.listeners",
                Status::Unknown,
                "无法读取监听端点",
                format!("endpoint discovery: {err}"),
            )
            .title_en("Unable to read listening endpoints")
            .detail_en(format!("endpoint discovery: {err}"))
            .coverage(Coverage::new(0, 0, 0))
            .limit_en(
                "Windows 上用 GetExtendedTcpTable/UDP 表；读不到时不会当作\"没有监听\"",
                "Uses GetExtendedTcpTable/UDP tables on Windows; unreadable is never reported as \"no listeners\"",
            ),
            Vec::new(),
        ),
    }
}

/// 纯逻辑：把端点列表渲染成 finding（排序、截断、shared_socket 统计都在这里，可单测）。
fn listeners_finding_from(
    mut endpoints: Vec<ObservedServiceEndpoint>,
    limit: usize,
) -> (Finding, Vec<ExposureListenerFact>) {
    let total = endpoints.len();
    let shared = endpoints
        .iter()
        .filter(|endpoint| endpoint.binding_confidence.as_deref() == Some("shared_socket"))
        .count();
    endpoints.sort_by_key(|endpoint| {
        (
            sys_sockets::scope_rank(&endpoint.local_ip),
            endpoint.local_port,
            endpoint.protocol.clone(),
            endpoint.local_ip.clone(),
        )
    });

    // 扩展事实的监听条目从**完整**集合算（不受 `limit` 展示截断影响）。
    let listener_facts: Vec<ExposureListenerFact> = endpoints
        .iter()
        .map(|endpoint| {
            let process_names = endpoint
                .process_name
                .as_deref()
                .map(|name| {
                    name.rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(name)
                        .trim()
                        .to_string()
                })
                .filter(|name| !name.is_empty())
                .into_iter()
                .collect();
            ExposureListenerFact {
                proto: endpoint.protocol.clone(),
                address: endpoint.local_ip.clone(),
                port: endpoint.local_port,
                bind_scope: sys_sockets::bind_scope(&endpoint.local_ip).to_string(),
                uid: None,
                pids: endpoint.pid.into_iter().collect(),
                process_names,
            }
        })
        .collect();

    let rows: Vec<Row> = endpoints
        .iter()
        .take(limit)
        .map(|endpoint| {
            let address = format!("{}:{}", endpoint.local_ip, endpoint.local_port);
            let mut note = format!("{} {}", endpoint.protocol, address);
            if let Some(name) = &endpoint.process_name {
                note.push_str(&format!(" pid={} {}", endpoint.pid.unwrap_or(0), name));
            } else if let Some(pid) = endpoint.pid {
                note.push_str(&format!(" pid={pid}"));
            }
            if let Some(confidence) = &endpoint.binding_confidence {
                note.push_str(&format!(" owner={confidence}"));
            }
            if let Some(count) = endpoint.owner_count {
                note.push_str(&format!(" owners={count}"));
            }
            Row::new(address, endpoint.protocol.clone(), note.clone()).note_en(note)
        })
        .collect();
    let hidden = total.saturating_sub(rows.len());
    // 发现到的可测端口：从**完整**监听集合算（不受 `limit` 展示截断影响）。
    let discovered_ports: Vec<u16> = {
        let mut ports: Vec<u16> = Vec::new();
        for endpoint in &endpoints {
            if !endpoint.protocol.eq_ignore_ascii_case("tcp") {
                continue;
            }
            let Ok(ip) = endpoint.local_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if ip.is_loopback() || endpoint.local_port == 0 || ports.contains(&endpoint.local_port)
            {
                continue;
            }
            ports.push(endpoint.local_port);
        }
        ports
    };

    let title = if total == 0 {
        "没有监听端点"
    } else {
        "监听端口已列出"
    };
    let title_en = if total == 0 {
        "No listening endpoints"
    } else {
        "Listening ports listed"
    };
    let detail = format!("共 {total} 个监听端点（最多列 {limit} 条）");
    let detail_en = format!("{total} listening endpoints (up to {limit} shown)");
    let mut finding = Finding::new(
        "exposure.listeners",
        Status::Ok,
        title,
        detail,
    )
    .title_en(title_en)
    .detail_en(detail_en)
    .rows(rows)
    .with_discovered_ports(discovered_ports)
    .coverage(Coverage::new(total, 0, 0))
    .limit_en(
        "这是一次快照：生命周期短于一次枚举的连接不会出现在报告里",
        "This is a snapshot: connections shorter than one enumeration may not appear",
    )
    .limit_en(
        "只覆盖本机；容器或嵌套命名空间里的监听端口不在本报告里",
        "Covers only this host; listeners inside containers or nested namespaces are not included",
    )
    .limit_en(
        "SMB 共享见 exposure.smb_shares 节",
        "See the exposure.smb_shares section for SMB shares",
    );
    if shared > 0 {
        finding = finding.limit_en(
            format!(
                "有 {shared} 个端点被多个进程共享（shared_socket），归属不能只取第一个"
            ),
            format!(
                "{shared} endpoints are shared by multiple processes (shared_socket); attribution cannot use only the first owner"
            ),
        );
    }
    if hidden > 0 {
        finding = finding.limit_en(
            format!("另有 {hidden} 个监听端点未展示（用 `--top` 调大）"),
            format!("{hidden} more listening endpoints not shown (increase --top)"),
        );
    }
    (finding, listener_facts)
}

/// 一条本机 SMB 共享（`SHARE_INFO_2` 的只读投影；不保留口令字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SmbShare {
    name: String,
    path: Option<String>,
    remark: String,
    kind: &'static str,
    special: bool,
    current_uses: u32,
    max_uses: Option<u32>,
}

fn share_kind(share_type: u32) -> &'static str {
    match share_type & 0xff {
        0 => "disk",
        1 => "print",
        3 => "ipc",
        _ => "other",
    }
}

fn smb_shares_finding(limit: usize) -> Finding {
    match enumerate_smb_shares() {
        Ok(shares) => {
            let total = shares.len();
            let rows: Vec<Row> = shares
                .iter()
                .take(limit)
                .map(|share| {
                    let path = share.path.as_deref().unwrap_or("-");
                    let mut note = format!(
                        "path={path} type={} current_uses={} max_uses={}",
                        share.kind,
                        share.current_uses,
                        share
                            .max_uses
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "unlimited".to_string())
                    );
                    if share.special {
                        note.push_str(" special=true");
                    }
                    if !share.remark.is_empty() {
                        note.push_str(&format!(" remark={}", truncate_chars(&share.remark, 120)));
                    }
                    Row::new(share.name.clone(), share.kind, note.clone()).note_en(note)
                })
                .collect();
            let hidden = total.saturating_sub(rows.len());
            let title = if total == 0 {
                "没有配置 SMB 共享"
            } else {
                "SMB 共享已列出"
            };
            let title_en = if total == 0 {
                "No SMB shares configured"
            } else {
                "SMB shares listed"
            };
            let mut finding = Finding::new(
                "exposure.smb_shares",
                Status::Ok,
                title,
                format!("共 {total} 个本机 SMB 共享（最多列 {limit} 条）"),
            )
            .title_en(title_en)
            .detail_en(format!(
                "{total} local SMB shares (up to {limit} shown)"
            ))
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit_en(
                "通过 NetShareEnum(level=2) 只读枚举本机共享；不读取共享目录中的文件内容",
                "Reads local shares with NetShareEnum(level=2); never reads shared file contents",
            )
            .limit_en(
                "Windows 不支持 share-level security，shi2_permissions 不表示有效读写权限；实际访问由共享权限与 NTFS ACL 决定（本检查未采集）",
                "Windows has no share-level security; shi2_permissions is not an effective permission check. Actual access is determined by share permissions and NTFS ACLs (not collected here)",
            )
            .limit_en(
                "拒绝访问通常表示当前账户无权枚举 SMB 共享（不是“没有共享”）",
                "Access denied usually means the current account cannot enumerate shares, not that no shares exist",
            );
            if hidden > 0 {
                finding = finding.limit_en(
                    format!("另有 {hidden} 个共享未展示（用 `--top` 调大）"),
                    format!("{hidden} more shares not shown (increase --top)"),
                );
            }
            finding
        }
        Err(err) => Finding::new(
            "exposure.smb_shares",
            Status::Unknown,
            "无法枚举 SMB 共享（不等于没有共享）",
            format!("NetShareEnum 失败：{err}"),
        )
        .title_en("Unable to enumerate SMB shares (not the same as no shares)")
        .detail_en(format!("NetShareEnum failed: {err}"))
        .coverage(Coverage::new(0, 0, 0))
        .limit_en(
            "需要本机权限；可改用管理员/PowerShell `Get-SmbShare` 交叉核对",
            "Requires local privileges; cross-check with an administrator/PowerShell Get-SmbShare",
        ),
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        value.chars().take(max).collect::<String>() + "…"
    }
}

fn enumerate_smb_shares() -> std::io::Result<Vec<SmbShare>> {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
    use windows_sys::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_2};

    let mut resume: u32 = 0;
    let mut shares = Vec::new();
    loop {
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let mut read: u32 = 0;
        let mut total: u32 = 0;
        // SAFETY: `NetShareEnum` 成功/ERROR_MORE_DATA 时分配 buffer，并填入 read 条
        // SHARE_INFO_2；我们只读取到 read 条，最后统一 NetApiBufferFree。
        let status = unsafe {
            NetShareEnum(
                std::ptr::null(),
                2,
                &mut buffer,
                u32::MAX, // MAX_PREFERRED_LENGTH
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
            if !buffer.is_null() {
                // SAFETY: buffer 由 NetShareEnum 的 NetApiBufferAllocate 分配。
                unsafe { NetApiBufferFree(buffer.cast::<c_void>()) };
            }
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        if !buffer.is_null() {
            // SAFETY: SHARE_INFO_2 指针数组由 API 填充；read 是有效条目数。
            let entries =
                unsafe { std::slice::from_raw_parts(buffer.cast::<SHARE_INFO_2>(), read as usize) };
            for entry in entries {
                let name = unsafe { pwstr_to_string(entry.shi2_netname) };
                if name.is_empty() {
                    continue;
                }
                // 只读指针里的展示字段；口令字段 shi2_passwd 永不读取/记录。
                let path = unsafe { pwstr_to_string(entry.shi2_path) };
                let remark = unsafe { pwstr_to_string(entry.shi2_remark) };
                let share_type = entry.shi2_type;
                shares.push(SmbShare {
                    name,
                    path: (!path.is_empty()).then_some(path),
                    remark: remark.trim().to_string(),
                    kind: share_kind(share_type),
                    special: (share_type & 0x8000_0000) != 0,
                    current_uses: entry.shi2_current_uses,
                    max_uses: (entry.shi2_max_uses != u32::MAX).then_some(entry.shi2_max_uses),
                });
            }
            // SAFETY: buffer 由 NetShareEnum 分配。
            unsafe { NetApiBufferFree(buffer.cast::<c_void>()) };
        }
        if status == ERROR_SUCCESS {
            break;
        }
    }
    shares.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    Ok(shares)
}

/// SAFETY: pointer 要么为空，要么指向 API 保证的 NUL 结尾 UTF-16 字符串。
unsafe fn pwstr_to_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *pointer.add(len) != 0 && len < 32_768 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(pointer, len))
}

fn firewall_finding() -> Finding {
    firewall_finding_with(|subkey, value| read_dword(subkey, value))
}

/// 纯逻辑：三个配置文件的 `EnableFirewall`。读取函数注入（可单测）。
fn firewall_finding_with(read: impl Fn(&str, &str) -> Option<u32>) -> Finding {
    const PROFILES: [(&str, &str); 3] = [
        ("domain", "DomainProfile"),
        ("private", "StandardProfile"),
        ("public", "PublicProfile"),
    ];
    const ROOT: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

    let mut rows = Vec::new();
    let mut unreadable = 0usize;
    for (label, subkey) in PROFILES {
        match read(&format!(r"{ROOT}\{subkey}"), "EnableFirewall") {
            Some(0) => rows.push(
                Row::new(label, "disabled", "EnableFirewall = 0").note_en("EnableFirewall = 0"),
            ),
            Some(_) => rows.push(
                Row::new(label, "enabled", "EnableFirewall = 1").note_en("EnableFirewall = 1"),
            ),
            None => {
                unreadable += 1;
                rows.push(
                    Row::new(label, "unknown", "读不到 EnableFirewall")
                        .note_en("Unable to read EnableFirewall"),
                );
            }
        }
    }
    let all_unreadable = unreadable == PROFILES.len();
    let detail = if all_unreadable {
        "三个配置文件的 EnableFirewall 都读不到".to_string()
    } else {
        format!(
            "已读 {} / {} 个配置",
            PROFILES.len() - unreadable,
            PROFILES.len()
        )
    };
    let detail_en = if all_unreadable {
        "None of the three profiles' EnableFirewall values could be read".to_string()
    } else {
        format!(
            "Read {} / {} profiles",
            PROFILES.len() - unreadable,
            PROFILES.len()
        )
    };
    Finding::new(
        "exposure.firewall",
        if all_unreadable {
            Status::Unknown
        } else {
            Status::Ok
        },
        "防火墙配置",
        detail,
    )
    .title_en("Firewall configuration")
    .detail_en(detail_en)
    .rows(rows)
    .coverage(Coverage::new(PROFILES.len(), 0, 0))
    .limit_en(
        "只读注册表的三份配置文件开关；不含规则明细、入站/出站策略与第三方防火墙",
        "Reads only the three profile switches from the registry; no rules, inbound/outbound policy, or third-party firewall is included",
    )
}

/// 读 HKLM 下的 DWORD 值；读不到返回 `None`。
fn read_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut value as *mut u32 as *mut core::ffi::c_void,
            &mut size,
        )
    };
    // 只有真读到 4 字节 DWORD 才算成功（size 被改说明值类型/长度不对）
    if status == 0 && size == std::mem::size_of::<u32>() as u32 {
        Some(value)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(
        proto: &str,
        ip: &str,
        port: u16,
        pid: Option<u32>,
        shared: bool,
    ) -> ObservedServiceEndpoint {
        ObservedServiceEndpoint {
            protocol: proto.to_string(),
            local_ip: ip.to_string(),
            local_port: port,
            socket_inode: "0".to_string(),
            pid,
            process_identity: None,
            process_name: pid.map(|_| "svchost.exe".to_string()),
            cgroup_path: None,
            container_id: None,
            owner_count: Some(if shared { 2 } else { 1 }),
            binding_confidence: Some(
                if shared {
                    "shared_socket"
                } else {
                    "single_owner"
                }
                .to_string(),
            ),
        }
    }

    #[test]
    fn listeners_are_sorted_and_limited() {
        let (finding, _) = listeners_finding_from(
            vec![
                endpoint("tcp", "0.0.0.0", 445, Some(4), false),
                endpoint("tcp", "0.0.0.0", 135, Some(2092), false),
                endpoint("udp", "127.0.0.1", 53, Some(100), true),
            ],
            2,
        );
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows.len(), 2);
        assert_eq!(finding.coverage.checked, 3);
        // 排序键与 Linux 对齐：bind scope → port → protocol → address
        assert_eq!(finding.rows[0].label, "0.0.0.0:135");
        assert_eq!(finding.rows[1].label, "0.0.0.0:445");
        assert_eq!(finding.title_en.as_deref(), Some("Listening ports listed"));
        assert!(
            finding
                .detail_en
                .as_deref()
                .is_some_and(|detail| detail.contains("3 listening endpoints")),
            "{:?}",
            finding.detail_en
        );
        assert!(
            finding.rows.iter().all(|row| row.note_en.is_some()),
            "Windows exposure rows should carry English notes"
        );
        // 截断要有说明
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("另有 1 个")),
            "{:?}",
            finding.limits
        );
    }

    #[test]
    fn shared_socket_is_called_out() {
        let (finding, _) = listeners_finding_from(
            vec![
                endpoint("tcp", "0.0.0.0", 80, Some(1), true),
                endpoint("tcp", "0.0.0.0", 443, Some(2), false),
            ],
            10,
        );
        assert!(
            finding
                .limits
                .iter()
                .any(|text| text.contains("shared_socket")),
            "{:?}",
            finding.limits
        );
        let note = &finding.rows[0].note;
        assert!(note.contains("pid=1"), "{note}");
    }

    /// 读得到但没有监听：Ok（查过了、没有），不是 Unknown。
    #[test]
    fn empty_listeners_is_ok_not_unknown() {
        let (finding, _) = listeners_finding_from(Vec::new(), 10);
        assert_eq!(finding.status, Status::Ok);
        assert!(finding.rows.is_empty());
        assert_eq!(finding.coverage.checked, 0);
        assert_eq!(finding.title_en.as_deref(), Some("No listening endpoints"));
    }

    #[test]
    fn firewall_all_enabled_is_ok_with_three_rows() {
        let finding = firewall_finding_with(|_, _| Some(1));
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows.len(), 3);
        assert!(finding.rows.iter().all(|row| row.value == "enabled"));
        assert_eq!(finding.title_en.as_deref(), Some("Firewall configuration"));
        assert!(
            finding
                .detail_en
                .as_deref()
                .is_some_and(|detail| detail.contains("Read 3 / 3 profiles")),
            "{:?}",
            finding.detail_en
        );
    }

    #[test]
    fn firewall_disabled_profile_is_reported_as_disabled() {
        let finding = firewall_finding_with(|subkey, _| {
            if subkey.ends_with("PublicProfile") {
                Some(0)
            } else {
                Some(1)
            }
        });
        assert_eq!(finding.status, Status::Ok);
        assert!(
            finding
                .rows
                .iter()
                .any(|row| row.label == "public" && row.value == "disabled")
        );
    }

    #[test]
    fn firewall_all_unreadable_is_unknown() {
        let finding = firewall_finding_with(|_, _| None);
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.rows.iter().all(|row| row.value == "unknown"));
    }

    #[test]
    fn firewall_partial_unreadable_is_ok_with_unknown_row() {
        let finding = firewall_finding_with(|subkey, _| {
            if subkey.ends_with("DomainProfile") {
                None
            } else {
                Some(1)
            }
        });
        assert_eq!(finding.status, Status::Ok);
        assert!(
            finding
                .rows
                .iter()
                .any(|row| row.label == "domain" && row.value == "unknown")
        );
        assert!(finding.detail.contains("2 / 3"), "{}", finding.detail);
    }

    /// 真机：能读到一个已知存在的 DWORD（`CurrentVersion\UBR`），并验证错误键返回 None。
    #[test]
    fn read_dword_reads_ubr_and_missing_key_is_none() {
        let ubr = read_dword(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR");
        assert!(
            ubr.is_some_and(|value| value > 0),
            "UBR 应存在且 > 0：{ubr:?}"
        );
        assert_eq!(
            read_dword(r"SOFTWARE\NoSuchKey\ForTest", "EnableFirewall"),
            None
        );
    }

    #[test]
    fn share_types_are_mapped_to_stable_tokens() {
        assert_eq!(share_kind(0), "disk");
        assert_eq!(share_kind(1), "print");
        assert_eq!(share_kind(3), "ipc");
        assert_eq!(share_kind(0x8000_0000), "disk");
        assert_eq!(share_kind(55), "other");
    }

    /// 真机：监听端点与防火墙各给出一节；出错也必须是带原因的结论。
    #[test]
    fn live_exposure_findings_are_present() {
        let request = InvestigateRequest {
            topic: "exposure".to_string(),
            top: 10,
            ..InvestigateRequest::default()
        };
        let outcome = investigate(&request, None).expect("exposure");
        let findings = outcome.findings;
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].id, "exposure.listeners");
        assert_eq!(findings[1].id, "exposure.firewall");
        assert_eq!(findings[2].id, "exposure.smb_shares");
        // 监听：读得到时即使 0 条也是 Ok（"查过了、没有"）；读不到才是 Unknown
        if findings[0].status == Status::Unknown {
            assert!(findings[0].detail.contains("endpoint") || findings[0].detail.contains("监听"));
        } else {
            assert_eq!(findings[0].status, Status::Ok);
            assert!(findings[0].rows.len() <= 10);
        }
        assert_eq!(findings[1].rows.len(), 3);
        if findings[2].status == Status::Unknown {
            assert!(
                findings[2].detail.contains("NetShareEnum") || findings[2].detail.contains("权限")
            );
        } else {
            assert_eq!(findings[2].status, Status::Ok);
            assert!(findings[2].rows.len() <= 10);
        }
    }
}
