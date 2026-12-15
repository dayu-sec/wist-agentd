//! 暴露面（Windows）：**此刻有谁在等连接、防火墙在哪一层**。
//!
//! 与 Linux 版同一题（`exposure`，证据型、不做安全判定）：
//!
//! | 节 | 来源 |
//! |---|---|
//! | `exposure.listeners` | `discovery::endpoint::discover_service_endpoints()`（`GetExtendedTcpTable` / UDP 表，带 PID 与进程名；同一端口多进程会标 `shared_socket`） |
//! | `exposure.firewall` | 注册表 `...\SharedAccess\Parameters\FirewallPolicy\{Domain,Standard,Public}Profile` 的 `EnableFirewall` |
//!
//! 边界（写进 limits，不假装覆盖）：
//! - 快照一次；生命周期短于一次枚举的连接看不到；
//! - 只看本机；容器/嵌套命名空间不在本报告；
//! - **SMB 共享未做**（`NetShareEnum` 不在当前 windows-sys 特性里），要补是独立切片。

use crate::discovery::endpoint::ObservedServiceEndpoint;
use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};

const MAX_LISTED: usize = 200;

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<Vec<Finding>, String> {
    let limit = request.top.max(1).min(MAX_LISTED);
    Ok(vec![listeners_finding(limit), firewall_finding()])
}

fn listeners_finding(limit: usize) -> Finding {
    match crate::discovery::endpoint::discover_service_endpoints() {
        Ok(endpoints) => listeners_finding_from(endpoints, limit),
        Err(err) => Finding::new(
            "exposure.listeners",
            Status::Unknown,
            "无法读取监听端点",
            format!("endpoint discovery: {err}"),
        )
        .coverage(Coverage::new(0, 0, 0))
        .limit("Windows 上用 GetExtendedTcpTable/UDP 表；读不到时不会当作\"没有监听\""),
    }
}

/// 纯逻辑：把端点列表渲染成 finding（排序、截断、shared_socket 统计都在这里，可单测）。
fn listeners_finding_from(mut endpoints: Vec<ObservedServiceEndpoint>, limit: usize) -> Finding {
    let total = endpoints.len();
    let shared = endpoints
        .iter()
        .filter(|endpoint| endpoint.binding_confidence.as_deref() == Some("shared_socket"))
        .count();
    endpoints.sort_by(|left, right| {
        (
            left.protocol.as_str(),
            left.local_ip.as_str(),
            left.local_port,
        )
            .cmp(&(
                right.protocol.as_str(),
                right.local_ip.as_str(),
                right.local_port,
            ))
    });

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
            Row::new(address, endpoint.protocol.clone(), note)
        })
        .collect();
    let hidden = total.saturating_sub(rows.len());

    let mut finding = Finding::new(
        "exposure.listeners",
        Status::Ok,
        if total == 0 {
            "没有监听端点".to_string()
        } else {
            "监听端口已列出".to_string()
        },
        format!("共 {total} 个监听端点（最多列 {limit} 条）"),
    )
    .rows(rows)
    .coverage(Coverage::new(total, 0, 0))
    .limit("这是一次快照：生命周期短于一次枚举的连接不会出现在报告里")
    .limit("只覆盖本机；容器或嵌套命名空间里的监听端口不在本报告里")
    .limit("SMB 共享未采集（NetShareEnum 未在 windows-sys 特性里）");
    if shared > 0 {
        finding = finding.limit(format!(
            "有 {shared} 个端点被多个进程共享（shared_socket），归属不能只取第一个"
        ));
    }
    if hidden > 0 {
        finding = finding.limit(format!("另有 {hidden} 个监听端点未展示（用 `--top` 调大）"));
    }
    finding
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
            Some(0) => rows.push(Row::new(label, "disabled", "EnableFirewall = 0")),
            Some(_) => rows.push(Row::new(label, "enabled", "EnableFirewall = 1")),
            None => {
                unreadable += 1;
                rows.push(Row::new(label, "unknown", "读不到 EnableFirewall"));
            }
        }
    }
    let all_unreadable = unreadable == PROFILES.len();
    Finding::new(
        "exposure.firewall",
        if all_unreadable {
            Status::Unknown
        } else {
            Status::Ok
        },
        "防火墙配置",
        if all_unreadable {
            "三个配置文件的 EnableFirewall 都读不到".to_string()
        } else {
            format!(
                "已读 {} / {} 个配置",
                PROFILES.len() - unreadable,
                PROFILES.len()
            )
        },
    )
    .rows(rows)
    .coverage(Coverage::new(PROFILES.len(), 0, 0))
    .limit("只读注册表的三份配置文件开关；不含规则明细、入站/出站策略与第三方防火墙")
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
        let finding = listeners_finding_from(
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
        // 排序键 protocol → ip → port：tcp 135 在 tcp 445 之前
        assert_eq!(finding.rows[0].label, "0.0.0.0:135");
        assert_eq!(finding.rows[1].label, "0.0.0.0:445");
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
        let finding = listeners_finding_from(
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
        let finding = listeners_finding_from(Vec::new(), 10);
        assert_eq!(finding.status, Status::Ok);
        assert!(finding.rows.is_empty());
        assert_eq!(finding.coverage.checked, 0);
    }

    #[test]
    fn firewall_all_enabled_is_ok_with_three_rows() {
        let finding = firewall_finding_with(|_, _| Some(1));
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows.len(), 3);
        assert!(finding.rows.iter().all(|row| row.value == "enabled"));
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

    /// 真机：监听端点与防火墙各给出一节；出错也必须是带原因的结论。
    #[test]
    fn live_exposure_findings_are_present() {
        let request = InvestigateRequest {
            topic: "exposure".to_string(),
            top: 10,
            ..InvestigateRequest::default()
        };
        let findings = investigate(&request, None).expect("exposure");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "exposure.listeners");
        assert_eq!(findings[1].id, "exposure.firewall");
        // 监听：读得到时即使 0 条也是 Ok（"查过了、没有"）；读不到才是 Unknown
        if findings[0].status == Status::Unknown {
            assert!(findings[0].detail.contains("endpoint") || findings[0].detail.contains("监听"));
        } else {
            assert_eq!(findings[0].status, Status::Ok);
            assert!(findings[0].rows.len() <= 10);
        }
        assert_eq!(findings[1].rows.len(), 3);
    }
}
