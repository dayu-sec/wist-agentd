//! 账户调查（Windows）：**本地账户与管理员组**——"谁能登录这台机器、谁有管理员权"。
//!
//! 与 Linux 版回答同一类问题（`accounts`），换的是事实来源：
//!
//! | 事实 | 取法 | 权限 |
//! |---|---|---|
//! | 本地账户与标志 | `NetUserEnum(level 3, FILTER_NORMAL_ACCOUNT)` | 普通用户可读 |
//! | 管理员组成员 | 已知 SID `S-1-5-32-544` → `LookupAccountSidW` 拿本地化组名 → `NetLocalGroupGetMembers` | 普通用户可读 |
//!
//! 为什么用**已知 SID** 而不是写死 `"Administrators"`：内置组名随系统语言变
//! （德语/法语/中文各不相同），按名字查会在非英文机器上直接查空。
//!
//! 三条纪律（与 Linux 版一致）：
//! 1. 只读，不改账户、不解锁、不重置密码；
//! 2. 读不到 = `unknown` + 原因（不返回空集冒充"没有账户"）；
//! 3. 密码字段**绝不读**（`USER_INFO_3.usri3_password` 永远是空串，不碰）。

use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<Vec<Finding>, String> {
    let limit = request.top.max(1).min(200);
    Ok(vec![users_finding(limit), admins_finding(limit)])
}

/// 账户标志位（`USER_INFO_3.usri3_flags`）→ 稳定 token。
fn flag_tokens(flags: u32) -> Vec<&'static str> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD, UF_LOCKOUT, UF_PASSWD_NOTREQD,
    };
    let mut tokens = Vec::new();
    if flags & UF_ACCOUNTDISABLE != 0 {
        tokens.push("disabled");
    }
    if flags & UF_LOCKOUT != 0 {
        tokens.push("locked_out");
    }
    if flags & UF_PASSWD_NOTREQD != 0 {
        tokens.push("password_not_required");
    }
    if flags & UF_DONT_EXPIRE_PASSWD != 0 {
        tokens.push("password_never_expires");
    }
    tokens
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UserRow {
    name: String,
    flags: Vec<&'static str>,
    /// Unix 秒；0 = 从未登录
    last_logon: u32,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 把 `PWSTR`（可能为空）读成 `String`。
fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // 上限 4096：正常用户名远小于此；防止异常指针把进程读挂
    const MAX: usize = 4096;
    let mut len = 0usize;
    unsafe {
        while len < MAX && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// 本地账户（`NetUserEnum` level 3）。
fn local_users() -> Result<Vec<UserRow>, String> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        FILTER_NORMAL_ACCOUNT, MAX_PREFERRED_LENGTH, NERR_Success, NetApiBufferFree, NetUserEnum,
        USER_INFO_3,
    };

    let mut buffer: *mut u8 = std::ptr::null_mut();
    let mut read: u32 = 0;
    let mut total: u32 = 0;
    let mut resume: u32 = 0;
    let status = unsafe {
        NetUserEnum(
            std::ptr::null(),
            3,
            FILTER_NORMAL_ACCOUNT,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            &mut resume,
        )
    };
    if status != NERR_Success {
        if !buffer.is_null() {
            unsafe { NetApiBufferFree(buffer as *const core::ffi::c_void) };
        }
        return Err(format!("NetUserEnum 失败：status={status}"));
    }

    let mut users = Vec::new();
    if !buffer.is_null() && read > 0 {
        let entries =
            unsafe { std::slice::from_raw_parts(buffer as *const USER_INFO_3, read as usize) };
        for entry in entries {
            let name = pwstr_to_string(entry.usri3_name);
            if name.is_empty() {
                continue;
            }
            users.push(UserRow {
                name,
                flags: flag_tokens(entry.usri3_flags),
                last_logon: entry.usri3_last_logon,
            });
        }
    }
    if !buffer.is_null() {
        unsafe { NetApiBufferFree(buffer as *const core::ffi::c_void) };
    }
    Ok(users)
}

/// 管理员组成员（已知 SID → 本地化组名 → 成员）。
fn admin_members() -> Result<Vec<String>, String> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        LOCALGROUP_MEMBERS_INFO_3, MAX_PREFERRED_LENGTH, NERR_Success, NetApiBufferFree,
        NetLocalGroupGetMembers,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::LookupAccountSidW;

    // 1) 已知 SID → 本地化组名
    let sid_text = wide("S-1-5-32-544"); // BUILTIN\Administrators
    let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(sid_text.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return Err("ConvertStringSidToSidW(S-1-5-32-544) 失败".to_string());
    }

    let mut name_buf = [0u16; 256];
    let mut name_len = name_buf.len() as u32;
    let mut domain_buf = [0u16; 256];
    let mut domain_len = domain_buf.len() as u32;
    let mut sid_type: i32 = 0;
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_type,
        )
    };
    // cchName 是否含结尾 NUL 两种写法都见过：不猜长度，取缓冲后裁掉 NUL。
    // （少截一个字符会变成 "Administrator"，NetLocalGroupGetMembers 报 ERROR_NO_SUCH_ALIAS=1376）
    let group_name = if ok != 0 {
        let slice = &name_buf[..(name_len as usize).min(name_buf.len())];
        let end = slice
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..end])
    } else {
        unsafe { windows_sys::Win32::Foundation::LocalFree(sid as *mut core::ffi::c_void) };
        return Err("LookupAccountSidW 解析 Administrators 组名失败".to_string());
    };
    unsafe { windows_sys::Win32::Foundation::LocalFree(sid as *mut core::ffi::c_void) };

    // 2) 按本地化组名取成员
    let group_wide = wide(&group_name);
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let mut read: u32 = 0;
    let mut total: u32 = 0;
    let mut resume: usize = 0;
    let status = unsafe {
        NetLocalGroupGetMembers(
            std::ptr::null(),
            group_wide.as_ptr(),
            3,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            &mut resume,
        )
    };
    if status != NERR_Success {
        if !buffer.is_null() {
            unsafe { NetApiBufferFree(buffer as *const core::ffi::c_void) };
        }
        return Err(format!("NetLocalGroupGetMembers 失败：status={status}"));
    }

    let mut members = Vec::new();
    if !buffer.is_null() && read > 0 {
        let entries = unsafe {
            std::slice::from_raw_parts(buffer as *const LOCALGROUP_MEMBERS_INFO_3, read as usize)
        };
        for entry in entries {
            let name = pwstr_to_string(entry.lgrmi3_domainandname);
            if !name.is_empty() {
                members.push(name);
            }
        }
    }
    if !buffer.is_null() {
        unsafe { NetApiBufferFree(buffer as *const core::ffi::c_void) };
    }
    Ok(members)
}

/// `last_logon`（unix 秒；0 = 从未登录）→ 可读时间。
fn format_last_logon(last_logon: u32) -> String {
    if last_logon == 0 {
        return "从未登录".to_string();
    }
    time::OffsetDateTime::from_unix_timestamp(last_logon as i64)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| format!("epoch {last_logon}"))
}

/// 纯逻辑：本地账户 → 行（截断与隐藏计数在这里，可单测）。
fn rows_for_users(users: &[UserRow], limit: usize) -> (Vec<Row>, usize) {
    let rows: Vec<Row> = users
        .iter()
        .take(limit)
        .map(|user| {
            let flags = if user.flags.is_empty() {
                "-".to_string()
            } else {
                user.flags.join(",")
            };
            Row::new(
                user.name.clone(),
                flags,
                format!("最后登录 {}", format_last_logon(user.last_logon)),
            )
        })
        .collect();
    let hidden = users.len().saturating_sub(rows.len());
    (rows, hidden)
}

/// 纯逻辑：管理员组成员 → 行。
fn rows_for_admins(members: &[String], limit: usize) -> (Vec<Row>, usize) {
    let rows: Vec<Row> = members
        .iter()
        .take(limit)
        .map(|member| Row::new(member.clone(), "administrator", "本地管理员组成员"))
        .collect();
    let hidden = members.len().saturating_sub(rows.len());
    (rows, hidden)
}

fn users_finding(limit: usize) -> Finding {
    match local_users() {
        Ok(users) => {
            let total = users.len();
            let (rows, hidden) = rows_for_users(&users, limit);
            let mut finding = Finding::new(
                "accounts.local",
                Status::Ok,
                "本地账户",
                format!("共 {total} 个本地账户（最多列 {limit} 条）"),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit(
                "只含本机本地账户（NetUserEnum FILTER_NORMAL_ACCOUNT）；不含域账户与内置服务账户",
            );
            if hidden > 0 {
                finding = finding.limit(format!("另有 {hidden} 个账户未展示（用 `--top` 调大）"));
            }
            finding
        }
        Err(detail) => Finding::new(
            "accounts.local",
            Status::Unknown,
            "本地账户无法判定",
            detail,
        )
        .coverage(Coverage::new(0, 0, 0)),
    }
}

fn admins_finding(limit: usize) -> Finding {
    match admin_members() {
        Ok(members) => {
            let total = members.len();
            let (rows, hidden) = rows_for_admins(&members, limit);
            let mut finding = Finding::new(
                "accounts.admins",
                Status::Ok,
                "本地管理员组成员",
                format!("共 {total} 个成员"),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit(
                "组名按已知 SID S-1-5-32-544 解析（不写死 'Administrators'，系统语言不同）；
                   成员按 `DOMAIN\\name` 形式列出",
            );
            if hidden > 0 {
                finding = finding.limit(format!("另有 {hidden} 个成员未展示（用 `--top` 调大）"));
            }
            finding
        }
        Err(detail) => Finding::new(
            "accounts.admins",
            Status::Unknown,
            "管理员组成员无法判定",
            detail,
        )
        .coverage(Coverage::new(0, 0, 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_tokens_cover_the_usual_ones() {
        assert_eq!(
            flag_tokens(0x0002 | 0x0020),
            vec!["disabled", "password_not_required"]
        );
        assert!(flag_tokens(0x1_0000).contains(&"password_never_expires"));
        assert!(flag_tokens(0).is_empty());
    }

    /// 真机：能枚举本地账户与管理员组；读不到要给原因而不是空。
    #[test]
    fn live_account_enumeration_reports_or_explains() {
        match local_users() {
            Ok(users) => assert!(!users.is_empty(), "Windows 上至少有一个本地账户"),
            Err(err) => assert!(err.contains("NetUserEnum"), "{err}"),
        }
        match admin_members() {
            Ok(members) => assert!(!members.is_empty(), "Administrators 组至少有一个成员"),
            Err(err) => panic!("管理员组应能枚举：{err}"),
        }
    }
}

#[cfg(test)]
mod extra_tests {
    use super::*;

    fn user(name: &str, flags: Vec<&'static str>, last_logon: u32) -> UserRow {
        UserRow {
            name: name.to_string(),
            flags,
            last_logon,
        }
    }

    #[test]
    fn last_logon_zero_means_never_and_unix_formats_rfc3339() {
        assert_eq!(format_last_logon(0), "从未登录");
        assert_eq!(format_last_logon(1), "1970-01-01T00:00:01Z");
        let text = format_last_logon(1797292800);
        assert!(text.starts_with("2026-12-15T"), "{text}");
    }

    #[test]
    fn user_rows_join_flags_and_count_hidden() {
        let users = vec![
            user("a", vec!["disabled"], 0),
            user("b", vec!["locked_out", "password_never_expires"], 1),
            user("c", vec![], 0),
        ];
        let (rows, hidden) = rows_for_users(&users, 2);
        assert_eq!(rows.len(), 2);
        assert_eq!(hidden, 1, "第 3 个用户被隐藏");
        assert_eq!(rows[0].label, "a");
        assert_eq!(rows[0].value, "disabled");
        assert!(rows[0].note.contains("从未登录"), "{}", rows[0].note);
        assert_eq!(rows[1].value, "locked_out,password_never_expires");
        assert!(
            rows[1].note.contains("1970-01-01T00:00:01Z"),
            "{}",
            rows[1].note
        );
    }

    #[test]
    fn user_rows_no_flags_render_dash() {
        let (rows, hidden) = rows_for_users(&[user("c", vec![], 0)], 5);
        assert_eq!(hidden, 0);
        assert_eq!(rows[0].value, "-");
    }

    #[test]
    fn admin_rows_limit_and_hidden_count() {
        let members = vec!["D\\a".to_string(), "D\\b".to_string(), "D\\c".to_string()];
        let (rows, hidden) = rows_for_admins(&members, 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(hidden, 2);
        assert_eq!(rows[0].label, "D\\a");
        assert_eq!(rows[0].value, "administrator");
    }

    #[test]
    fn flag_tokens_all_four_in_stable_order() {
        let flags = 0x0002 | 0x0010 | 0x0020 | 0x1_0000;
        assert_eq!(
            flag_tokens(flags),
            vec![
                "disabled",
                "locked_out",
                "password_not_required",
                "password_never_expires"
            ]
        );
        // 未定义的位不产生 token
        assert!(flag_tokens(0x8000_0000).is_empty());
    }

    #[test]
    fn pwstr_to_string_handles_null_empty_and_bounded_input() {
        assert_eq!(pwstr_to_string(std::ptr::null()), "");
        let empty = [0u16; 1];
        assert_eq!(pwstr_to_string(empty.as_ptr()), "");
        let text: Vec<u16> = "alice".encode_utf16().chain(std::iter::once(0)).collect();
        assert_eq!(pwstr_to_string(text.as_ptr()), "alice");
        // 4096 上限：超长输入被截断，不会无限读
        let huge: Vec<u16> = "x".repeat(5000).encode_utf16().collect();
        assert_eq!(pwstr_to_string(huge.as_ptr()).chars().count(), 4096);
    }
}
