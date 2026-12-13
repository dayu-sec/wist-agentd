//! Windows 私有目录 / 私有文件的 ACL 加固。
//!
//! ## 为什么需要
//!
//! `C:\ProgramData` 对 `BUILTIN\Users` 有**继承的** `ReadAndExecute`（实测）：
//!
//! ```text
//! BUILTIN\Users   ReadAndExecute,Synchronize   ContainerInherit, ObjectInherit
//! ```
//!
//! agentd 以 SYSTEM 把 mTLS 客户端**私钥**写在 `C:\ProgramData\wist-agentd\state`，
//! 默认会继承这条 ACE → 任何本地用户都能读走私钥，进而冒充这台机器接入网关。
//!
//! `wist_shared::fs::write_bytes_private_atomic` 在 unix 上会 `chmod 700`，在 Windows 上
//! 是**空实现**（没有对应"私有权限"概念）。所以加固必须在 agentd 这层显式做。
//!
//! ## 做法
//!
//! 给目录/文件写一个**受保护的 DACL**（`PROTECTED_DACL_SECURITY_INFORMATION`，断开继承），
//! 只留三个主体：
//!
//! | 主体 | 权限 | 为什么 |
//! |---|---|---|
//! | `SYSTEM`（S-1-5-18） | 完全控制 | 服务身份 |
//! | `Administrators`（S-1-5-32-544） | 完全控制 | 排障/取证 |
//! | `CREATOR OWNER`（S-1-3-0） | 完全控制 | 开发机/测试机以普通用户跑时仍可读写（生产由 SYSTEM 创建，owner=SYSTEM） |
//!
//! 关键点是**不再有 Users / Everyone / Authenticated Users**。

use std::io;
use std::path::Path;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};

/// `FILE_ALL_ACCESS`
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

const SIDS: [&str; 3] = [
    "S-1-5-18",     // SYSTEM
    "S-1-5-32-544", // Administrators
    "S-1-3-0",      // CREATOR OWNER
];

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 把路径的 ACL 收紧到 `SYSTEM` / `Administrators` / `CREATOR OWNER`（断开继承）。
///
/// `inherit` 为真时主体带 `(OI)(CI)`，子对象会继承同一套权限。
pub(crate) fn restrict(path: &Path, inherit: bool) -> io::Result<()> {
    let path_wide = wide(&path.to_string_lossy());
    let inheritance = if inherit {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        0
    };

    // 1) 把三个 SID 字符串转成 SID，并组装 EXPLICIT_ACCESS_W
    let mut sids = Vec::with_capacity(SIDS.len());
    let mut entries = Vec::with_capacity(SIDS.len());
    for sid_text in SIDS {
        let sid_wide = wide(sid_text);
        let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut sid) };
        if ok == 0 || sid.is_null() {
            return Err(io::Error::last_os_error());
        }
        sids.push(sid);
        entries.push(EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid as *mut u16,
            },
        });
    }

    // 2) 组 ACL
    let mut acl: *mut ACL = std::ptr::null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            std::ptr::null_mut(),
            &mut acl,
        )
    };
    if status != ERROR_SUCCESS as u32 {
        for sid in &sids {
            unsafe { LocalFree(*sid as HLOCAL) };
        }
        return Err(io::Error::from_raw_os_error(status as i32));
    }

    // 3) 落到对象上：**PROTECTED** 表示断开继承（否则父目录的 Users:RX 会继续生效）
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_ptr() as *mut u16,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null_mut(),
        )
    };

    // 4) 释放：ACL 与 SID 都是 LocalAlloc 出来的
    unsafe {
        LocalFree(acl as HLOCAL);
        for sid in &sids {
            LocalFree(*sid as HLOCAL);
        }
    }

    if status != ERROR_SUCCESS as u32 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// 目录：断开继承 + 子对象继承同一套权限。
pub(crate) fn restrict_dir(path: &Path) -> io::Result<()> {
    restrict(path, true)
}

/// 启动时加固：配置目录 + 状态目录，并把**已存在**的敏感文件也收紧一遍。
///
/// 为什么目录加固之后还要扫文件：目录的 DACL 只影响**新建**的子对象（继承）。
/// 老版本安装已经把 `client.key` 写出来了，它身上还留着当初继承的 `Users:RX`——
/// 不扫一遍就等于没修。
///
/// 返回值：处理过的文件数（测试与日志用）。
pub(crate) fn harden_private_dirs(config_dir: &Path, state_dir: &Path) -> io::Result<usize> {
    restrict_dir(config_dir)?;
    restrict_dir(state_dir)?;
    let mut hardened = 0usize;
    for path in sensitive_files(state_dir) {
        restrict_file(&path)?;
        hardened += 1;
    }
    Ok(hardened)
}

/// 状态目录里值得单独收紧的文件：私钥、证书、以及一切 `.pem`。
fn sensitive_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .filter(|path| {
            matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("key" | "pem" | "crt" | "p12" | "pfx")
            )
        })
        .collect()
}

/// 文件：只改自己（不再往下继承）。
pub(crate) fn restrict_file(path: &Path) -> io::Result<()> {
    restrict(path, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// 读回 DACL 里的 SID 字符串集合（走 `GetNamedSecurityInfoW` + `ConvertSidToStringSidW`）。
    ///
    /// 为什么不解析 `icacls` 文本：中文 Windows 上组名是本地化的，按名字断言必漂。
    fn dacl_sids(path: &Path) -> BTreeSet<String> {
        use windows_sys::Win32::Foundation::LocalFree as Free;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, GetNamedSecurityInfoW,
        };
        use windows_sys::Win32::Security::{
            ACL as Acl, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation,
        };

        let path_wide = wide(&path.to_string_lossy());
        let mut dacl: *mut Acl = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, ERROR_SUCCESS as u32, "GetNamedSecurityInfo 失败");
        assert!(!dacl.is_null(), "DACL 为空");

        let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetAclInformation(
                dacl,
                &mut info as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                2, // AclSizeInformation
            )
        };
        assert_eq!(ok, 1, "GetAclInformation 失败");

        let mut found = BTreeSet::new();
        for index in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                continue;
            }
            // ACE_HEADER 之后 4 字节是 ACCESS_MASK，再后面就是 SID
            let sid_ptr = unsafe { (ace as *const u8).add(8) as *mut core::ffi::c_void };
            let mut sid_text: *mut u16 = std::ptr::null_mut();
            if unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_text) } != 0 && !sid_text.is_null()
            {
                let mut len = 0usize;
                while unsafe { *sid_text.add(len) } != 0 {
                    len += 1;
                }
                let text =
                    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_text, len) });
                found.insert(text);
                unsafe { Free(sid_text as HLOCAL) };
            }
        }
        found
    }

    /// 加固后：只剩 SYSTEM / Administrators / CREATOR OWNER，
    /// **Users / Authenticated Users / Everyone 必须消失**。
    #[test]
    fn hardening_removes_wide_read_access() {
        let dir = std::env::temp_dir().join(format!("wist-acl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");

        let before = dacl_sids(&dir);
        restrict_dir(&dir).expect("restrict dir");
        let after = dacl_sids(&dir);

        let users = "S-1-5-32-545";
        let authenticated = "S-1-5-11";
        let everyone = "S-1-1-0";
        for sid in [users, authenticated, everyone] {
            assert!(
                !after.contains(sid),
                "加固后仍有 {sid}（加固前: {before:?} 加固后: {after:?}）"
            );
        }
        for sid in ["S-1-5-18", "S-1-5-32-544"] {
            assert!(after.contains(sid), "加固后缺少 {sid}: {after:?}");
        }

        // 子对象要继承同一套（否则新建的文件又带上父目录的 Users:RX）
        let child = dir.join("client.key");
        std::fs::write(&child, b"secret").expect("write child");
        let child_sids = dacl_sids(&child);
        assert!(
            !child_sids.contains(users),
            "子文件仍带 Users 读权限：{child_sids:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 目录加固只影响新建文件，所以**已存在**的 key 必须被单独收紧。
    #[test]
    fn existing_private_files_are_hardened_too() {
        let base = std::env::temp_dir().join(format!("wist-acl-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let config = base.join("conf");
        let state = base.join("state");
        std::fs::create_dir_all(&config).expect("conf");
        std::fs::create_dir_all(&state).expect("state");

        // 模拟"老版本已经写出来的私钥"：先普通写，再确认它带着 Users 读权限
        let key = state.join("client.key");
        std::fs::write(&key, b"-----BEGIN PRIVATE KEY-----").expect("write key");

        let hardened = harden_private_dirs(&config, &state).expect("harden");
        assert!(hardened >= 1, "至少要处理 client.key");

        for target in [&state, &key] {
            let sids = dacl_sids(target);
            assert!(
                !sids.contains("S-1-5-32-545"),
                "{} 仍对 Users 开放：{sids:?}",
                target.display()
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    /// 文件级加固：只改自己，不动父目录。    /// 文件级加固：只改自己，不动父目录。
    #[test]
    fn file_hardening_is_independent_from_parent() {
        let dir = std::env::temp_dir().join(format!("wist-acl-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let file = dir.join("agent.key");
        std::fs::write(&file, b"secret").expect("write file");

        restrict_file(&file).expect("restrict file");
        let sids = dacl_sids(&file);
        assert!(!sids.contains("S-1-5-32-545"), "{sids:?}");
        assert!(sids.contains("S-1-5-18"), "{sids:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
