//! Windows 可移动存储采集（`device` 面的实现）。
//!
//! 只看 **USB 存储设备的历史痕迹**：谁被插过、序列号多少、最后一次出现大概是什么时候。
//! 这是数据外带取证的第一现场，也是"这台机器见过哪些 U 盘"的唯一可靠来源——
//! 设备拔掉之后痕迹仍留在注册表里，正是取证需要的性质。
//!
//! 取数位置：`HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR\<类>\<序列号>`。
//! - 类键形如 `Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00` → 解析出厂商/型号；
//! - 子键是序列号（没有序列号的设备是 `&0`，按"无序列号"处理）；
//! - 键的 `LastWriteTime` 当"最后一次出现"的近似（精度到分钟足够）。
//!
//! **不做的事**：不读卷内容、不读文件、不判断里面是什么。
//! **暂不做**：`SetupAPI` 的"当前是否插着"（需要枚举设备接口，留给下一切片）——
//! 所以这里的语义是"曾经出现过"，属性里不写"当前在位"，避免误导。

use std::io;
use std::path::Path;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_PRESENT, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegQueryInfoKeyW,
};

/// 一条可移动存储记录（平台无关中间形态，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceEntry {
    /// 稳定 token：目前只有 `usb_storage`。
    pub kind: &'static str,
    /// 类键原文（`Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00`）。
    pub name: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    /// 序列号；`&0` 表示该设备没有序号，按 `None` 处理。
    pub serial: Option<String>,
    /// 注册表里的友好名（可能为空）。
    pub friendly_name: Option<String>,
    /// 键的 LastWriteTime（RFC3339），近似"最后一次出现"。
    pub last_write_at: Option<String>,
    /// 当前是否还插着：`Some(true/false)` 来自 SetupAPI 的**在位**枚举；
    /// `None` = 枚举失败（拿不到设备集合），**不猜**。
    pub present: Option<bool>,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 枚举 USB 存储设备历史。
pub(crate) fn collect() -> Vec<DeviceEntry> {
    const USBSTOR: &str = r"SYSTEM\CurrentControlSet\Enum\USBSTOR";
    // 在位集合：枚举失败就是 None（整面降级为"未知"，不写 false 冒充"没插"）
    let present_serials = present_usb_storage_serials();
    let mut entries = Vec::new();
    for class_name in subkeys(HKEY_LOCAL_MACHINE, USBSTOR) {
        let class_path = format!(r"{USBSTOR}\{class_name}");
        let (vendor, product) = parse_storage_class(&class_name);
        for serial_key in subkeys(HKEY_LOCAL_MACHINE, &class_path) {
            let device_path = format!(r"{class_path}\{serial_key}");
            entries.push(DeviceEntry {
                kind: "usb_storage",
                name: class_name.clone(),
                vendor: vendor.clone(),
                product: product.clone(),
                serial: normalize_serial(&serial_key),
                friendly_name: query_string(HKEY_LOCAL_MACHINE, &device_path, "FriendlyName"),
                last_write_at: key_last_write(HKEY_LOCAL_MACHINE, &device_path),
                // 大小写不敏感：SetupAPI 的实例 ID 与 USBSTOR 键的大小写不保证一致
                present: present_serials.as_ref().map(|serials| {
                    serials
                        .iter()
                        .any(|serial| serial.eq_ignore_ascii_case(&serial_key))
                }),
            });
        }
    }
    entries.sort_by(|left, right| {
        (left.name.as_str(), left.serial.as_deref())
            .cmp(&(right.name.as_str(), right.serial.as_deref()))
    });
    entries
}

/// 当前在位的 USB 存储设备序列号集合。
///
/// 走 `SetupDiGetClassDevsW(DIGCF_PRESENT)` 枚举**在位**磁盘设备，取实例 ID
/// （`USBSTOR\\Disk&Ven_...&Prod_...\\<序列号>`）的最后一段。
///
/// 返回 `None` 表示枚举失败（拿不到设备集合 / 非管理员被拒）：调用方据此把
/// "当前是否在位"降级为 `unknown`，**不能用 `false` 冒充"没插"**。
fn present_usb_storage_serials() -> Option<Vec<String>> {
    unsafe {
        // 磁盘设备安装类 GUID：{4D36E967-E325-11CE-BFC1-08002BE10318}
        let disk_class = windows_sys::core::GUID {
            data1: 0x4D36_E967,
            data2: 0xE325,
            data3: 0x11CE,
            data4: [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18],
        };
        let devices = SetupDiGetClassDevsW(
            &disk_class,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT,
        );
        // HDEVINFO 是 isize；失败返回 INVALID_HANDLE_VALUE（-1）
        if devices == -1 || devices == 0 {
            return None;
        }
        let mut serials = Vec::new();
        let mut index: u32 = 0;
        loop {
            let mut info: SP_DEVINFO_DATA = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
            if SetupDiEnumDeviceInfo(devices, index, &mut info) == 0 {
                break;
            }
            index += 1;
            let mut buffer = [0u16; 512];
            if SetupDiGetDeviceInstanceIdW(
                devices,
                &info,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                std::ptr::null_mut(),
            ) == 0
            {
                continue;
            }
            let end = buffer
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(buffer.len());
            let instance = String::from_utf16_lossy(&buffer[..end]);
            // 只关心 USBSTOR 的实例（其它磁盘/虚拟盘不是可移动存储）
            if let Some(rest) = instance
                .strip_prefix("USBSTOR\\")
                .or_else(|| instance.strip_prefix("usbstor\\"))
                && let Some(serial) = rest.rsplit('\\').next()
            {
                serials.push(serial.to_string());
            }
        }
        SetupDiDestroyDeviceInfoList(devices);
        Some(serials)
    }
}

/// USBSTOR 根键能不能打开（区分"确实从没插过 U 盘"与"读不到注册表"）。
pub(crate) fn storage_root_readable() -> bool {
    const USBSTOR: &str = r"SYSTEM\CurrentControlSet\Enum\USBSTOR";
    let subkey = wide(USBSTOR);
    let mut handle: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut handle,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    unsafe { RegCloseKey(handle) };
    true
}

/// `Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00` → (`SanDisk`, `Ultra`)。
///
/// 解析不出来就返回 `(None, None)`——**不猜**。
fn parse_storage_class(class_name: &str) -> (Option<String>, Option<String>) {
    let mut vendor = None;
    let mut product = None;
    for part in class_name.split('&') {
        if let Some(value) = part.strip_prefix("Ven_") {
            vendor = clean_component(value);
        } else if let Some(value) = part.strip_prefix("Prod_") {
            product = clean_component(value);
        }
    }
    (vendor, product)
}

fn clean_component(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.replace('_', " "))
}

/// 没有序列号的设备在注册表里是 `&0`（大小写不定），按无序列号处理。
fn normalize_serial(serial: &str) -> Option<String> {
    let trimmed = serial.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("&0") {
        return None;
    }
    Some(trimmed.to_string())
}

/// 枚举某个键下的子键名。
fn subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let subkey_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name = [0u16; 512];
        let mut name_len = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                handle,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        index += 1;
        names.push(String::from_utf16_lossy(&name[..name_len as usize]));
    }
    unsafe { RegCloseKey(handle) };
    names
}

fn query_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = wide(subkey);
    let value_w = wide(value_name);
    let mut buffer = [0u16; 512];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            root,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            0x0000_0002, // RRF_RT_REG_SZ
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let len = size as usize / 2;
    let end = buffer[..len.min(buffer.len())]
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(len);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

/// 键的最后写入时间（FILETIME）→ RFC3339。
fn key_last_write(root: HKEY, subkey: &str) -> Option<String> {
    let subkey_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != ERROR_SUCCESS
    {
        return None;
    }
    let mut filetime: windows_sys::Win32::Foundation::FILETIME = unsafe { std::mem::zeroed() };
    let status = unsafe {
        RegQueryInfoKeyW(
            handle,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut filetime,
        )
    };
    unsafe { RegCloseKey(handle) };
    if status != ERROR_SUCCESS {
        return None;
    }
    filetime_to_rfc3339(filetime)
}

/// FILETIME（100ns since 1601）→ RFC3339 UTC。0 值表示"没有时间"，返回 `None`。
fn filetime_to_rfc3339(filetime: windows_sys::Win32::Foundation::FILETIME) -> Option<String> {
    let ticks = ((filetime.dwHighDateTime as u64) << 32) | filetime.dwLowDateTime as u64;
    if ticks == 0 {
        return None;
    }
    const EPOCH_DIFF_SECONDS: u64 = 11_644_473_600;
    let seconds = ticks / 10_000_000;
    let unix = seconds.checked_sub(EPOCH_DIFF_SECONDS)?;
    let datetime = time::OffsetDateTime::from_unix_timestamp(unix as i64).ok()?;
    Some(
        datetime
            .format(&time::format_description::well_known::Rfc3339)
            .ok()?,
    )
}

/// 一个 `Path` 是不是可移动存储（当前未使用，留给"按卷路径判定"的后续切片）。
pub(crate) fn is_removable_path(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_class_yields_vendor_and_product() {
        let (vendor, product) = parse_storage_class("Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00");
        assert_eq!(vendor.as_deref(), Some("SanDisk"));
        assert_eq!(product.as_deref(), Some("Ultra"));

        // 只有 Ven_、没有 Prod_：厂商照实给，型号**不猜**
        let (vendor, product) = parse_storage_class("Disk&Ven_Generic_Flash_Disk");
        assert_eq!(vendor.as_deref(), Some("Generic Flash Disk"));
        assert!(product.is_none(), "没有 Prod_ 就不猜");
    }

    /// 没有序列号的设备是 `&0`：要归一成 `None`，不能把 `&0` 当序列号上报。
    #[test]
    fn serial_placeholder_is_normalized_to_none() {
        assert_eq!(normalize_serial("&0"), None);
        assert_eq!(normalize_serial("&0 "), None);
        assert_eq!(normalize_serial(""), None);
        assert_eq!(
            normalize_serial("0123456789ABCDEF"),
            Some("0123456789ABCDEF".to_string())
        );
    }

    /// FILETIME 为 0 时不能编造时间。
    #[test]
    fn zero_filetime_is_no_time() {
        let zero = windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        assert!(filetime_to_rfc3339(zero).is_none());

        // 2026-01-01T00:00:00Z
        let unix = 1_767_225_600u64;
        let ticks = (unix + 11_644_473_600) * 10_000_000;
        let filetime = windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let text = filetime_to_rfc3339(filetime).expect("converted");
        assert!(text.starts_with("2026-01-01"), "{text}");
    }

    /// 在位判定只允许是"枚举成功后的 true/false"或"枚举失败后的 None"。
    #[test]
    fn presence_is_three_valued_not_guessed() {
        let entries = collect();
        // 要么整面都拿到了在位集合（Some），要么整面都拿不到（None）——
        // 不允许同一轮里一半 true 一半 None 这种自相矛盾
        let any_some = entries.iter().any(|entry| entry.present.is_some());
        let all_some = entries.iter().all(|entry| entry.present.is_some());
        assert!(!any_some || all_some, "在位集合必须整面一致");
    }

    /// 真机：能枚举就要求字段成型；枚举为空也允许（这台机器可能从没插过 U 盘）。
    #[test]
    fn live_collection_is_shaped_or_empty() {
        let entries = collect();
        for entry in &entries {
            assert_eq!(entry.kind, "usb_storage");
            assert!(!entry.name.is_empty());
            if let Some(serial) = &entry.serial {
                assert!(!serial.is_empty());
                assert_ne!(serial, "&0");
            }
        }
        eprintln!("usb_storage entries: {}", entries.len());
    }
}
