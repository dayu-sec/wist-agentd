//! Windows 主机身份事实：SMBIOS（UUID / 序列号 / 厂商 / 机型）与注册表 `MachineGuid`。
//!
//! 为什么不用 WMI：`Win32_ComputerSystemProduct` 一次查询常是数百毫秒到秒级，
//! 而且在部分被加固的机器上会挂死。`GetSystemFirmwareTable('RSMB')` 是一次内存拷贝，
//! 微秒级，无需权限。
//!
//! 两个身份的分工（与中心侧归并顺序一致：`cloud_instance_id` → `hardware_uuid` → `machine_id`）：
//! * `hardware_uuid`：固件 / 虚拟化平台烧写，**克隆机各不相同**，是拆开克隆机的唯一依据；
//! * `MachineGuid`：安装时生成，**镜像克隆会原样复制**（Sysprep 才会重置）。

#![allow(unsafe_op_in_unsafe_fn)]

use std::ffi::c_void;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;

/// SMBIOS 结构里的系统信息（Type 1）。
#[derive(Debug, Default, Clone)]
pub(super) struct SystemFacts {
    pub uuid: Option<String>,
    pub serial: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
}

/// 读 SMBIOS Type 1。整机拿不到（裸金属罕见、BadBIOS、虚拟机裁剪）时返回 `None`，
/// 由调用方决定"不写这个键"——缺键比空串好。
pub(super) fn system_facts() -> Option<SystemFacts> {
    // SAFETY: 只读一次固件表，缓冲区由本函数持有并在解析期间不释放。
    let table = unsafe { raw_smbios_table() }?;
    parse_system_information(&table)
}

/// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`。
pub(super) fn machine_guid() -> Option<String> {
    let subkey = wide("SOFTWARE\\Microsoft\\Cryptography");
    let value = wide("MachineGuid");
    let mut buffer = [0u16; 128];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    // SAFETY: 缓冲区与长度都是本栈上的，`size` 由 API 回写实际字节数。
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut c_void,
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let len = (size as usize / 2).min(buffer.len());
    let text = String::from_utf16_lossy(&buffer[..len]);
    let text = text.trim().trim_end_matches('\0').trim().to_string();
    // GUID 规范化：一律小写（与 `hardware_uuid` 同一口径）。
    (!text.is_empty()).then(|| text.to_ascii_lowercase())
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn raw_smbios_table() -> Option<Vec<u8>> {
    // 'RSMB' = Raw SMBIOS provider。
    let provider = u32::from_be_bytes(*b"RSMB");
    let needed = GetSystemFirmwareTable(provider, 0, std::ptr::null_mut(), 0);
    if needed == 0 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    let written = GetSystemFirmwareTable(provider, 0, buffer.as_mut_ptr(), needed);
    if written == 0 || written > needed {
        return None;
    }
    buffer.truncate(written as usize);
    Some(buffer)
}

/// 解析 SMBIOS 结构链，取 Type 1（System Information）。
///
/// 结构布局：`type(1) + length(1) + handle(2) + formatted[length-4]`，随后是字符串表
/// （每串以 NUL 结尾，整表以额外一个 NUL 结束）。字符串编号从 1 起，0 = 没有。
fn parse_system_information(table: &[u8]) -> Option<SystemFacts> {
    // RAW_SMBIOS_DATA 头 8 字节：调用方式(1) + 主版本(1) + 次版本(1) + DMI 修订(1) + 长度(4)。
    const HEADER: usize = 8;
    if table.len() <= HEADER {
        return None;
    }
    let mut offset = HEADER;
    while offset + 4 <= table.len() {
        let kind = table[offset];
        let length = table[offset + 1] as usize;
        if length < 4 || offset + length > table.len() {
            return None;
        }
        let formatted = &table[offset..offset + length];
        // 字符串表：从 formatted 之后开始，遇到连续两个 NUL 结束。
        // 注意 `find_strings_end` 返回的是"最后一个字符串的终止符"位置，
        // 所以切片要**包含**它，否则最后一串没有 NUL、会被当成空。
        let strings_start = offset + length;
        let strings_end = find_strings_end(table, strings_start)?;
        let strings = &table[strings_start..=strings_end];

        if kind == 1 {
            let vendor = string_at(strings, formatted.get(4).copied().unwrap_or(0));
            let product = string_at(strings, formatted.get(5).copied().unwrap_or(0));
            let serial = string_at(strings, formatted.get(7).copied().unwrap_or(0));
            let uuid = (formatted.len() >= 24).then(|| smbios_uuid(&formatted[8..24]));
            // OEM 占位串不是身份：白牌机 / DIY 主板会把 "System Serial Number"、
            // "To Be Filled By O.E.M." 原样写进去，不过滤就会让资产清单里全是这种值。
            return Some(SystemFacts {
                uuid,
                serial: clean_placeholder(serial),
                vendor: clean_placeholder(vendor),
                product: clean_placeholder(product),
            });
        }

        // 字符串表以「额外一个 NUL」结束：两个连续 NUL 之后才是下一个结构。
        offset = strings_end + 2;
    }
    None
}

fn find_strings_end(table: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 1 < table.len() {
        if table[i] == 0 && table[i + 1] == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// SMBIOS 字符串表里第 `index` 个串（1 基）。空串 / 越界都当"没有"。
fn string_at(strings: &[u8], index: u8) -> Option<String> {
    if index == 0 {
        return None;
    }
    let mut seen = 0u8;
    let mut start = 0usize;
    for (i, byte) in strings.iter().enumerate() {
        if *byte == 0 {
            seen += 1;
            if seen == index {
                let text = String::from_utf8_lossy(&strings[start..i])
                    .trim()
                    .to_string();
                return (!text.is_empty()).then_some(text);
            }
            start = i + 1;
        }
    }
    None
}

/// 过滤 OEM 占位串（大小写不敏感）。返回 `None` 表示"这项没有值"。
fn clean_placeholder(value: Option<String>) -> Option<String> {
    const PLACEHOLDERS: &[&str] = &[
        "system serial number",
        "system product name",
        "system manufacturer",
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "base board serial number",
        "chassis serial number",
        "not applicable",
        "not specified",
        "not available",
        "none",
        "n/a",
        "unknown",
        "oem",
        "invalid",
    ];
    let value = value?;
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty() || PLACEHOLDERS.contains(&normalized.as_str()) {
        return None;
    }
    Some(value.trim().to_string())
}

/// SMBIOS 的 UUID 前三个字段是**小端**，直接按字节读会得到"字节交换"的 UUID
/// （同一台机在别的工具里显示成另一个值）。这里按规范交换后再格式化。
fn smbios_uuid(raw: &[u8]) -> String {
    debug_assert!(raw.len() >= 16);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[3],
        raw[2],
        raw[1],
        raw[0],
        raw[5],
        raw[4],
        raw[7],
        raw[6],
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_bytes_are_byte_swapped_per_spec() {
        let raw = [
            0x03, 0x02, 0x00, 0x04, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x09, 0x00,
            0x0a, 0x00,
        ];
        assert_eq!(smbios_uuid(&raw), "04000203-0005-0006-0700-080009000a00");
    }

    #[test]
    fn string_table_lookup_is_one_based() {
        let strings = b"ACME\0Server X\0SN1234\0\0";
        assert_eq!(string_at(strings, 1).as_deref(), Some("ACME"));
        assert_eq!(string_at(strings, 3).as_deref(), Some("SN1234"));
        assert_eq!(string_at(strings, 0), None);
        assert_eq!(string_at(strings, 9), None);
    }

    /// 合成一张 RAW SMBIOS 表：8 字节头 + Type 1 结构 + 字符串表。
    fn synthetic_table() -> Vec<u8> {
        let mut table = vec![0u8; 8]; // Used20CallingMethod + 版本 + DMI 修订 + 长度
        let uuid = [
            0x03u8, 0x02, 0x00, 0x04, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x09, 0x00,
            0x0a, 0x00,
        ];
        // Type=1, Length=24, Handle=0, 厂商 1 / 产品 2 / 版本 3 / 序列号 4，UUID 紧跟其后。
        table.extend_from_slice(&[1, 24, 0x00, 0x00, 1, 2, 3, 4]);
        table.extend_from_slice(&uuid);
        table.extend_from_slice(b"ACME\0Server X\0v1\0SN1234\0\0");
        table
    }

    #[test]
    fn parses_type1_out_of_a_synthetic_table() {
        let facts = parse_system_information(&synthetic_table()).expect("type 1 present");
        assert_eq!(facts.vendor.as_deref(), Some("ACME"));
        assert_eq!(facts.product.as_deref(), Some("Server X"));
        assert_eq!(facts.serial.as_deref(), Some("SN1234"));
        assert_eq!(
            facts.uuid.as_deref(),
            Some("04000203-0005-0006-0700-080009000a00")
        );
    }

    #[test]
    fn skips_leading_structures_until_type1() {
        let mut table = vec![0u8; 8];
        // Type 0（BIOS）：长度 4、无字符串（字符串表就是一个额外 NUL）。
        table.extend_from_slice(&[0, 4, 0x00, 0x00, 0x00, 0x00]);
        table.extend_from_slice(&synthetic_table()[8..]);
        let facts = parse_system_information(&table).expect("type 1 after type 0");
        assert_eq!(facts.serial.as_deref(), Some("SN1234"));
    }

    #[test]
    fn truncated_or_garbage_tables_are_none_not_panics() {
        // 只有头：没有结构。
        assert!(parse_system_information(&[0u8; 8]).is_none());
        // 头 + 残缺结构（长度字段超出表尾）。
        let mut table = vec![0u8; 8];
        table.extend_from_slice(&[1, 64, 0, 0]);
        assert!(parse_system_information(&table).is_none());
    }

    #[test]
    fn oem_placeholders_are_dropped() {
        assert_eq!(clean_placeholder(Some("System Serial Number".into())), None);
        assert_eq!(
            clean_placeholder(Some("  to be filled by o.e.m. ".into())),
            None
        );
        assert_eq!(clean_placeholder(Some("".into())), None);
        assert_eq!(clean_placeholder(None), None);
        // 真值保留（并去掉首尾空白）。
        assert_eq!(
            clean_placeholder(Some(" SN-1234 ".into())).as_deref(),
            Some("SN-1234")
        );
    }
}
