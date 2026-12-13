//! Windows 控制台输出编码：把 UTF-8 文本按**控制台代码页**重新编码后再写。
//!
//! ## 问题
//!
//! Rust 的 stdout 永远写 UTF-8 字节；而中文 Windows 的控制台/管道默认代码页是 **936（GBK）**。
//! PowerShell 在 `agentd diagnose | Select-String ...` 这类管道里，会用
//! `[Console]::OutputEncoding`（= 936）去解码我们的字节，于是：
//!
//! ```text
//! Windows 通道可用   →   Windows 閫氶亾鍙敤
//! ```
//!
//! 这不是"终端字体问题"，是**编码不匹配**。改控制台代码页（`chcp 65001`）只对交互式控制台
//! 有效；一旦进了管道，解码方仍是 936。
//!
//! ## 做法
//!
//! 输出前把文本转成**当前控制台代码页**的字节：
//! - 代码页是 65001 或取不到 → 按原样写 UTF-8（不折腾）；
//! - 其它代码页 → UTF-8 → UTF-16 → 目标代码页，再写字节。
//!
//! 这样 `cmd`、Windows PowerShell 5.1、PowerShell 7（默认 UTF-8）三种消费方都能读对：
//! 前两者按 936 解码、后者代码页本来就是 65001。

#![cfg(windows)]

use std::io::Write;

use windows_sys::Win32::Globalization::{CP_UTF8, MultiByteToWideChar, WideCharToMultiByte};
use windows_sys::Win32::System::Console::{GetConsoleOutputCP, SetConsoleCP, SetConsoleOutputCP};

/// 启动时把本进程的控制台代码页设为 UTF-8（只影响**交互式**显示；管道由消费方决定）。
pub fn init() {
    unsafe {
        // 失败也无所谓：写输出前还会按实际代码页转码。
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    }
}

/// 把 UTF-8 文本转成 `code_page` 的字节；转不了就退回 UTF-8。
pub(crate) fn encode_for_code_page(text: &str, code_page: u32) -> Vec<u8> {
    if code_page == 0 || code_page == CP_UTF8 {
        return text.as_bytes().to_vec();
    }
    // UTF-8 → UTF-16
    let utf16_len = unsafe {
        MultiByteToWideChar(
            CP_UTF8,
            0,
            text.as_ptr(),
            text.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    if utf16_len <= 0 {
        return text.as_bytes().to_vec();
    }
    let mut utf16 = vec![0u16; utf16_len as usize];
    let written = unsafe {
        MultiByteToWideChar(
            CP_UTF8,
            0,
            text.as_ptr(),
            text.len() as i32,
            utf16.as_mut_ptr(),
            utf16_len,
        )
    };
    if written <= 0 {
        return text.as_bytes().to_vec();
    }

    // UTF-16 → 目标代码页
    let bytes_len = unsafe {
        WideCharToMultiByte(
            code_page,
            0,
            utf16.as_ptr(),
            utf16.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    if bytes_len <= 0 {
        return text.as_bytes().to_vec();
    }
    let mut bytes = vec![0u8; bytes_len as usize];
    let converted = unsafe {
        WideCharToMultiByte(
            code_page,
            0,
            utf16.as_ptr(),
            utf16.len() as i32,
            bytes.as_mut_ptr(),
            bytes_len,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    if converted <= 0 {
        return text.as_bytes().to_vec();
    }
    bytes.truncate(converted as usize);
    bytes
}

/// 当前控制台代码页（取不到返回 0）。
pub(crate) fn output_code_page() -> u32 {
    unsafe { GetConsoleOutputCP() }
}

/// 按控制台代码页把文本写到 stdout。
pub(crate) fn write_stdout(text: &str) {
    let bytes = encode_for_code_page(text, output_code_page());
    let mut stdout = std::io::stdout();
    // 下游提前关管道（`| head`）时写失败是正常的，不 panic。
    let _ = stdout.write_all(&bytes);
    let _ = stdout.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 936（GBK）下"测试"的字节是已知的：B2 E2 CA D4。
    #[test]
    fn gbk_encoding_matches_known_bytes() {
        assert_eq!(
            encode_for_code_page("测试", 936),
            vec![0xB2, 0xE2, 0xCA, 0xD4]
        );
    }

    /// 65001（UTF-8）原样输出，不转。
    #[test]
    fn utf8_code_page_passes_through() {
        assert_eq!(
            encode_for_code_page("测试", CP_UTF8),
            "测试".as_bytes().to_vec()
        );
        // 取不到代码页（0）也按 UTF-8 走
        assert_eq!(encode_for_code_page("测试", 0), "测试".as_bytes().to_vec());
    }

    /// ASCII 在所有代码页下都不变。
    #[test]
    fn ascii_is_stable_across_code_pages() {
        assert_eq!(
            encode_for_code_page("windows.powershell", 936),
            b"windows.powershell"
        );
    }
}
