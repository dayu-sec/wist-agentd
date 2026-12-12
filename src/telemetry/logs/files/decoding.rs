//! 日志文件的编码判定与逐行解码。
//!
//! 为什么必须有这一层：`from_utf8_lossy` 对 Windows 上两类很常见的日志是**坏的**——
//!
//! * **UTF-16LE**（PowerShell 某些输出、部分自研程序）：ASCII 变成 `a\0b\0`，中文整段变成
//!   替换字符；更糟的是含 NUL 的文件会被 [`super::file_reader::prefix_looks_binary`] 判成
//!   **二进制直接跳过**，于是"文件有内容但一条没采到"。
//! * **GBK**（中文 Windows 上的大量存量程序）：UTF-8 解码必然失败，整行都是 `�`。
//!
//! 判定只看**文件头**（BOM + NUL 分布 + UTF-8 合法性），逐行解码。不做流式转码：
//! 行边界仍然是原始字节里的 `\n`，偏移（checkpoint）因此保持字节精确。

use encoding_rs::GBK;

/// 一个日志文件用的编码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    /// 中文 Windows 上的存量 GBK（超集 GB18030 的同名前缀场景）。
    Gbk,
}

impl LogEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            LogEncoding::Utf8 => "utf-8",
            LogEncoding::Utf16Le => "utf-16le",
            LogEncoding::Utf16Be => "utf-16be",
            LogEncoding::Gbk => "gbk",
        }
    }

    /// 是不是 UTF-16（这类文件含 NUL，不能按"含 NUL = 二进制"跳过）。
    pub fn is_utf16(self) -> bool {
        matches!(self, LogEncoding::Utf16Le | LogEncoding::Utf16Be)
    }
}

/// 从文件头判编码。
///
/// 顺序很重要：**先看 BOM，再看 NUL 分布，最后才试 UTF-8**。
/// 反过来会把 UTF-16 当成"含 NUL 的二进制"。
pub fn detect(prefix: &[u8]) -> LogEncoding {
    if prefix.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return LogEncoding::Utf8;
    }
    if prefix.starts_with(&[0xFF, 0xFE]) {
        return LogEncoding::Utf16Le;
    }
    if prefix.starts_with(&[0xFE, 0xFF]) {
        return LogEncoding::Utf16Be;
    }
    // 无 BOM：看 NUL 落在奇位还是偶位。UTF-16LE 的 ASCII 高字节在奇位，
    // UTF-16BE 在偶位；文本里 NUL 只可能来自这里。
    let sample = &prefix[..prefix.len().min(256)];
    if sample.len() >= 4 && sample.contains(&0) {
        let odd_nuls = sample.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
        let even_nuls = sample.iter().step_by(2).filter(|b| **b == 0).count();
        let pairs = sample.len() / 2;
        if odd_nuls * 2 >= pairs && odd_nuls > even_nuls {
            return LogEncoding::Utf16Le;
        }
        if even_nuls * 2 >= pairs && even_nuls > odd_nuls {
            return LogEncoding::Utf16Be;
        }
    }
    // 无 BOM 的纯 UTF-8 与 GBK 只能按"合法不合法"分：GBK 的中文字节序列几乎不可能是
    // 合法 UTF-8。头被切在多字节中间时会误判，因此只在**明显非法**时才选 GBK。
    if looks_like_valid_utf8(sample) {
        LogEncoding::Utf8
    } else {
        LogEncoding::Gbk
    }
}

/// 头部是否像合法 UTF-8：允许末尾被截断的半个字符，其它位置非法就算不合法。
fn looks_like_valid_utf8(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(err) => {
            // 只容忍"末尾不完整"（`valid_up_to` 之后全是残片）。
            let valid_up_to = err.valid_up_to();
            err.error_len().is_none() && bytes.len() - valid_up_to <= 3
        }
    }
}

/// 把一行的原始字节解成文本。
///
/// 三件事：去掉 BOM、按编码解码（坏字节用替换字符，不丢行）、把行尾 `\r\n` 归一成 `\n`。
/// **偏移不在这里改**：调用方记的仍是原始字节位置。
pub fn decode_line(bytes: &[u8], encoding: LogEncoding) -> String {
    let text = match encoding {
        LogEncoding::Utf8 => {
            let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            String::from_utf8_lossy(stripped).into_owned()
        }
        LogEncoding::Utf16Le => decode_utf16(bytes, true),
        LogEncoding::Utf16Be => decode_utf16(bytes, false),
        LogEncoding::Gbk => GBK.decode_without_bom_handling(bytes).0.into_owned(),
    };
    normalize_line_endings(&text)
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        units.push(if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        });
    }
    // 末尾落单的半个码元：丢弃（它本来就不构成字符，且下一轮会从行首重读）。
    let mut text = String::from_utf16_lossy(&units);
    // UTF-16 的 BOM 在解码后是 U+FEFF，去掉；行首的 NUL 是"高字节被切到下一行"的
    // 兜底（正常情况下 read_chunk 已经把它们一起带走了）。
    text = text
        .trim_start_matches(['\u{FEFF}', '\0'])
        .to_string();
    text
}

/// 行尾归一：`\r\n` → `\n`；单独的 `\r`（老 Mac）也当换行。
fn normalize_line_endings(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_string();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_utf8_is_utf8() {
        assert_eq!(detect("hello 世界".as_bytes()), LogEncoding::Utf8);
    }

    #[test]
    fn bom_wins_over_everything() {
        assert_eq!(detect(&[0xEF, 0xBB, 0xBF, b'a']), LogEncoding::Utf8);
        assert_eq!(detect(&[0xFF, 0xFE, b'a', 0]), LogEncoding::Utf16Le);
        assert_eq!(detect(&[0xFE, 0xFF, 0, b'a']), LogEncoding::Utf16Be);
    }

    #[test]
    fn utf16_without_bom_is_recognized_by_nul_positions() {
        let le: Vec<u8> = "hello".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(detect(&le), LogEncoding::Utf16Le);
        let be: Vec<u8> = "hello".encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(detect(&be), LogEncoding::Utf16Be);
    }

    #[test]
    fn gbk_chinese_is_not_mistaken_for_utf8() {
        // "中文日志" 的 GBK 编码
        let gbk = vec![0xD6, 0xD0, 0xCE, 0xC4, 0xC8, 0xD5, 0xD6, 0xBE];
        assert_eq!(detect(&gbk), LogEncoding::Gbk);
        assert_eq!(decode_line(&gbk, LogEncoding::Gbk), "中文日志");
    }

    #[test]
    fn utf16_lines_decode_and_strip_the_bom() {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend("第一行\n".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_line(&bytes, LogEncoding::Utf16Le), "第一行\n");
    }

    #[test]
    fn crlf_is_normalized_to_lf() {
        assert_eq!(decode_line(b"line\r\n", LogEncoding::Utf8), "line\n");
        // 单独的 \r（老 Mac）也当换行
        assert_eq!(decode_line(b"line\r", LogEncoding::Utf8), "line\n");
        assert_eq!(decode_line(b"line\n", LogEncoding::Utf8), "line\n");
    }

    #[test]
    fn invalid_utf8_degrades_to_replacement_not_a_dropped_line() {
        let text = decode_line(&[b'a', 0xFF, b'b', b'\n'], LogEncoding::Utf8);
        assert!(text.starts_with('a') && text.ends_with("\n"), "{text:?}");
        assert!(text.contains('\u{FFFD}'));
    }

    #[test]
    fn odd_trailing_byte_in_utf16_is_dropped() {
        // 3 字节的 UTF-16LE：最后一个码元不完整
        assert_eq!(decode_line(&[b'a', 0, b'b'], LogEncoding::Utf16Le), "a");
    }

    #[test]
    fn utf16_is_marked_so_binary_detection_does_not_skip_it() {
        assert!(LogEncoding::Utf16Le.is_utf16());
        assert!(!LogEncoding::Utf8.is_utf16());
    }
}
