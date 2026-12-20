//! 采集侧「密钥不能采集」的硬编码防线（D9/P6）。
//!
//! 为什么写死在代码里、不读配置文件：
//!   * 现场有成千上万个 agentd，配置文件不可维护、也容易被误改放宽；
//!   * 这是**凭据边界**，不是业务策略 —— 与 `log_source` 的敏感目录黑名单同一姿态，
//!     随二进制一起发布、不热更新。
//!
//! 口径：
//!   * 只执行「永不回传」的密钥规则（`pem.private_key` / `cred.*` / `cloud.*` /
//!     `token.*` / `ssh.authorized_key`）；
//!   * 命中即**整值替换**为 `[redacted:<rule_id>]`，不整条丢弃（保留“这里有秘密”的信号）；
//!   * 通用脱敏（`secrets_basic` / `secrets_strict` / `identity_hash`）不在这里做 ——
//!     它们属于数据面 `wp-infra`（先宽松、后续收紧）。
//!
//! 规则 id 与调查报告 `[never_send]` 清单保持同一套词表；知识库策略表只引用组名，
//! 不引用这里的规则正文。

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Regex, RegexSet};

/// 一条硬编码密钥规则（id 稳定，用于 `[redacted:<id>]` 与测试/文档引用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretRule {
    pub id: &'static str,
    pub pattern: &'static str,
}

/// 采集侧永不回传的密钥规则集合（顺序：具体在前，最泛的 `cred.env_assignment` 在后）。
pub const SECRET_RULES: &[SecretRule] = &[
    SecretRule {
        id: "pem.private_key",
        pattern: r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    },
    SecretRule {
        id: "cred.uri_password",
        pattern: r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^@\s/]+@",
    },
    SecretRule {
        id: "cred.flag",
        pattern: r"(?i)--?(password|passwd|passphrase|token|api[-_]?key|secret)\s*[= ]\s*\S+",
    },
    SecretRule {
        id: "cred.json_field",
        pattern: r#"(?i)"(password|passwd|secret|token|api[_-]?key)"\s*:\s*"[^"]+""#,
    },
    SecretRule {
        id: "cred.basic_auth",
        pattern: r"(?i)\bauthorization:\s*(basic|bearer|token)\s+\S+",
    },
    SecretRule {
        id: "cloud.aws_access_key",
        pattern: r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    },
    SecretRule {
        id: "cloud.aws_secret",
        pattern: r"(?i)aws_?secret_?access_?key\s*[=:]\s*\S{20,}",
    },
    SecretRule {
        id: "token.jwt",
        pattern: r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    },
    SecretRule {
        id: "token.github",
        pattern: r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    },
    SecretRule {
        id: "token.slack",
        pattern: r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    },
    SecretRule {
        id: "token.openai",
        pattern: r"\bsk-[A-Za-z0-9_-]{20,}\b",
    },
    SecretRule {
        id: "ssh.authorized_key",
        pattern: r"\bssh-(rsa|dss|ed25519|ecdsa-sha2-nistp[0-9]+) AAAA[^ ]{20,}",
    },
    SecretRule {
        id: "cred.env_assignment",
        pattern: r"(?i)^\s*[A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY)[A-Z0-9_]*\s*=\s*\S+",
    },
];

struct CompiledRules {
    set: RegexSet,
    patterns: Vec<Regex>,
}

static COMPILED: LazyLock<CompiledRules> = LazyLock::new(|| {
    let set = RegexSet::new(SECRET_RULES.iter().map(|rule| rule.pattern))
        .expect("hardcoded secret-guard patterns must compile");
    let patterns = SECRET_RULES
        .iter()
        .map(|rule| Regex::new(rule.pattern).expect("hardcoded secret-guard pattern must compile"))
        .collect();
    CompiledRules { set, patterns }
});

/// 文本是否命中任一密钥规则（不回填 id，供高频路径先做廉价判定）。
pub fn contains_secret(text: &str) -> bool {
    COMPILED.set.is_match(text)
}

/// 命中的第一条规则 id（无命中返回 `None`）。
pub fn matching_rule(text: &str) -> Option<&'static str> {
    let compiled = &*COMPILED;
    if !compiled.set.is_match(text) {
        return None;
    }
    compiled
        .patterns
        .iter()
        .zip(SECRET_RULES.iter())
        .find(|(regex, _)| regex.is_match(text))
        .map(|(_, rule)| rule.id)
}

/// 对任意字符串执行密钥禁采：命中时整值替换为 `[redacted:<rule_id>]`。
pub fn redact_text(text: &str) -> Cow<'_, str> {
    match matching_rule(text) {
        Some(rule_id) => Cow::Owned(format!("[redacted:{rule_id}]")),
        None => Cow::Borrowed(text),
    }
}

/// [`redact_text`] 的 `String` 版本。
pub fn redact_owned(text: String) -> String {
    match redact_text(&text) {
        Cow::Borrowed(_) => text,
        Cow::Owned(masked) => masked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_is_unique_and_compiles() {
        let mut ids: Vec<&str> = SECRET_RULES.iter().map(|rule| rule.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SECRET_RULES.len());
        assert_eq!(matching_rule("plain text"), None);
    }

    #[test]
    fn rule_ids_are_the_fixed_never_send_closed_set() {
        let mut ids: Vec<&str> = SECRET_RULES.iter().map(|rule| rule.id).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                "cloud.aws_access_key",
                "cloud.aws_secret",
                "cred.basic_auth",
                "cred.env_assignment",
                "cred.flag",
                "cred.json_field",
                "cred.uri_password",
                "pem.private_key",
                "ssh.authorized_key",
                "token.github",
                "token.jwt",
                "token.openai",
                "token.slack",
            ]
        );
    }

    #[test]
    fn masks_each_secret_class_with_the_stable_rule_id() {
        let cases = [
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
                "pem.private_key",
            ),
            (
                "postgres://app:s3cr3t@db.internal:5432/prod",
                "cred.uri_password",
            ),
            ("wist-agentd --token=abc123", "cred.flag"),
            (r#"{"password":"hunter2"}"#, "cred.json_field"),
            ("Authorization: Bearer abc", "cred.basic_auth"),
            ("AKIAABCDEFGHIJKLMNOP", "cloud.aws_access_key"),
            (
                "aws_secret_access_key = 0123456789abcdef0123456789abcdef",
                "cloud.aws_secret",
            ),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature12345",
                "token.jwt",
            ),
            ("ghp_0123456789abcdefghijklmnopqrstuvwxyz", "token.github"),
            ("xoxb-1234567890-abcdef", "token.slack"),
            ("sk-0123456789abcdefghijklmnop", "token.openai"),
            (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghijklmnop user@host",
                "ssh.authorized_key",
            ),
            ("DB_PASSWORD=hunter2", "cred.env_assignment"),
        ];
        for (text, expected) in cases {
            assert_eq!(matching_rule(text), Some(expected), "{text}");
            assert_eq!(redact_text(text), format!("[redacted:{expected}]"));
        }
    }

    #[test]
    fn ordinary_log_lines_are_left_untouched() {
        let line = "2026-12-20T10:00:00Z INFO service started on port 8080";
        assert_eq!(redact_owned(line.to_string()), line);
    }
}
