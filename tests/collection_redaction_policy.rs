//! 采集侧脱敏策略单源一致性（D9/D11）。
//!
//! `collection/redaction-policy.toml` 只引用 `investigation/redaction-policy.toml`
//! 的规则 id；这里钉住：分组齐全、引用都存在、永不回传清单独立且不含空分组。

use std::collections::BTreeSet;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct RuleFile {
    id: String,
}

#[derive(Debug, Deserialize)]
struct InvestigationFile {
    #[serde(default)]
    value_rules: Vec<RuleFile>,
    #[serde(default)]
    forbidden_key_names: Vec<RuleFile>,
}

#[derive(Debug, Deserialize)]
struct GroupFile {
    #[serde(default)]
    rule_ids: Vec<String>,
    #[serde(default)]
    identity_fields: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct NeverSendFile {
    rule_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CollectionFile {
    version: u32,
    never_send: NeverSendFile,
    groups: std::collections::BTreeMap<String, GroupFile>,
}

fn load_investigation() -> InvestigationFile {
    toml::from_str(include_str!("../investigation/redaction-policy.toml"))
        .expect("investigation redaction policy parses")
}

fn load_collection() -> CollectionFile {
    toml::from_str(include_str!("../collection/redaction-policy.toml"))
        .expect("collection redaction policy parses")
}

#[test]
fn collection_groups_cover_the_d9_closed_set_and_reference_real_rules() {
    let file = load_collection();
    assert_eq!(file.version, 1);
    let groups: BTreeSet<&str> = file.groups.keys().map(String::as_str).collect();
    assert_eq!(
        groups,
        ["identity_hash", "none", "secrets_basic", "secrets_strict"]
            .into_iter()
            .collect()
    );
    let known: BTreeSet<String> = load_investigation()
        .value_rules
        .into_iter()
        .map(|rule| rule.id)
        .chain(
            load_investigation()
                .forbidden_key_names
                .into_iter()
                .map(|rule| rule.id),
        )
        .collect();
    for (group, spec) in &file.groups {
        for rule in &spec.rule_ids {
            assert!(
                known.contains(rule),
                "组 {group} 引用了不存在的脱敏规则 {rule:?}"
            );
        }
    }
    assert!(file.groups["none"].rule_ids.is_empty());
    assert!(!file.groups["secrets_basic"].rule_ids.is_empty());
    assert!(!file.groups["secrets_strict"].rule_ids.is_empty());
    assert!(!file.groups["identity_hash"].identity_fields.is_empty());
    assert!(
        file.groups["secrets_basic"]
            .rule_ids
            .iter()
            .all(|rule| file.groups["secrets_strict"].rule_ids.contains(rule)),
        "secrets_strict 必须覆盖 secrets_basic（只收紧）"
    );
}

#[test]
fn never_send_list_is_independent_and_matches_the_core_credentials() {
    let file = load_collection();
    assert!(!file.never_send.rule_ids.is_empty());
    let known: BTreeSet<String> = load_investigation()
        .value_rules
        .into_iter()
        .map(|rule| rule.id)
        .collect();
    for rule in &file.never_send.rule_ids {
        assert!(known.contains(rule), "never_send 引用未知规则 {rule:?}");
    }
    for core in [
        "pem.private_key",
        "cred.uri_password",
        "cred.flag",
        "cred.env_assignment",
        "token.github",
    ] {
        assert!(
            file.never_send.rule_ids.iter().any(|rule| rule == core),
            "永不回传清单必须包含 {core}"
        );
    }
}
