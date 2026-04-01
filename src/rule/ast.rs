use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Default)]
pub struct RuleConfigAst {
    pub flags: RuleConfigFlags,
    pub rulesets: Vec<RuleSetBinding>,
    pub custom_proxy_groups: Vec<GroupTemplate>,
    pub other_options: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RuleConfigFlags {
    pub enable_rule_generator: bool,
    pub overwrite_original_rules: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSetBinding {
    pub policy: String,
    pub source: RuleSource,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum RuleSource {
    RemoteList { url: String },
    RemoteClashClassicYaml { url: String },
    GeoIp { country_code: String },
    Final,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupTemplate {
    pub name: String,
    pub kind: GroupType,
    pub filters: Vec<GroupMemberFilter>,
    pub static_members: Vec<StaticMember>,
    pub healthcheck: Option<HealthCheck>,
    pub raw_tokens: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub enum GroupType {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

#[derive(Debug, Clone, Serialize)]
pub enum GroupMemberFilter {
    AllProxies,
    Regex(String),
}

#[derive(Debug, Clone, Serialize)]
pub enum StaticMember {
    Direct,
    Reject,
    Named(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthCheck {
    pub url: String,
    pub interval_seconds: Option<u64>,
    pub tolerance: Option<u64>,
    pub raw: Option<String>,
}
