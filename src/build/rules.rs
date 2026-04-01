use crate::{
    fetch::{CacheNamespace, RemoteFetcher},
    rule::{
        ast::{RuleSetBinding, RuleSource},
        clash_classic::parse_clash_classic_rules,
        list::parse_list_rules,
    },
};
use anyhow::Result;
use futures::future::join_all;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct CompiledRules {
    pub rules: Vec<String>,
    pub source_reports: Vec<RuleSourceReport>,
    pub source_failures: Vec<RuleSourceFailure>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSourceReport {
    pub policy: String,
    pub source: String,
    pub kind: String,
    pub produced_rules: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSourceFailure {
    pub policy: String,
    pub source: String,
    pub kind: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RemoteRuleKey {
    url: String,
    kind: RemoteRuleKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RemoteRuleKind {
    List,
    ClashClassic,
}

pub async fn compile_rules(
    fetcher: &RemoteFetcher,
    rulesets: &[RuleSetBinding],
) -> Result<CompiledRules> {
    let remote_keys = collect_remote_rule_keys(rulesets);
    let fetch_jobs = remote_keys.into_iter().map(|key| {
        let fetcher = fetcher.clone();
        let url = key.url.clone();
        async move { (key, fetcher.fetch_text(&url, CacheNamespace::Rule).await) }
    });

    let mut fetched_bodies: HashMap<RemoteRuleKey, String> = HashMap::new();
    let mut fetch_errors: HashMap<RemoteRuleKey, String> = HashMap::new();

    for (key, result) in join_all(fetch_jobs).await {
        match result {
            Ok(fetch) => {
                fetched_bodies.insert(key, fetch.body);
            }
            Err(error) => {
                fetch_errors.insert(key, error.to_string());
            }
        }
    }

    let mut rules = Vec::new();
    let mut source_reports = Vec::new();
    let mut source_failures = Vec::new();

    for ruleset in rulesets {
        match &ruleset.source {
            RuleSource::GeoIp { country_code } => {
                rules.push(format!("GEOIP,{country_code},{}", ruleset.policy));
                source_reports.push(RuleSourceReport {
                    policy: ruleset.policy.clone(),
                    source: format!("GEOIP,{country_code}"),
                    kind: "GeoIp".to_string(),
                    produced_rules: 1,
                });
            }
            RuleSource::Final => {
                rules.push(format!("MATCH,{}", ruleset.policy));
                source_reports.push(RuleSourceReport {
                    policy: ruleset.policy.clone(),
                    source: "FINAL".to_string(),
                    kind: "Final".to_string(),
                    produced_rules: 1,
                });
            }
            RuleSource::RemoteList { url } => {
                compile_remote_source(
                    &RemoteRuleKey {
                        url: url.clone(),
                        kind: RemoteRuleKind::List,
                    },
                    ruleset,
                    &fetched_bodies,
                    &fetch_errors,
                    &mut rules,
                    &mut source_reports,
                    &mut source_failures,
                );
            }
            RuleSource::RemoteClashClassicYaml { url } => {
                compile_remote_source(
                    &RemoteRuleKey {
                        url: url.clone(),
                        kind: RemoteRuleKind::ClashClassic,
                    },
                    ruleset,
                    &fetched_bodies,
                    &fetch_errors,
                    &mut rules,
                    &mut source_reports,
                    &mut source_failures,
                );
            }
        }
    }

    Ok(CompiledRules {
        rules,
        source_reports,
        source_failures,
    })
}

fn collect_remote_rule_keys(rulesets: &[RuleSetBinding]) -> Vec<RemoteRuleKey> {
    let mut seen = HashSet::new();
    let mut keys = Vec::new();

    for ruleset in rulesets {
        let key = match &ruleset.source {
            RuleSource::RemoteList { url } => Some(RemoteRuleKey {
                url: url.clone(),
                kind: RemoteRuleKind::List,
            }),
            RuleSource::RemoteClashClassicYaml { url } => Some(RemoteRuleKey {
                url: url.clone(),
                kind: RemoteRuleKind::ClashClassic,
            }),
            RuleSource::GeoIp { .. } | RuleSource::Final => None,
        };

        if let Some(key) = key
            && seen.insert(key.clone())
        {
            keys.push(key);
        }
    }

    keys
}

fn compile_remote_source(
    key: &RemoteRuleKey,
    ruleset: &RuleSetBinding,
    fetched_bodies: &HashMap<RemoteRuleKey, String>,
    fetch_errors: &HashMap<RemoteRuleKey, String>,
    rules: &mut Vec<String>,
    source_reports: &mut Vec<RuleSourceReport>,
    source_failures: &mut Vec<RuleSourceFailure>,
) {
    if let Some(error) = fetch_errors.get(key) {
        source_failures.push(RuleSourceFailure {
            policy: ruleset.policy.clone(),
            source: key.url.clone(),
            kind: key.kind.label().to_string(),
            error: error.clone(),
        });
        return;
    }

    let Some(body) = fetched_bodies.get(key) else {
        source_failures.push(RuleSourceFailure {
            policy: ruleset.policy.clone(),
            source: key.url.clone(),
            kind: key.kind.label().to_string(),
            error: "rule source body missing after fetch".to_string(),
        });
        return;
    };

    let parsed_rules = match key.kind {
        RemoteRuleKind::List => parse_list_rules(body),
        RemoteRuleKind::ClashClassic => parse_clash_classic_rules(body),
    };

    if parsed_rules.is_empty() {
        source_failures.push(RuleSourceFailure {
            policy: ruleset.policy.clone(),
            source: key.url.clone(),
            kind: key.kind.label().to_string(),
            error: "rule source produced zero rules".to_string(),
        });
        return;
    }

    let parsed_rules: Vec<String> = parsed_rules
        .into_iter()
        .filter(|rule| is_supported_rule_type(rule))
        .collect();

    if parsed_rules.is_empty() {
        source_failures.push(RuleSourceFailure {
            policy: ruleset.policy.clone(),
            source: key.url.clone(),
            kind: key.kind.label().to_string(),
            error: "rule source produced zero supported rules".to_string(),
        });
        return;
    }

    let produced_rules = parsed_rules.len();
    rules.extend(
        parsed_rules
            .into_iter()
            .map(|raw_rule| attach_policy(&raw_rule, &ruleset.policy)),
    );
    source_reports.push(RuleSourceReport {
        policy: ruleset.policy.clone(),
        source: key.url.clone(),
        kind: key.kind.label().to_string(),
        produced_rules,
    });
}

fn attach_policy(raw_rule: &str, policy: &str) -> String {
    let trimmed = raw_rule.trim();
    if has_explicit_target(trimmed) {
        return trimmed.to_string();
    }

    if let Some(prefix) = trimmed.strip_suffix(",no-resolve") {
        format!("{prefix},{policy},no-resolve")
    } else {
        format!("{trimmed},{policy}")
    }
}

fn has_explicit_target(rule: &str) -> bool {
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return false;
    }

    let candidate = if parts.last().copied() == Some("no-resolve") {
        if parts.len() < 4 {
            return false;
        }
        parts[parts.len() - 2]
    } else {
        parts[parts.len() - 1]
    };

    matches!(
        candidate,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "GLOBAL" | "PROXY" | "PASS"
    )
}

fn is_supported_rule_type(rule: &str) -> bool {
    let Some(rule_type) = rule.split(',').next().map(str::trim) else {
        return false;
    };

    !matches!(rule_type, "URL-REGEX")
}

impl RemoteRuleKind {
    fn label(self) -> &'static str {
        match self {
            Self::List => "RemoteList",
            Self::ClashClassic => "RemoteClashClassicYaml",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_supported_rule_type;

    #[test]
    fn accepts_normal_clash_rules() {
        assert!(is_supported_rule_type("DOMAIN-SUFFIX,example.com"));
        assert!(is_supported_rule_type("IP-CIDR,1.1.1.1/32,no-resolve"));
        assert!(is_supported_rule_type("PROCESS-NAME,Thunder"));
    }

    #[test]
    fn rejects_url_regex_rules() {
        assert!(!is_supported_rule_type("URL-REGEX,(Subject|HELO|SMTP)"));
    }
}
