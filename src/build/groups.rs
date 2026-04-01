use crate::node::normalize::{yaml_string, yaml_u64};
use crate::{
    node::CanonicalNode,
    rule::ast::{GroupTemplate, GroupType},
};
use anyhow::{Context, Result};
use fancy_regex::Regex;
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;

pub fn compile_groups(templates: &[GroupTemplate], nodes: &[CanonicalNode]) -> Result<Vec<Value>> {
    let node_names: Vec<String> = nodes.iter().map(|node| node.name.clone()).collect();
    let mut groups = Vec::new();

    for template in templates {
        let mut mapping = Mapping::new();
        mapping.insert(yaml_string("name"), yaml_string(template.name.clone()));
        mapping.insert(
            yaml_string("type"),
            yaml_string(group_type_name(&template.kind)),
        );

        if matches!(template.kind, GroupType::LoadBalance) {
            mapping.insert(yaml_string("strategy"), yaml_string("consistent-hashing"));
        }

        if let Some(healthcheck) = &template.healthcheck {
            mapping.insert(yaml_string("url"), yaml_string(healthcheck.url.clone()));
            if let Some(interval) = healthcheck.interval_seconds {
                mapping.insert(yaml_string("interval"), yaml_u64(interval));
            }
            if let Some(tolerance) = healthcheck.tolerance {
                mapping.insert(yaml_string("tolerance"), yaml_u64(tolerance));
            }
        }

        let mut members = Vec::new();
        let mut seen = HashSet::new();
        for token in &template.raw_tokens {
            if let Some(static_member) = token.strip_prefix("[]") {
                push_member(&mut members, &mut seen, static_member.to_string());
                continue;
            }

            if token.starts_with("http://") || token.starts_with("https://") {
                continue;
            }

            if token.contains(',') && token.chars().all(|ch| ch.is_ascii_digit() || ch == ',') {
                continue;
            }

            if token == ".*" {
                for name in &node_names {
                    push_member(&mut members, &mut seen, name.clone());
                }
                continue;
            }

            let regex = Regex::new(token)
                .with_context(|| format!("invalid proxy-group regex token: {}", token))?;
            for name in &node_names {
                if regex.is_match(name).with_context(|| {
                    format!("failed to evaluate proxy-group regex token: {}", token)
                })? {
                    push_member(&mut members, &mut seen, name.clone());
                }
            }
        }

        if members.is_empty() && !node_names.is_empty() {
            tracing::warn!(group = %template.name, "proxy-group resolved empty, falling back to all proxies");
            for name in &node_names {
                push_member(&mut members, &mut seen, name.clone());
            }
        }

        mapping.insert(
            yaml_string("proxies"),
            Value::Sequence(members.into_iter().map(yaml_string).collect()),
        );
        groups.push(Value::Mapping(mapping));
    }

    Ok(groups)
}

fn push_member(members: &mut Vec<String>, seen: &mut HashSet<String>, member: String) {
    if seen.insert(member.clone()) {
        members.push(member);
    }
}

fn group_type_name(kind: &GroupType) -> &'static str {
    match kind {
        GroupType::Select => "select",
        GroupType::UrlTest => "url-test",
        GroupType::Fallback => "fallback",
        GroupType::LoadBalance => "load-balance",
    }
}
