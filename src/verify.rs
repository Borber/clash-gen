use crate::{input::BaseDocument, node::CanonicalNode, rule::ast::RuleConfigAst};
use anyhow::{Result, bail};
use serde_yaml::Value;
use std::collections::HashSet;

pub fn verify_build_inputs(base: &BaseDocument, rule_config: &RuleConfigAst) -> Result<()> {
    if base.direct_links.is_empty() && base.subscription_urls.is_empty() {
        bail!("base file contains no usable direct links or subscription URLs");
    }

    if rule_config.rulesets.is_empty() {
        bail!("rule config contains no ruleset entries");
    }

    if rule_config.custom_proxy_groups.is_empty() {
        tracing::warn!("rule config contains no custom_proxy_group entries");
    }

    Ok(())
}

pub fn verify_render_targets(
    nodes: &[CanonicalNode],
    groups: &[Value],
    rules: &[String],
) -> Result<()> {
    let mut valid_targets = HashSet::new();
    valid_targets.insert("DIRECT".to_string());
    valid_targets.insert("REJECT".to_string());

    for node in nodes {
        if !valid_targets.insert(node.name.clone()) {
            bail!("duplicate proxy target name after merge: {}", node.name);
        }
    }

    for group in groups {
        let mapping = group
            .as_mapping()
            .ok_or_else(|| anyhow::anyhow!("proxy-group entry is not a mapping"))?;
        let name = mapping
            .get(Value::String("name".to_string()))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("proxy-group missing name"))?;

        if !valid_targets.insert(name.to_string()) {
            bail!("duplicate group name after build: {}", name);
        }
    }

    for group in groups {
        let mapping = group
            .as_mapping()
            .ok_or_else(|| anyhow::anyhow!("proxy-group entry is not a mapping"))?;
        let group_name = mapping
            .get(Value::String("name".to_string()))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("proxy-group missing name"))?;
        let proxies = mapping
            .get(Value::String("proxies".to_string()))
            .and_then(Value::as_sequence)
            .ok_or_else(|| anyhow::anyhow!("proxy-group missing proxies array"))?;

        if proxies.is_empty() {
            bail!("proxy-group '{}' resolved to zero members", group_name);
        }

        for proxy in proxies {
            let target = proxy
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("proxy-group member is not a string"))?;
            if !valid_targets.contains(target) {
                bail!(
                    "proxy-group '{}' references missing target: {}",
                    group_name,
                    target
                );
            }
        }
    }

    for rule in rules {
        let target = extract_rule_target(rule)?;
        if !valid_targets.contains(target) {
            bail!("rule references missing target: {}", target);
        }
    }

    Ok(())
}

fn extract_rule_target(rule: &str) -> Result<&str> {
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        bail!("invalid compiled rule: {}", rule);
    }

    if parts.last().copied() == Some("no-resolve") {
        if parts.len() < 3 {
            bail!("invalid no-resolve rule: {}", rule);
        }
        Ok(parts[parts.len() - 2])
    } else {
        Ok(parts[parts.len() - 1])
    }
}
