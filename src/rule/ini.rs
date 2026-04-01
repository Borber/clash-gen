use anyhow::{Context, Result, bail};

use super::{
    ast::{
        GroupMemberFilter, GroupTemplate, GroupType, HealthCheck, RuleConfigAst, RuleSetBinding,
        StaticMember,
    },
    source::parse_rule_source,
};

pub fn parse_rule_config(raw: &str) -> Result<RuleConfigAst> {
    let mut ast = RuleConfigAst::default();

    for (index, line) in raw.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("ruleset=") {
            ast.rulesets.push(parse_ruleset(value).with_context(|| {
                format!("failed to parse ruleset at line {line_number}: {trimmed}")
            })?);
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("custom_proxy_group=") {
            ast.custom_proxy_groups
                .push(parse_custom_proxy_group(value).with_context(|| {
                    format!("failed to parse custom_proxy_group at line {line_number}: {trimmed}")
                })?);
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("enable_rule_generator=") {
            ast.flags.enable_rule_generator = parse_bool(value).with_context(|| {
                format!("failed to parse enable_rule_generator at line {line_number}")
            })?;
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("overwrite_original_rules=") {
            ast.flags.overwrite_original_rules = parse_bool(value).with_context(|| {
                format!("failed to parse overwrite_original_rules at line {line_number}")
            })?;
            continue;
        }

        if let Some((key, value)) = trimmed.split_once('=') {
            ast.other_options
                .insert(key.trim().to_string(), value.trim().to_string());
        }
    }

    Ok(ast)
}

fn parse_ruleset(raw: &str) -> Result<RuleSetBinding> {
    let (policy, source) = raw
        .split_once(',')
        .ok_or_else(|| anyhow::anyhow!("ruleset entry missing ',' separator"))?;

    Ok(RuleSetBinding {
        policy: policy.trim().to_string(),
        source: parse_rule_source(source.trim())?,
    })
}

fn parse_custom_proxy_group(raw: &str) -> Result<GroupTemplate> {
    let parts: Vec<&str> = raw.split('`').map(str::trim).collect();

    if parts.len() < 2 {
        bail!("custom_proxy_group requires at least name and type");
    }

    let name = parts[0].to_string();
    let kind = parse_group_type(parts[1])?;
    let raw_tokens = parts
        .iter()
        .skip(2)
        .map(|token| (*token).to_string())
        .collect();

    let mut filters = Vec::new();
    let mut static_members = Vec::new();
    let mut healthcheck: Option<HealthCheck> = None;

    for token in parts
        .iter()
        .skip(2)
        .copied()
        .filter(|token| !token.is_empty())
    {
        if let Some(member) = token.strip_prefix("[]") {
            static_members.push(parse_static_member(member));
            continue;
        }

        if token.starts_with("http://") || token.starts_with("https://") {
            let current = healthcheck.get_or_insert(HealthCheck {
                url: token.to_string(),
                interval_seconds: None,
                tolerance: None,
                raw: None,
            });
            current.url = token.to_string();
            continue;
        }

        if healthcheck.is_some() && token.contains(',') {
            if let Some(current) = healthcheck.as_mut() {
                current.raw = Some(token.to_string());
                let mut chunks = token.split(',').map(str::trim);
                current.interval_seconds = chunks.next().and_then(parse_optional_u64);
                current.tolerance = token.split(',').rev().find_map(parse_optional_u64);
            }
            continue;
        }

        if token == ".*" {
            filters.push(GroupMemberFilter::AllProxies);
            continue;
        }

        filters.push(GroupMemberFilter::Regex(token.to_string()));
    }

    Ok(GroupTemplate {
        name,
        kind,
        filters,
        static_members,
        healthcheck,
        raw_tokens,
    })
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => bail!("invalid boolean value: {other}"),
    }
}

fn parse_group_type(raw: &str) -> Result<GroupType> {
    match raw.trim() {
        "select" => Ok(GroupType::Select),
        "url-test" => Ok(GroupType::UrlTest),
        "fallback" => Ok(GroupType::Fallback),
        "load-balance" => Ok(GroupType::LoadBalance),
        other => bail!("unsupported proxy group type: {other}"),
    }
}

fn parse_static_member(raw: &str) -> StaticMember {
    match raw.trim() {
        "DIRECT" => StaticMember::Direct,
        "REJECT" => StaticMember::Reject,
        other => StaticMember::Named(other.to_string()),
    }
}

fn parse_optional_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        trimmed.parse::<u64>().ok()
    }
}
