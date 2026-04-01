use crate::node::{
    link::{parse_share_link, try_decode_base64},
    normalize::{
        CanonicalNode, NodeOrigin, NodeOriginKind, NodeParseFailure, canonicalize_proxy_value,
    },
};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_yaml::Value;
use url::Url;

pub fn is_subscription_url(raw: &str) -> bool {
    Url::parse(raw)
        .map(|url| matches!(url.scheme(), "http" | "https"))
        .unwrap_or(false)
}

pub fn subscription_scheme(raw: &str) -> Option<String> {
    Url::parse(raw).ok().map(|url| url.scheme().to_string())
}

#[derive(Debug, Clone, Serialize)]
pub enum SubscriptionFormat {
    ClashYaml,
    ClashYamlEmpty,
    Base64Links,
    PlaintextLinks,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedSubscription {
    pub format: SubscriptionFormat,
    pub nodes: Vec<CanonicalNode>,
    pub failures: Vec<NodeParseFailure>,
}

pub fn parse_subscription(raw: &str, source: &str) -> Result<ParsedSubscription> {
    if let Ok(nodes) = parse_clash_yaml(raw, source) {
        let format = if nodes.is_empty() {
            SubscriptionFormat::ClashYamlEmpty
        } else {
            SubscriptionFormat::ClashYaml
        };
        let failures = if matches!(format, SubscriptionFormat::ClashYamlEmpty) {
            vec![NodeParseFailure {
                source: source.to_string(),
                kind: "SubscriptionYaml".to_string(),
                detail: "yaml subscription contains zero proxies".to_string(),
                line_number: None,
            }]
        } else {
            Vec::new()
        };

        return Ok(ParsedSubscription {
            format,
            nodes,
            failures,
        });
    }

    if let Ok(decoded) = decode_base64_body(raw) {
        let parsed = parse_share_link_lines(&decoded, source, NodeOriginKind::SubscriptionBase64);
        if !parsed.nodes.is_empty() {
            return Ok(ParsedSubscription {
                format: SubscriptionFormat::Base64Links,
                ..parsed
            });
        }
    }

    let parsed = parse_share_link_lines(raw, source, NodeOriginKind::SubscriptionPlaintext);
    if !parsed.nodes.is_empty() {
        return Ok(ParsedSubscription {
            format: SubscriptionFormat::PlaintextLinks,
            ..parsed
        });
    }

    bail!("unsupported subscription format or no nodes found")
}

fn parse_clash_yaml(raw: &str, source: &str) -> Result<Vec<CanonicalNode>> {
    let value: Value = serde_yaml::from_str(raw).context("invalid subscription yaml")?;
    let proxies = value
        .get("proxies")
        .and_then(Value::as_sequence)
        .ok_or_else(|| anyhow::anyhow!("yaml subscription missing proxies section"))?;

    let mut nodes = Vec::new();
    for proxy in proxies {
        nodes.push(canonicalize_proxy_value(
            proxy.clone(),
            NodeOrigin {
                source: source.to_string(),
                kind: NodeOriginKind::SubscriptionYaml,
                line_number: None,
            },
        )?);
    }

    Ok(nodes)
}

fn parse_share_link_lines(raw: &str, source: &str, kind: NodeOriginKind) -> ParsedSubscription {
    let mut nodes = Vec::new();
    let mut failures = Vec::new();

    for (index, line) in raw.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        match parse_share_link(
            trimmed,
            NodeOrigin {
                source: source.to_string(),
                kind: kind.clone(),
                line_number: Some(line_number),
            },
        ) {
            Ok(node) => nodes.push(node),
            Err(error) => failures.push(NodeParseFailure {
                source: source.to_string(),
                kind: format!("{:?}", kind),
                detail: error.to_string(),
                line_number: Some(line_number),
            }),
        }
    }

    ParsedSubscription {
        format: SubscriptionFormat::PlaintextLinks,
        nodes,
        failures,
    }
}

fn decode_base64_body(raw: &str) -> Result<String> {
    let compact: String = raw.chars().filter(|char| !char.is_whitespace()).collect();
    try_decode_base64(&compact)
}
