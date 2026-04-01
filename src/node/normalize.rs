use crate::node::fingerprint;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_yaml::{Mapping, Value};

#[derive(Debug, Clone, Serialize)]
pub struct CanonicalNode {
    pub name: String,
    pub protocol: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub identity_key: String,
    pub fingerprint: String,
    pub origin: NodeOrigin,
    pub config: Value,
}

impl CanonicalNode {
    pub fn apply_name(&mut self, new_name: String) {
        self.name = new_name.clone();
        if let Some(mapping) = self.config.as_mapping_mut() {
            mapping.insert(yaml_string("name"), yaml_string(new_name));
        }
    }

    pub fn richness_score(&self) -> usize {
        self.config.as_mapping().map_or(0, Mapping::len)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeOrigin {
    pub source: String,
    pub kind: NodeOriginKind,
    pub line_number: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub enum NodeOriginKind {
    DirectLink,
    SubscriptionYaml,
    SubscriptionBase64,
    SubscriptionPlaintext,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeParseFailure {
    pub source: String,
    pub kind: String,
    pub detail: String,
    pub line_number: Option<usize>,
}

pub fn canonicalize_proxy_value(config: Value, origin: NodeOrigin) -> Result<CanonicalNode> {
    let mapping = config
        .as_mapping()
        .ok_or_else(|| anyhow::anyhow!("proxy config is not a mapping"))?;

    let name = required_string(mapping, "name")?;
    let protocol = required_string(mapping, "type")?;
    let server = optional_string(mapping, "server");
    let port = optional_u16(mapping, "port");
    let identity_key = fingerprint::stable_identity(&config)?;
    let fingerprint = fingerprint::hash_text(
        &serde_yaml::to_string(&config).context("failed to serialize node for fingerprint")?,
    );

    Ok(CanonicalNode {
        name,
        protocol,
        server,
        port,
        identity_key,
        fingerprint,
        origin,
        config,
    })
}

pub fn yaml_string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

pub fn yaml_bool(value: bool) -> Value {
    Value::Bool(value)
}

pub fn yaml_u64(value: u64) -> Value {
    Value::Number(value.into())
}

pub fn insert_if_some(mapping: &mut Mapping, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        mapping.insert(yaml_string(key), value);
    }
}

pub fn required_string(mapping: &Mapping, key: &str) -> Result<String> {
    optional_string(mapping, key)
        .ok_or_else(|| anyhow::anyhow!("missing required string field: {key}"))
}

pub fn optional_string(mapping: &Mapping, key: &str) -> Option<String> {
    mapping
        .get(yaml_string(key))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

pub fn optional_u16(mapping: &Mapping, key: &str) -> Option<u16> {
    mapping.get(yaml_string(key)).and_then(|value| match value {
        Value::Number(number) => number.as_u64().and_then(|value| u16::try_from(value).ok()),
        Value::String(text) => text.parse::<u16>().ok(),
        _ => None,
    })
}

pub fn require_host_and_port(
    host: Option<String>,
    port: Option<u16>,
    protocol: &str,
) -> Result<(String, u16)> {
    let host = host.ok_or_else(|| anyhow::anyhow!("{protocol} link missing host"))?;
    let port = port.ok_or_else(|| anyhow::anyhow!("{protocol} link missing port"))?;
    if host.is_empty() {
        bail!("{protocol} link host is empty");
    }
    Ok((host, port))
}
