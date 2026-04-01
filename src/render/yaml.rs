use crate::node::normalize::yaml_string;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_yaml::Value;

#[derive(Debug, Clone, Serialize)]
pub struct RenderResult {
    pub bytes: usize,
    #[serde(skip)]
    pub content: String,
}

pub fn render(
    static_template: &str,
    proxies: &[Value],
    groups: &[Value],
    rules: &[String],
) -> Result<RenderResult> {
    let content = render_to_string(static_template, proxies, groups, rules)?;
    let bytes = content.len();
    Ok(RenderResult { bytes, content })
}

fn render_to_string(
    static_template: &str,
    proxies: &[Value],
    groups: &[Value],
    rules: &[String],
) -> Result<String> {
    let mut root: Value =
        serde_yaml::from_str(static_template).context("invalid static template yaml")?;
    let mapping = root
        .as_mapping_mut()
        .ok_or_else(|| anyhow::anyhow!("static template root must be a YAML mapping"))?;

    mapping.insert(yaml_string("proxies"), Value::Sequence(proxies.to_vec()));
    mapping.insert(
        yaml_string("proxy-groups"),
        Value::Sequence(groups.to_vec()),
    );
    mapping.insert(
        yaml_string("rules"),
        Value::Sequence(rules.iter().cloned().map(yaml_string).collect()),
    );

    serde_yaml::to_string(&root).context("failed to serialize output yaml")
}
