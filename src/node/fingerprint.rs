use anyhow::Result;
use serde_yaml::Value;

pub fn hash_text(raw: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn stable_identity(value: &Value) -> Result<String> {
    let mut normalized = value.clone();
    if let Some(mapping) = normalized.as_mapping_mut() {
        mapping.remove(Value::String("name".to_string()));
    }

    Ok(hash_text(&canonical_value(&normalized)))
}

fn canonical_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => format!("{:?}", text),
        Value::Sequence(items) => {
            let parts: Vec<String> = items.iter().map(canonical_value).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Mapping(mapping) => {
            let mut parts: Vec<(String, String)> = mapping
                .iter()
                .map(|(key, value)| (canonical_value(key), canonical_value(value)))
                .collect();
            parts.sort_by(|left, right| left.0.cmp(&right.0));
            format!(
                "{{{}}}",
                parts
                    .into_iter()
                    .map(|(key, value)| format!("{key}:{value}"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        Value::Tagged(tagged) => canonical_value(&tagged.value),
    }
}
