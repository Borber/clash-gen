use serde_yaml::Value;

#[allow(dead_code)]
pub fn parse_clash_classic_rules(raw: &str) -> Vec<String> {
    let Ok(value) = serde_yaml::from_str::<Value>(raw) else {
        return Vec::new();
    };

    if let Some(payload) = value.get("payload").and_then(Value::as_sequence) {
        return payload
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
    }

    value
        .as_sequence()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect()
}
