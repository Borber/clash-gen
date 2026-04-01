use crate::node::CanonicalNode;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct RenameRecord {
    pub identity_key: String,
    pub old_name: String,
    pub new_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameResult {
    pub nodes: Vec<CanonicalNode>,
    pub renamed: Vec<RenameRecord>,
}

pub fn rename_nodes(mut nodes: Vec<CanonicalNode>) -> RenameResult {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for node in &nodes {
        *counts.entry(sanitize_name(&node.name)).or_default() += 1;
    }

    let mut occurrence: HashMap<String, usize> = HashMap::new();
    let mut renamed = Vec::new();
    for node in &mut nodes {
        let sanitized = sanitize_name(&node.name);
        let final_name = if counts.get(&sanitized).copied().unwrap_or_default() > 1 {
            let idx = occurrence.entry(sanitized.clone()).or_insert(0);
            *idx += 1;
            format!("{} [{}]", sanitized, idx)
        } else {
            sanitized
        };

        if final_name != node.name {
            renamed.push(RenameRecord {
                identity_key: node.identity_key.clone(),
                old_name: node.name.clone(),
                new_name: final_name.clone(),
            });
            node.apply_name(final_name);
        }
    }

    RenameResult { nodes, renamed }
}

fn sanitize_name(raw: &str) -> String {
    let mut output = String::new();
    let mut previous_was_space = false;

    for ch in raw.trim().chars() {
        if ch.is_control() {
            continue;
        }

        if ch.is_whitespace() {
            if !previous_was_space {
                output.push(' ');
                previous_was_space = true;
            }
        } else {
            output.push(ch);
            previous_was_space = false;
        }
    }

    if output.is_empty() {
        "unnamed-node".to_string()
    } else {
        output
    }
}
