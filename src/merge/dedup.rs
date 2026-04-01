use crate::node::CanonicalNode;
use crate::node::normalize::NodeOriginKind;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateRecord {
    pub identity_key: String,
    pub kept_name: String,
    pub kept_source: String,
    pub dropped_name: String,
    pub dropped_source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DedupResult {
    pub kept_nodes: Vec<CanonicalNode>,
    pub dropped: Vec<DuplicateRecord>,
}

pub fn dedup_nodes(
    nodes: Vec<CanonicalNode>,
    source_order: &HashMap<String, usize>,
) -> DedupResult {
    let mut winners: HashMap<String, usize> = HashMap::new();
    let mut kept_nodes: Vec<CanonicalNode> = Vec::new();
    let mut dropped = Vec::new();

    for node in nodes {
        let identity_key = node.identity_key.clone();
        if let Some(existing_index) = winners.get(&identity_key).copied() {
            let existing = &kept_nodes[existing_index];
            if should_replace(existing, &node, source_order) {
                dropped.push(DuplicateRecord {
                    identity_key: identity_key.clone(),
                    kept_name: node.name.clone(),
                    kept_source: node.origin.source.clone(),
                    dropped_name: existing.name.clone(),
                    dropped_source: existing.origin.source.clone(),
                });
                kept_nodes[existing_index] = node;
            } else {
                dropped.push(DuplicateRecord {
                    identity_key,
                    kept_name: existing.name.clone(),
                    kept_source: existing.origin.source.clone(),
                    dropped_name: node.name.clone(),
                    dropped_source: node.origin.source.clone(),
                });
            }
        } else {
            let next_index = kept_nodes.len();
            winners.insert(identity_key, next_index);
            kept_nodes.push(node);
        }
    }

    DedupResult {
        kept_nodes,
        dropped,
    }
}

fn should_replace(
    current: &CanonicalNode,
    candidate: &CanonicalNode,
    source_order: &HashMap<String, usize>,
) -> bool {
    let current_direct = matches!(current.origin.kind, NodeOriginKind::DirectLink);
    let candidate_direct = matches!(candidate.origin.kind, NodeOriginKind::DirectLink);

    if current_direct != candidate_direct {
        return candidate_direct;
    }

    let current_order = source_rank(current, source_order);
    let candidate_order = source_rank(candidate, source_order);
    if current_order != candidate_order {
        return candidate_order < current_order;
    }

    let current_richness = current.richness_score();
    let candidate_richness = candidate.richness_score();
    if current_richness != candidate_richness {
        return candidate_richness > current_richness;
    }

    false
}

fn source_rank(node: &CanonicalNode, source_order: &HashMap<String, usize>) -> usize {
    match node.origin.kind {
        NodeOriginKind::DirectLink => node.origin.line_number.unwrap_or(usize::MAX),
        _ => source_order
            .get(&node.origin.source)
            .copied()
            .unwrap_or(usize::MAX),
    }
}
