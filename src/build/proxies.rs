use crate::node::CanonicalNode;
use serde_yaml::Value;

pub fn compile_proxies(nodes: &[CanonicalNode]) -> Vec<Value> {
    nodes.iter().map(|node| node.config.clone()).collect()
}
