use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct CachePaths {
    pub body: PathBuf,
    pub metadata: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheMetadata {
    pub url: String,
    #[serde(default)]
    pub user_agent: Option<String>,
    pub fetched_at_unix: u64,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct CachedText {
    pub body: String,
    pub metadata: CacheMetadata,
}

pub fn cache_paths(root: &Path, namespace: &str, key: &str) -> CachePaths {
    let namespace_dir = root.join(namespace);
    CachePaths {
        body: namespace_dir.join(format!("{key}.txt")),
        metadata: namespace_dir.join(format!("{key}.json")),
    }
}

pub async fn read_cache(paths: &CachePaths) -> Result<Option<CachedText>> {
    let body = match tokio::fs::read_to_string(&paths.body).await {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read cache body: {}", paths.body.display()));
        }
    };

    let metadata_raw = tokio::fs::read_to_string(&paths.metadata)
        .await
        .with_context(|| {
            format!(
                "failed to read cache metadata: {}",
                paths.metadata.display()
            )
        })?;
    let metadata: CacheMetadata = serde_json::from_str(&metadata_raw).with_context(|| {
        format!(
            "failed to parse cache metadata: {}",
            paths.metadata.display()
        )
    })?;

    Ok(Some(CachedText { body, metadata }))
}

pub async fn write_cache(
    paths: &CachePaths,
    url: &str,
    body: &str,
    user_agent: &str,
) -> Result<()> {
    if let Some(parent) = paths.body.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create cache dir: {}", parent.display()))?;
    }

    let metadata = CacheMetadata {
        url: url.to_string(),
        user_agent: Some(user_agent.to_string()),
        fetched_at_unix: unix_now()?,
        sha256: sha256_hex(body),
    };

    tokio::fs::write(&paths.body, body)
        .await
        .with_context(|| format!("failed to write cache body: {}", paths.body.display()))?;
    tokio::fs::write(&paths.metadata, serde_json::to_vec_pretty(&metadata)?)
        .await
        .with_context(|| {
            format!(
                "failed to write cache metadata: {}",
                paths.metadata.display()
            )
        })?;

    Ok(())
}

pub fn is_fresh(metadata: &CacheMetadata, ttl_secs: u64) -> Result<bool> {
    Ok(unix_now()? <= metadata.fetched_at_unix.saturating_add(ttl_secs))
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn sha256_hex(body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
