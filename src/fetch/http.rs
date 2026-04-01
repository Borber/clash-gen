use crate::config::CacheConfig;
use anyhow::{Context, Result};
use reqwest::Client;
use sha2::{Digest, Sha256};

use super::cache;

const DEFAULT_USER_AGENT: &str = "Shadowrocket";

#[derive(Debug, Clone, Copy)]
pub enum CacheNamespace {
    Subscription,
    Rule,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FetchResult {
    pub url: String,
    pub user_agent: String,
    pub body: String,
    pub bytes: usize,
    pub from_cache: bool,
    pub stale: bool,
}

#[derive(Clone)]
pub struct RemoteFetcher {
    client: Client,
    cache: CacheConfig,
    user_agent: String,
}

impl RemoteFetcher {
    pub fn new(cache: CacheConfig) -> Result<Self> {
        let user_agent = DEFAULT_USER_AGENT.to_string();
        let client = Client::builder()
            .user_agent(user_agent.clone())
            .build()
            .context("failed to build reqwest client")?;

        Ok(Self {
            client,
            cache,
            user_agent,
        })
    }

    pub async fn fetch_text(&self, url: &str, namespace: CacheNamespace) -> Result<FetchResult> {
        let user_agent = &self.user_agent;
        let key = url_hash(url, user_agent);
        let paths = cache::cache_paths(&self.cache.dir, namespace.as_dir_name(), &key);
        let ttl_secs = namespace.ttl_secs(&self.cache);
        let cached = cache::read_cache(&paths).await?;

        if let Some(entry) = cached.as_ref()
            && cache::is_fresh(&entry.metadata, ttl_secs)?
        {
            return Ok(FetchResult {
                url: url.to_string(),
                user_agent: user_agent.to_string(),
                bytes: entry.body.len(),
                body: entry.body.clone(),
                from_cache: true,
                stale: false,
            });
        }

        let refresh_attempt: Result<String> = async {
            let response = self
                .client
                .get(url)
                .send()
                .await
                .with_context(|| format!("remote fetch failed: {url}"))?;
            let response = response
                .error_for_status()
                .with_context(|| format!("remote fetch returned non-success status: {url}"))?;
            let body = response
                .text()
                .await
                .with_context(|| format!("failed to read response body: {url}"))?;
            cache::write_cache(&paths, url, &body, user_agent).await?;
            Ok(body)
        }
        .await;

        match refresh_attempt {
            Ok(body) => Ok(FetchResult {
                url: url.to_string(),
                user_agent: user_agent.to_string(),
                bytes: body.len(),
                body,
                from_cache: false,
                stale: false,
            }),
            Err(error) if self.cache.stale_if_error => {
                if let Some(entry) = cached {
                    tracing::warn!(url, user_agent, error = %error, "remote fetch failed, falling back to stale cache");
                    return Ok(FetchResult {
                        url: url.to_string(),
                        user_agent: user_agent.to_string(),
                        bytes: entry.body.len(),
                        body: entry.body,
                        from_cache: true,
                        stale: true,
                    });
                }

                Err(error)
                    .with_context(|| format!("remote fetch failed and no cache available: {url}"))
            }
            Err(error) => Err(error).with_context(|| format!("remote fetch failed: {url}")),
        }
    }
}

impl CacheNamespace {
    fn as_dir_name(self) -> &'static str {
        match self {
            Self::Subscription => "subscriptions",
            Self::Rule => "rules",
        }
    }

    fn ttl_secs(self, cache: &CacheConfig) -> u64 {
        match self {
            Self::Subscription => cache.subscription_ttl_secs,
            Self::Rule => cache.rule_ttl_secs,
        }
    }
}

fn url_hash(url: &str, user_agent: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hasher.update([0]);
    hasher.update(user_agent.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
