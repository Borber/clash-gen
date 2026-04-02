use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub input: InputConfig,
    pub template: TemplateConfig,
    pub cache: CacheConfig,
    pub server: ServerConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen: String,
    pub token: String,
    pub profile_title: Option<String>,
    pub profile_filename: Option<String>,
    pub profile_update_interval_hours: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InputConfig {
    pub base_file: PathBuf,
    pub rule_config: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TemplateConfig {
    pub static_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    pub dir: PathBuf,
    pub subscription_ttl_secs: u64,
    pub rule_ttl_secs: u64,
    pub stale_if_error: bool,
}

impl AppConfig {
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let mut config: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse config file: {}", path.display()))?;

        config.resolve_paths(base_dir);
        Ok(config)
    }

    fn resolve_paths(&mut self, base_dir: &Path) {
        self.input.base_file = resolve_path(base_dir, &self.input.base_file);
        self.template.static_file = resolve_path(base_dir, &self.template.static_file);
        self.cache.dir = resolve_path(base_dir, &self.cache.dir);
    }

    pub fn validate_for_build(&self) -> Result<()> {
        if !self.input.base_file.exists() {
            bail!(
                "base file does not exist: {}",
                self.input.base_file.display()
            );
        }

        if !self.template.static_file.exists() {
            bail!(
                "static template does not exist: {}",
                self.template.static_file.display()
            );
        }

        self.validate_rule_config_url()?;
        self.validate_server_config()?;
        Ok(())
    }

    fn validate_server_config(&self) -> Result<()> {
        if self.server.profile_update_interval_hours == Some(0) {
            bail!("server.profile_update_interval_hours must be greater than 0")
        }

        Ok(())
    }

    fn validate_rule_config_url(&self) -> Result<()> {
        let url = Url::parse(&self.input.rule_config)
            .with_context(|| format!("invalid rule_config url: {}", self.input.rule_config))?;

        if !matches!(url.scheme(), "http" | "https") {
            bail!(
                "rule_config must use http or https: {}",
                self.input.rule_config
            );
        }

        Ok(())
    }
}

fn resolve_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}
