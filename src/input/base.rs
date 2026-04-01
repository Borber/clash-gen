use crate::node::{link, subscription};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize)]
pub struct BaseDocument {
    pub file: PathBuf,
    pub direct_links: Vec<BaseEntry>,
    pub subscription_urls: Vec<BaseEntry>,
    pub unknown_lines: Vec<UnknownBaseEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaseEntry {
    pub line_number: usize,
    pub raw: String,
    pub scheme: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnknownBaseEntry {
    pub line_number: usize,
    pub raw: String,
}

pub fn parse_base_file(path: &Path) -> Result<BaseDocument> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read base file: {}", path.display()))?;

    let mut document = BaseDocument {
        file: path.to_path_buf(),
        direct_links: Vec::new(),
        subscription_urls: Vec::new(),
        unknown_lines: Vec::new(),
    };

    for (index, line) in raw.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if subscription::is_subscription_url(trimmed) {
            let scheme =
                subscription::subscription_scheme(trimmed).unwrap_or_else(|| "https".to_string());
            document.subscription_urls.push(BaseEntry {
                line_number,
                raw: trimmed.to_string(),
                scheme,
            });
            continue;
        }

        if let Some(scheme) = link::detect_link_scheme(trimmed)
            && link::is_supported_share_link(trimmed)
        {
            document.direct_links.push(BaseEntry {
                line_number,
                raw: trimmed.to_string(),
                scheme,
            });
            continue;
        }

        document.unknown_lines.push(UnknownBaseEntry {
            line_number,
            raw: trimmed.to_string(),
        });
    }

    Ok(document)
}
