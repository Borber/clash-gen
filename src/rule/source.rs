use anyhow::{Context, Result, bail};
use url::Url;

use super::ast::RuleSource;

pub fn parse_rule_source(raw: &str) -> Result<RuleSource> {
    if let Some(url) = rewrite_legacy_borber_rule(raw.trim()) {
        return Ok(RuleSource::RemoteClashClassicYaml { url });
    }

    if let Some(url) = raw.strip_prefix("clash-classic:") {
        return Ok(RuleSource::RemoteClashClassicYaml {
            url: validate_remote_url(url.trim())?,
        });
    }

    if let Some(country_code) = raw.strip_prefix("[]GEOIP,") {
        return Ok(RuleSource::GeoIp {
            country_code: country_code.trim().to_string(),
        });
    }

    if raw.trim() == "[]FINAL" {
        return Ok(RuleSource::Final);
    }

    Ok(RuleSource::RemoteList {
        url: validate_remote_url(raw.trim())?,
    })
}

fn validate_remote_url(raw: &str) -> Result<String> {
    let url = Url::parse(raw).with_context(|| format!("invalid remote rule url: {raw}"))?;

    if !matches!(url.scheme(), "http" | "https") {
        bail!("remote rule url must use http or https: {raw}");
    }

    Ok(raw.to_string())
}

fn rewrite_legacy_borber_rule(raw: &str) -> Option<String> {
    match raw {
        "https://raw.githubusercontent.com/Borber/ClashRule/main/Rule/Inside.list" => Some(
            "https://raw.githubusercontent.com/Borber/ClashRule/main/Rule/Inside.yaml".to_string(),
        ),
        "https://raw.githubusercontent.com/Borber/ClashRule/main/Rule/Outside.list" => Some(
            "https://raw.githubusercontent.com/Borber/ClashRule/main/Rule/Outside.yaml".to_string(),
        ),
        _ => None,
    }
}
