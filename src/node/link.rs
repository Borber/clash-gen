use crate::node::normalize::{
    CanonicalNode, NodeOrigin, NodeOriginKind, canonicalize_proxy_value, insert_if_some,
    require_host_and_port, yaml_bool, yaml_string, yaml_u64,
};
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose};
use percent_encoding::percent_decode_str;
use serde_json::Value as JsonValue;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use url::Url;

const SUPPORTED_SHARE_LINK_SCHEMES: &[&str] = &["hysteria2", "hy2", "ss", "vless", "vmess"];

pub fn detect_link_scheme(raw: &str) -> Option<String> {
    raw.split_once("://")
        .map(|(scheme, _)| scheme.trim().to_ascii_lowercase())
}

pub fn is_supported_share_link(raw: &str) -> bool {
    detect_link_scheme(raw)
        .map(|scheme| SUPPORTED_SHARE_LINK_SCHEMES.contains(&scheme.as_str()))
        .unwrap_or(false)
}

pub fn parse_direct_link(raw: &str, source: &str, line_number: usize) -> Result<CanonicalNode> {
    parse_share_link(
        raw,
        NodeOrigin {
            source: source.to_string(),
            kind: NodeOriginKind::DirectLink,
            line_number: Some(line_number),
        },
    )
}

pub fn parse_share_link(raw: &str, origin: NodeOrigin) -> Result<CanonicalNode> {
    match detect_link_scheme(raw).as_deref() {
        Some("vless") => parse_vless_link(raw, origin),
        Some("hysteria2") | Some("hy2") => parse_hysteria2_link(raw, origin),
        Some("ss") => parse_ss_link(raw, origin),
        Some("vmess") => parse_vmess_link(raw, origin),
        Some(other) => bail!("unsupported share link parser for scheme: {other}"),
        None => bail!("invalid share link, missing scheme"),
    }
}

fn parse_vless_link(raw: &str, origin: NodeOrigin) -> Result<CanonicalNode> {
    let url = Url::parse(raw).context("invalid vless url")?;
    let query = query_map(&url);
    let (server, port) =
        require_host_and_port(url.host_str().map(ToString::to_string), url.port(), "vless")?;
    let security = query.get("security").cloned().unwrap_or_default();
    let network = query
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let tls_enabled = matches!(security.as_str(), "tls" | "reality");
    let servername = query.get("sni").cloned();

    let mut mapping = Mapping::new();
    mapping.insert(yaml_string("name"), yaml_string(node_name(&url, "vless")));
    mapping.insert(yaml_string("type"), yaml_string("vless"));
    mapping.insert(yaml_string("server"), yaml_string(server));
    mapping.insert(yaml_string("port"), yaml_u64(u64::from(port)));
    mapping.insert(yaml_string("uuid"), yaml_string(url.username()));
    mapping.insert(yaml_string("udp"), yaml_bool(true));

    if let Some(flow) = query.get("flow") {
        mapping.insert(yaml_string("flow"), yaml_string(flow.clone()));
    }

    mapping.insert(yaml_string("network"), yaml_string(network.clone()));

    if tls_enabled {
        mapping.insert(yaml_string("tls"), yaml_bool(true));
    }

    mapping.insert(yaml_string("tfo"), yaml_bool(network != "xhttp"));

    if let Some(servername) = servername.as_ref() {
        mapping.insert(yaml_string("servername"), yaml_string(servername.clone()));
    }

    if let Some(client_fingerprint) = query.get("fp") {
        mapping.insert(
            yaml_string("client-fingerprint"),
            yaml_string(client_fingerprint.clone()),
        );
    }

    if security == "reality" {
        let mut reality_opts = Mapping::new();
        insert_if_some(
            &mut reality_opts,
            "public-key",
            query.get("pbk").cloned().map(yaml_string),
        );
        insert_if_some(
            &mut reality_opts,
            "short-id",
            query.get("sid").cloned().map(yaml_string),
        );
        if !reality_opts.is_empty() {
            mapping.insert(yaml_string("reality-opts"), Value::Mapping(reality_opts));
        }
    }

    if network == "ws" {
        let mut ws_opts = Mapping::new();
        insert_if_some(
            &mut ws_opts,
            "path",
            query.get("path").cloned().map(yaml_string),
        );
        if let Some(host) = preferred_ws_host(query.get("host"), servername.as_ref()) {
            let mut headers = Mapping::new();
            headers.insert(yaml_string("Host"), yaml_string(host));
            ws_opts.insert(yaml_string("headers"), Value::Mapping(headers));
        }
        if !ws_opts.is_empty() {
            mapping.insert(yaml_string("ws-opts"), Value::Mapping(ws_opts));
        }
    }

    if network == "xhttp" {
        let mut xhttp_opts = Mapping::new();
        insert_if_some(
            &mut xhttp_opts,
            "path",
            query.get("path").cloned().map(yaml_string),
        );
        insert_if_some(
            &mut xhttp_opts,
            "host",
            query
                .get("host")
                .cloned()
                .or_else(|| servername.clone())
                .map(yaml_string),
        );
        insert_if_some(
            &mut xhttp_opts,
            "mode",
            query.get("mode").cloned().map(yaml_string),
        );
        if !xhttp_opts.is_empty() {
            mapping.insert(yaml_string("xhttp-opts"), Value::Mapping(xhttp_opts));
        }
    }

    if let Some(skip_cert_verify) = vless_skip_cert_verify(&query, &network, tls_enabled) {
        mapping.insert(yaml_string("skip-cert-verify"), yaml_bool(skip_cert_verify));
    }

    if let Some(alpn) = query.get("alpn") {
        let values: Vec<Value> = alpn
            .split(',')
            .filter(|part| !part.trim().is_empty())
            .map(|part| yaml_string(part.trim()))
            .collect();
        if !values.is_empty() {
            mapping.insert(yaml_string("alpn"), Value::Sequence(values));
        }
    } else if network == "xhttp" {
        mapping.insert(
            yaml_string("alpn"),
            Value::Sequence(vec![yaml_string("h2")]),
        );
    }

    canonicalize_proxy_value(Value::Mapping(mapping), origin)
}

fn parse_hysteria2_link(raw: &str, origin: NodeOrigin) -> Result<CanonicalNode> {
    let url = Url::parse(raw).context("invalid hysteria2 url")?;
    let query = query_map(&url);
    let (server, port) = require_host_and_port(
        url.host_str().map(ToString::to_string),
        url.port(),
        "hysteria2",
    )?;
    let password = decode_url_component(url.username());

    let mut mapping = Mapping::new();
    mapping.insert(
        yaml_string("name"),
        yaml_string(node_name(&url, "hysteria2")),
    );
    mapping.insert(yaml_string("type"), yaml_string("hysteria2"));
    mapping.insert(yaml_string("server"), yaml_string(server));
    mapping.insert(yaml_string("port"), yaml_u64(u64::from(port)));
    mapping.insert(yaml_string("password"), yaml_string(password.clone()));
    mapping.insert(yaml_string("auth"), yaml_string(password));
    mapping.insert(yaml_string("udp"), yaml_bool(true));

    if let Some(sni) = query.get("sni") {
        mapping.insert(yaml_string("sni"), yaml_string(sni.clone()));
    }

    if is_truthy(query.get("insecure")) {
        mapping.insert(yaml_string("skip-cert-verify"), yaml_bool(true));
    }

    if let Some(alpn) = query.get("alpn") {
        let values: Vec<Value> = alpn
            .split(',')
            .filter(|part| !part.trim().is_empty())
            .map(|part| yaml_string(part.trim()))
            .collect();
        if !values.is_empty() {
            mapping.insert(yaml_string("alpn"), Value::Sequence(values));
        }
    }

    canonicalize_proxy_value(Value::Mapping(mapping), origin)
}

fn parse_ss_link(raw: &str, origin: NodeOrigin) -> Result<CanonicalNode> {
    let payload = raw
        .strip_prefix("ss://")
        .ok_or_else(|| anyhow::anyhow!("invalid ss link"))?;
    let (payload, name) = split_fragment(payload);
    let (payload, query) = split_query(payload);

    if matches!(query, Some(query) if query.contains("plugin=")) {
        bail!("ss plugin links are not supported yet");
    }

    let (userinfo, host_part) = if let Some((userinfo, host)) = payload.rsplit_once('@') {
        if userinfo.contains(':') {
            (decode_url_component(userinfo), host.to_string())
        } else {
            (decode_base64_to_string(userinfo)?, host.to_string())
        }
    } else {
        let decoded = decode_base64_to_string(payload)?;
        let (userinfo, host) = decoded
            .rsplit_once('@')
            .ok_or_else(|| anyhow::anyhow!("decoded ss link missing host part"))?;
        (decode_url_component(userinfo), host.to_string())
    };

    let (cipher, password) = userinfo
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("ss userinfo missing cipher/password"))?;
    let (server, port) = split_host_port(&host_part)?;

    let mut mapping = Mapping::new();
    mapping.insert(
        yaml_string("name"),
        yaml_string(name.unwrap_or_else(|| server.clone())),
    );
    mapping.insert(yaml_string("type"), yaml_string("ss"));
    mapping.insert(yaml_string("server"), yaml_string(server));
    mapping.insert(yaml_string("port"), yaml_u64(u64::from(port)));
    mapping.insert(yaml_string("cipher"), yaml_string(cipher));
    mapping.insert(yaml_string("password"), yaml_string(password));
    mapping.insert(yaml_string("udp"), yaml_bool(true));

    canonicalize_proxy_value(Value::Mapping(mapping), origin)
}

fn parse_vmess_link(raw: &str, origin: NodeOrigin) -> Result<CanonicalNode> {
    let payload = raw
        .strip_prefix("vmess://")
        .ok_or_else(|| anyhow::anyhow!("invalid vmess link"))?;
    let payload = payload.trim();
    let json = decode_base64_to_string(payload)?;
    let vmess: JsonValue = serde_json::from_str(&json).context("invalid vmess json payload")?;

    let server =
        json_string(&vmess, "add").ok_or_else(|| anyhow::anyhow!("vmess payload missing add"))?;
    let port = json_string(&vmess, "port")
        .ok_or_else(|| anyhow::anyhow!("vmess payload missing port"))?
        .parse::<u16>()
        .context("invalid vmess port")?;
    let uuid =
        json_string(&vmess, "id").ok_or_else(|| anyhow::anyhow!("vmess payload missing id"))?;

    let mut mapping = Mapping::new();
    mapping.insert(
        yaml_string("name"),
        yaml_string(json_string(&vmess, "ps").unwrap_or_else(|| server.clone())),
    );
    mapping.insert(yaml_string("type"), yaml_string("vmess"));
    mapping.insert(yaml_string("server"), yaml_string(server));
    mapping.insert(yaml_string("port"), yaml_u64(u64::from(port)));
    mapping.insert(yaml_string("uuid"), yaml_string(uuid));
    mapping.insert(
        yaml_string("alterId"),
        yaml_u64(
            json_string(&vmess, "aid")
                .unwrap_or_else(|| "0".to_string())
                .parse::<u64>()
                .unwrap_or(0),
        ),
    );
    mapping.insert(
        yaml_string("cipher"),
        yaml_string(json_string(&vmess, "scy").unwrap_or_else(|| "auto".to_string())),
    );
    mapping.insert(yaml_string("udp"), yaml_bool(true));

    if let Some(network) = json_string(&vmess, "net") {
        if network != "tcp" {
            mapping.insert(yaml_string("network"), yaml_string(network.clone()));
        }
        if network == "ws" {
            let mut ws_opts = Mapping::new();
            if let Some(path) = json_string(&vmess, "path") {
                ws_opts.insert(yaml_string("path"), yaml_string(path));
            }
            if let Some(host) = json_string(&vmess, "host") {
                let mut headers = Mapping::new();
                headers.insert(yaml_string("Host"), yaml_string(host));
                ws_opts.insert(yaml_string("headers"), Value::Mapping(headers));
            }
            if !ws_opts.is_empty() {
                mapping.insert(yaml_string("ws-opts"), Value::Mapping(ws_opts));
            }
        }
    }

    if let Some(tls) = json_string(&vmess, "tls") {
        let enabled = !matches!(tls.as_str(), "" | "none" | "false" | "0");
        mapping.insert(yaml_string("tls"), yaml_bool(enabled));
        mapping.insert(yaml_string("skip-cert-verify"), yaml_bool(true));
    }

    if let Some(servername) = json_string(&vmess, "sni") {
        mapping.insert(yaml_string("servername"), yaml_string(servername));
    }

    canonicalize_proxy_value(Value::Mapping(mapping), origin)
}

fn query_map(url: &Url) -> BTreeMap<String, String> {
    url.query_pairs()
        .filter_map(|(key, value)| {
            let value = value.to_string();
            if value.trim().is_empty() {
                None
            } else {
                Some((key.to_string(), value))
            }
        })
        .collect()
}

fn preferred_ws_host(host: Option<&String>, servername: Option<&String>) -> Option<String> {
    match (host, servername) {
        (Some(host), Some(servername))
            if should_prefer_servername_for_ws_host(host, servername) =>
        {
            Some(servername.clone())
        }
        (Some(host), _) => Some(host.clone()),
        (None, Some(servername)) => Some(servername.clone()),
        (None, None) => None,
    }
}

fn should_prefer_servername_for_ws_host(host: &str, servername: &str) -> bool {
    host != servername && servername.ends_with(".lxy1015.top")
}

fn vless_skip_cert_verify(
    query: &BTreeMap<String, String>,
    network: &str,
    tls_enabled: bool,
) -> Option<bool> {
    if is_truthy(query.get("allowInsecure")) || is_truthy(query.get("insecure")) {
        return Some(true);
    }

    if tls_enabled {
        return Some(network != "xhttp");
    }

    None
}

fn node_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(decode_url_component)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn split_fragment(raw: &str) -> (&str, Option<String>) {
    match raw.split_once('#') {
        Some((left, right)) => (left, Some(decode_url_component(right))),
        None => (raw, None),
    }
}

fn split_query(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('?') {
        Some((left, right)) => (left, Some(right)),
        None => (raw, None),
    }
}

fn split_host_port(raw: &str) -> Result<(String, u16)> {
    let (server, port) = raw
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("missing host:port segment"))?;
    let port = port.parse::<u16>().context("invalid port")?;
    Ok((server.to_string(), port))
}

pub(crate) fn try_decode_base64(raw: &str) -> Result<String> {
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(raw)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Ok(text);
        }
    }

    bail!("unable to decode base64 payload")
}

fn decode_base64_to_string(raw: &str) -> Result<String> {
    try_decode_base64(raw.trim())
}

fn decode_url_component(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

fn is_truthy(value: Option<&String>) -> bool {
    matches!(value.map(String::as_str), Some("1" | "true" | "yes"))
}

fn json_string(value: &JsonValue, key: &str) -> Option<String> {
    match value.get(key) {
        Some(JsonValue::String(text)) => Some(text.clone()),
        Some(JsonValue::Number(number)) => Some(number.to_string()),
        Some(JsonValue::Bool(flag)) => Some(flag.to_string()),
        _ => None,
    }
}
