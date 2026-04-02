use crate::{
    build,
    config::{AppConfig, ServerConfig},
};
use anyhow::Result;
use axum::{
    Router,
    extract::State,
    http::{
        HeaderMap, HeaderName, HeaderValue, StatusCode,
        header::{self, CONTENT_DISPOSITION},
    },
    response::IntoResponse,
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::sync::Arc;

pub async fn serve() -> Result<()> {
    let config = AppConfig::load_from_file("settings.yaml")?;
    config.validate_for_build()?;

    let listen_addr = config.server.listen.clone();
    let subscription_path = format!("/{}", config.server.token);
    let state = Arc::new(config);

    let app = Router::new()
        .route(&subscription_path, get(handle_subscription))
        .fallback(handle_fallback)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    tracing::info!("listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;

    Ok(())
}

async fn handle_subscription(State(config): State<Arc<AppConfig>>) -> impl IntoResponse {
    match build::run_build(&config).await {
        Ok(state) => {
            let report = state.report();
            let headers = build_subscription_headers(&config.server);
            tracing::info!(
                proxies = report.compiled_proxy_count,
                rules = report.compiled_rule_count,
                groups = report.compiled_group_count,
                bytes = report.output_bytes,
                "build completed"
            );
            (
                StatusCode::OK,
                headers,
                state.render_result.content,
            )
                .into_response()
        }
        Err(error) => {
            tracing::error!("build failed: {error:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("build failed: {error:#}"),
            )
                .into_response()
        }
    }
}

async fn handle_fallback() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, "fuck off")
}

fn build_subscription_headers(server: &ServerConfig) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/yaml; charset=utf-8"),
    );

    let title = profile_title(server);
    let filename = profile_filename(server, &title);

    insert_header(
        &mut headers,
        CONTENT_DISPOSITION,
        &content_disposition_value(&filename),
    );
    insert_header(
        &mut headers,
        HeaderName::from_static("profile-title"),
        &profile_title_header_value(&title),
    );

    if let Some(hours) = server.profile_update_interval_hours {
        insert_header(
            &mut headers,
            HeaderName::from_static("profile-update-interval"),
            &hours.to_string(),
        );
    }

    headers
}

fn profile_title(server: &ServerConfig) -> String {
    non_empty(server.profile_title.as_deref())
        .unwrap_or("subscription")
        .to_string()
}

fn profile_filename(server: &ServerConfig, title: &str) -> String {
    let configured = non_empty(server.profile_filename.as_deref())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{title}.yaml"));

    ensure_yaml_extension(&configured)
}

fn profile_title_header_value(title: &str) -> String {
    if title.is_ascii() {
        title.to_string()
    } else {
        format!("base64:{}", BASE64_STANDARD.encode(title))
    }
}

fn content_disposition_value(filename: &str) -> String {
    let fallback = ascii_filename_fallback(filename);
    let encoded = utf8_percent_encode(filename, NON_ALPHANUMERIC).to_string();

    format!(
        "attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"
    )
}

fn ascii_filename_fallback(filename: &str) -> String {
    let sanitized = filename
        .chars()
        .map(|ch| match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' => ch,
            _ => '_',
        })
        .collect::<String>();

    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        "subscription.yaml".to_string()
    } else {
        sanitized
    }
}

fn ensure_yaml_extension(filename: &str) -> String {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        filename.to_string()
    } else {
        format!("{filename}.yaml")
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn insert_header(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}
