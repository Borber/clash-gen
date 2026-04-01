use crate::{build, config::AppConfig};
use anyhow::Result;
use axum::{Router, extract::State, http::StatusCode, response::IntoResponse, routing::get};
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
            tracing::info!(
                proxies = report.compiled_proxy_count,
                rules = report.compiled_rule_count,
                groups = report.compiled_group_count,
                bytes = report.output_bytes,
                "build completed"
            );
            (
                StatusCode::OK,
                [("content-type", "text/yaml; charset=utf-8")],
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
