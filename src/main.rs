mod app;
mod build;
mod config;
mod fetch;
mod input;
mod merge;
mod node;
mod render;
mod rule;
mod verify;

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("clash_gen=info"));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .without_time()
        .init();

    app::serve().await
}
