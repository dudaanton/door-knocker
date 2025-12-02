use clap::Parser;
use std::path::PathBuf;

mod config;
mod jti_store;
mod jwt;
mod scheduler;
mod server;
mod ufw;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "/etc/door-knocker/config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    tracing::info!("Starting Door Knocker...");
    tracing::info!("Loading config from: {:?}", args.config);

    let config = config::Config::load(&args.config)?;
    tracing::info!("Config loaded successfully");
    tracing::info!("Server will bind to: {}", config.server.bind);
    tracing::info!("UFW rule TTL: {} seconds", config.ufw.rule_ttl_seconds);
    tracing::info!("Loaded {} access tokens", config.tokens.len());

    server::run(config).await?;

    Ok(())
}
