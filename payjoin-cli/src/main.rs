use anyhow::Result;
use app::config::Config;
use app::App as AppTrait;
use clap::Parser;
use cli::{Cli, Commands};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::EnvFilter;

#[cfg(feature = "v2")]
use crate::db::v2::SessionId;

mod app;
mod cli;
mod db;

#[cfg(not(any(feature = "v1", feature = "v2")))]
compile_error!("At least one of the features ['v1', 'v2'] must be enabled");

#[tokio::main]
async fn main() -> Result<()> {
    install_crypto_provider()?;

    let env_filter =
        EnvFilter::builder().with_default_directive(LevelFilter::INFO.into()).from_env_lossy();
    tracing_subscriber::fmt().with_target(true).with_level(true).with_env_filter(env_filter).init();

    let cli = Cli::parse();
    let config = Config::new(&cli)?;

    // Each command builds only what it uses. Building an App connects to
    // bitcoind, so commands that only read the database open it directly.
    match &cli.command {
        Commands::Send { bip21, fee_rate } => {
            build_app(&cli, config).await?.send_payjoin(bip21, *fee_rate).await?;
        }
        Commands::Receive { amount, .. } => {
            build_app(&cli, config).await?.receive_payjoin(*amount).await?;
        }
        #[cfg(feature = "v2")]
        Commands::Resume { session_id } => {
            let session_id = match session_id {
                Some(s) => Some(SessionId(
                    s.parse().map_err(|e| anyhow::anyhow!("Invalid session ID UUID: {e}"))?,
                )),
                None => None,
            };
            build_app(&cli, config).await?.resume_payjoins(session_id).await?;
        }
        #[cfg(feature = "v2")]
        Commands::History => {
            app::v2::history(&open_database(&config)?)?;
        }
        #[cfg(feature = "v2")]
        Commands::RelayStats => {
            app::v2::relay_stats(&open_database(&config)?)?;
        }
        #[cfg(feature = "v2")]
        Commands::Cancel { session_id, no_broadcast, role } => {
            let session_id = SessionId(
                session_id.parse().map_err(|e| anyhow::anyhow!("Invalid session ID UUID: {e}"))?,
            );
            build_app(&cli, config).await?.cancel(session_id, *no_broadcast, *role).await?;
        }
    };

    Ok(())
}

/// Install aws-lc-rs as the process-wide rustls `CryptoProvider`.
///
/// aws-lc-rs offers the hybrid post-quantum X25519MLKEM768 key exchange.
/// bitreq also enables ring, so rustls cannot pick a provider on its own.
/// reqwest, bitreq and the v1 TLS server all use this process-wide default,
/// and reqwest has no provider of its own to fall back to.
fn install_crypto_provider() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a rustls CryptoProvider was already installed"))
}

/// Open the database without connecting to bitcoind.
#[cfg(feature = "v2")]
fn open_database(config: &Config) -> Result<std::sync::Arc<db::Database>> {
    Ok(std::sync::Arc::new(db::Database::create(&config.db_path)?))
}

/// Build the App for the selected protocol version, which connects to
/// bitcoind.
async fn build_app(cli: &Cli, config: Config) -> Result<Box<dyn AppTrait>> {
    #[allow(clippy::if_same_then_else)]
    let app: Box<dyn AppTrait> = if cli.flags.bip78 {
        #[cfg(feature = "v1")]
        {
            Box::new(crate::app::v1::App::new(config).await?)
        }
        #[cfg(not(feature = "v1"))]
        {
            anyhow::bail!(
                "BIP78 (v1) support is not enabled in this build. Recompile with --features v1"
            )
        }
    } else if cli.flags.bip77 {
        #[cfg(feature = "v2")]
        {
            Box::new(crate::app::v2::App::new(config).await?)
        }
        #[cfg(not(feature = "v2"))]
        {
            anyhow::bail!(
                "BIP77 (v2) support is not enabled in this build. Recompile with --features v2"
            )
        }
    } else {
        #[cfg(feature = "v2")]
        {
            Box::new(crate::app::v2::App::new(config).await?)
        }
        #[cfg(all(feature = "v1", not(feature = "v2")))]
        {
            Box::new(crate::app::v1::App::new(config).await?)
        }
        #[cfg(not(any(feature = "v1", feature = "v2")))]
        {
            anyhow::bail!("No valid version available - must compile with v1 or v2 feature")
        }
    };
    Ok(app)
}
