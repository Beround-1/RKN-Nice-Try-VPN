#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod bandwidth;
mod config;
mod icon;
mod models;
mod parser;
mod server;
mod singbox;
mod themes;
mod tray;
mod vpn_engine;
mod window;

use std::sync::{Arc, RwLock};

use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::{
    bandwidth::BandwidthTracker,
    config::AppConfig,
    vpn_engine::{VpnEngine, ensure_clean_exit_proxy},
};

fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("aether_vpn=info,warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    // Ensure clean proxy state on startup if previous instance terminated uncleanly
    ensure_clean_exit_proxy();

    let config = Arc::new(RwLock::new(AppConfig::load()));
    let bandwidth = Arc::new(BandwidthTracker::load());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let _guard = runtime.enter();
    let engine = VpnEngine::new(Arc::clone(&config), Arc::clone(&bandwidth));
    let port = runtime.block_on(server::start_server(
        Arc::clone(&config),
        engine.clone(),
        Arc::clone(&bandwidth),
    ))?;

    info!(port, "Aether VPN HTTP server bound cleanly");
    window::run_app(port, config, engine.clone(), runtime.handle().clone())?;
    engine.shutdown();
    ensure_clean_exit_proxy();
    Ok(())
}
