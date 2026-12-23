#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod bandwidth;
mod config;
mod care;
mod free;
mod icon;
mod models;
mod mode;
mod parser;
mod server;
mod singbox;
mod themes;
mod tray;
mod updater;
mod vpn_engine;
mod window;
mod xray;
mod zapret;

use std::sync::{Arc, RwLock};

use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::{
    bandwidth::BandwidthTracker,
    config::AppConfig,
    models::UpdateBannerInfo,
    vpn_engine::{VpnEngine, ensure_clean_exit_proxy},
};

fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref()==Some("--zapret-worker") {
        return zapret::worker();
    }
    if care::watcher(){return Ok(())}
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("aether_vpn=info,warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let _instance=match mode::acquire(){
        Ok(file)=>file,
        Err(e)=>{rfd::MessageDialog::new().set_title("RKN, Nice Try VPN").set_description(e.to_string()).show();return Ok(())}
    };
    ensure_clean_exit_proxy();
    let mut cfg=AppConfig::load();
    let connect_on_start=match mode::startup(&mut cfg){
        Ok(connect)=>connect,
        Err(e)=>{rfd::MessageDialog::new().set_title("Режим VPN").set_description(e.to_string()).show();false}
    };
    care::start_watcher();
    let config = Arc::new(RwLock::new(cfg));
    let bandwidth = Arc::new(BandwidthTracker::load());
    let update_info: Arc<RwLock<Option<UpdateBannerInfo>>> = Arc::new(RwLock::new(None));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let _guard = runtime.enter();
    let engine = VpnEngine::new(Arc::clone(&config), Arc::clone(&bandwidth));

    let upd_slot = Arc::clone(&update_info);
    runtime.spawn(async move {
        loop {
            let _=updater::check(&upd_slot).await;
            tokio::time::sleep(std::time::Duration::from_secs(6*3600)).await;
        }
    });

    let port = runtime.block_on(server::start_server(
        Arc::clone(&config),
        engine.clone(),
        Arc::clone(&bandwidth),
        Arc::clone(&update_info),
    ))?;

    info!(port, "RKN, Nice Try VPN HTTP server bound cleanly");
    window::run_app(port, config, engine.clone(), runtime.handle().clone(),connect_on_start)?;
    engine.shutdown();
    ensure_clean_exit_proxy();
    Ok(())
}
