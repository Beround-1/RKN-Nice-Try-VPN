use std::path::PathBuf;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use tracing::warn;

/// Persistent application settings stored in the user's configuration directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AppConfig {
    pub language: String,
    pub theme: String,
    pub dark_mode: bool,
    pub glass_effect: bool,
    pub glass_opacity: f32,
    pub close_to_tray: bool,
    pub chart_style: String,
    pub progress_palette: String,
    pub custom_dl_start: String,
    pub custom_dl_mid: String,
    pub custom_dl_end: String,
    pub custom_seed_start: String,
    pub custom_seed_end: String,

    // VPN core & routing settings
    pub vpn_mode: String,        // "system_proxy" | "tun"
    pub routing_profile: String, // "smart_ru" | "global" | "gaming" | "custom"
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub kill_switch: bool,
    pub dns_protect: bool,
    pub dns_remote: String,
    pub dns_local: String,
    pub block_ads: bool,
    pub auto_connect: bool,
    pub allow_lan: bool,
    pub tun_mtu: u16,
    pub tun_stack: String,
    pub custom_bypass_domains: Vec<String>,
    pub custom_proxy_domains: Vec<String>,
    pub custom_bypass_apps: Vec<String>,
    pub custom_proxy_apps: Vec<String>,
    pub selected_server_id: Option<String>,
    pub auto_failover: bool,
    pub autostart_windows: bool,
    pub autostart_elevated: bool,
    pub sort_mode: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: "ru".to_string(),
            theme: "aether_dark".to_string(),
            dark_mode: true,
            glass_effect: true,
            glass_opacity: 0.82,
            close_to_tray: true,
            chart_style: "strings".to_string(),
            progress_palette: "cosmic".to_string(),
            custom_dl_start: "#a855f7".to_string(),
            custom_dl_mid: "#3b82f6".to_string(),
            custom_dl_end: "#22d3ee".to_string(),
            custom_seed_start: "#10b981".to_string(),
            custom_seed_end: "#34d399".to_string(),
            vpn_mode: "system_proxy".to_string(),
            routing_profile: "global".to_string(),
            mixed_port: 10808,
            clash_api_port: 19090,
            kill_switch: false,
            dns_protect: true,
            dns_remote: "https://1.1.1.1/dns-query".to_string(),
            dns_local: "77.88.8.8".to_string(),
            block_ads: true,
            auto_connect: false,
            allow_lan: false,
            tun_mtu: 9000,
            tun_stack: "mixed".to_string(),
            custom_bypass_domains: vec!["localhost".to_string(), "*.local".to_string()],
            custom_proxy_domains: Vec::new(),
            custom_bypass_apps: Vec::new(),
            custom_proxy_apps: Vec::new(),
            selected_server_id: None,
            auto_failover: true,
            autostart_windows: false,
            autostart_elevated: false,
            sort_mode: "default".to_string(),
        }
    }
}

impl AppConfig {
    /// Returns true if the currently selected theme has a dark palette.
    pub fn is_dark_theme(&self) -> bool {
        crate::themes::theme(&self.theme).map_or(self.theme != "flat_light", |t| t.dark)
    }

    /// Solid fallback background RGBA matching the selected theme.
    pub fn theme_solid_bg(&self) -> (u8, u8, u8, u8) {
        if let Some(theme) = crate::themes::theme(&self.theme) {
            let (r, g, b) = theme.background;
            return (r, g, b, 255);
        }
        (10, 12, 20, 255)
    }

    /// Loads config from disk or initializes defaults if missing/corrupt.
    pub fn load() -> Self {
        let path = config_file_path();
        if let Ok(bytes) = std::fs::read(&path) {
            match serde_json::from_slice::<Self>(&bytes) {
                Ok(mut cfg) => {
                    cfg.sanitize();
                    return cfg;
                }
                Err(err) => {
                    warn!(error = %err, "Failed to parse Aether VPN config; resetting defaults");
                }
            }
        }
        let mut cfg=std::fs::read(path.with_extension("previous.json")).ok()
            .and_then(|b|serde_json::from_slice::<Self>(&b).ok()).unwrap_or_default();
        cfg.sanitize();
        let _ = cfg.save();
        cfg
    }

    /// Saves config atomically to disk.
    pub fn save(&self) -> anyhow::Result<()> {
        let path = config_file_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        save_with_backup(&path,json.as_bytes())?;
        Ok(())
    }

    /// Clamps numeric fields and normalizes enum strings.
    pub fn sanitize(&mut self) {
        if !matches!(self.language.as_str(), "en" | "ru" | "fr") {
            self.language = "ru".to_string();
        }
        if crate::themes::theme(&self.theme).is_none() {
            self.theme = "aether_dark".to_string();
        }
        self.dark_mode = self.is_dark_theme();
        self.glass_opacity = self.glass_opacity.clamp(0.40, 1.0);
        if !matches!(
            self.chart_style.as_str(),
            "strings" | "bars" | "aurora" | "harmonic" | "spline"
        ) {
            self.chart_style = "strings".to_string();
        }
        if !matches!(
            self.progress_palette.as_str(),
            "cosmic" | "sunset" | "emerald" | "gold" | "neon" | "custom"
        ) {
            self.progress_palette = "cosmic".to_string();
        }
        if !matches!(self.vpn_mode.as_str(), "system_proxy" | "tun") {
            self.vpn_mode = "system_proxy".to_string();
        }
        if !matches!(
            self.routing_profile.as_str(),
            "smart_ru" | "global" | "gaming" | "custom"
        ) {
            self.routing_profile = "smart_ru".to_string();
        }
        if self.mixed_port < 1024 {
            self.mixed_port = 10808;
        }
        if self.clash_api_port < 1024 || self.clash_api_port == self.mixed_port {
            self.clash_api_port = 19090;
        }
        if self.tun_mtu < 1280 {
            self.tun_mtu = 9000;
        }
        if !matches!(self.tun_stack.as_str(), "system" | "gvisor" | "mixed") {
            self.tun_stack = "mixed".to_string();
        }
        if self.dns_remote.trim().is_empty() {
            self.dns_remote = "https://1.1.1.1/dns-query".to_string();
        }
        if self.dns_local.trim().is_empty() {
            self.dns_local = "77.88.8.8".to_string();
        }
        if !matches!(
            self.sort_mode.as_str(),
            "default" | "ping" | "name" | "protocol"
        ) {
            self.sort_mode = "default".to_string();
        }
    }
}

/// Partial update payload received from `POST /api/settings`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AppConfigPatch {
    pub language: Option<String>,
    pub theme: Option<String>,
    pub glass_effect: Option<bool>,
    pub glass_opacity: Option<f32>,
    pub close_to_tray: Option<bool>,
    pub chart_style: Option<String>,
    pub progress_palette: Option<String>,
    pub custom_dl_start: Option<String>,
    pub custom_dl_mid: Option<String>,
    pub custom_dl_end: Option<String>,
    pub custom_seed_start: Option<String>,
    pub custom_seed_end: Option<String>,
    pub vpn_mode: Option<String>,
    pub routing_profile: Option<String>,
    pub mixed_port: Option<u16>,
    pub clash_api_port: Option<u16>,
    pub kill_switch: Option<bool>,
    pub dns_protect: Option<bool>,
    pub dns_remote: Option<String>,
    pub dns_local: Option<String>,
    pub block_ads: Option<bool>,
    pub auto_connect: Option<bool>,
    pub allow_lan: Option<bool>,
    pub tun_mtu: Option<u16>,
    pub tun_stack: Option<String>,
    pub custom_bypass_domains: Option<Vec<String>>,
    pub custom_proxy_domains: Option<Vec<String>>,
    pub custom_bypass_apps: Option<Vec<String>>,
    pub custom_proxy_apps: Option<Vec<String>>,
    pub selected_server_id: Option<Option<String>>,
    pub auto_failover: Option<bool>,
    pub autostart_windows: Option<bool>,
    pub autostart_elevated: Option<bool>,
    pub sort_mode: Option<String>,
}

impl AppConfig {
    /// Applies a partial patch and returns whether native window/theme properties changed.
    pub fn apply_patch(&mut self, patch: AppConfigPatch) -> bool {
        let mut window_visuals_changed = false;
        if let Some(v) = patch.language {
            self.language = v;
        }
        if let Some(v) = patch.theme
            && v != self.theme
        {
            self.theme = v;
            window_visuals_changed = true;
        }
        if let Some(v) = patch.glass_effect
            && v != self.glass_effect
        {
            self.glass_effect = v;
            window_visuals_changed = true;
        }
        if let Some(v) = patch.glass_opacity {
            self.glass_opacity = v;
        }
        if let Some(v) = patch.close_to_tray {
            self.close_to_tray = v;
        }
        if let Some(v) = patch.chart_style {
            self.chart_style = v;
        }
        if let Some(v) = patch.progress_palette {
            self.progress_palette = v;
        }
        if let Some(v) = patch.custom_dl_start {
            self.custom_dl_start = v;
        }
        if let Some(v) = patch.custom_dl_mid {
            self.custom_dl_mid = v;
        }
        if let Some(v) = patch.custom_dl_end {
            self.custom_dl_end = v;
        }
        if let Some(v) = patch.custom_seed_start {
            self.custom_seed_start = v;
        }
        if let Some(v) = patch.custom_seed_end {
            self.custom_seed_end = v;
        }
        if let Some(v) = patch.vpn_mode {
            self.vpn_mode = v;
        }
        if let Some(v) = patch.routing_profile {
            self.routing_profile = v;
        }
        if let Some(v) = patch.mixed_port {
            self.mixed_port = v;
        }
        if let Some(v) = patch.clash_api_port {
            self.clash_api_port = v;
        }
        if let Some(v) = patch.kill_switch {
            self.kill_switch = v;
        }
        if let Some(v) = patch.dns_protect {
            self.dns_protect = v;
        }
        if let Some(v) = patch.dns_remote {
            self.dns_remote = v;
        }
        if let Some(v) = patch.dns_local {
            self.dns_local = v;
        }
        if let Some(v) = patch.block_ads {
            self.block_ads = v;
        }
        if let Some(v) = patch.auto_connect {
            self.auto_connect = v;
        }
        if let Some(v) = patch.allow_lan {
            self.allow_lan = v;
        }
        if let Some(v) = patch.tun_mtu {
            self.tun_mtu = v;
        }
        if let Some(v) = patch.tun_stack {
            self.tun_stack = v;
        }
        if let Some(v) = patch.custom_bypass_domains {
            self.custom_bypass_domains = normalize_list(v);
        }
        if let Some(v) = patch.custom_proxy_domains {
            self.custom_proxy_domains = normalize_list(v);
        }
        if let Some(v) = patch.custom_bypass_apps {
            self.custom_bypass_apps = normalize_list(v);
        }
        if let Some(v) = patch.custom_proxy_apps {
            self.custom_proxy_apps = normalize_list(v);
        }
        if let Some(v) = patch.selected_server_id {
            self.selected_server_id = v;
        }
        if let Some(v) = patch.auto_failover {
            self.auto_failover = v;
        }
        if let Some(v) = patch.autostart_windows {
            self.autostart_windows = v;
        }
        if let Some(v) = patch.autostart_elevated {
            self.autostart_elevated = v;
        }
        if let Some(v) = patch.sort_mode {
            self.sort_mode = v;
        }
        self.sanitize();
        window_visuals_changed
    }
}

fn normalize_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && !out.contains(&trimmed) {
            out.push(trimmed);
        }
    }
    out
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(path)=std::env::var_os("VPN_TEST_DATA"){return PathBuf::from(path)}
    if let Some(proj) = ProjectDirs::from("com", "aether", "AetherVPN") {
        return proj.data_local_dir().to_path_buf();
    }
    PathBuf::from(".").join("aether-vpn-data")
}

pub fn config_file_path() -> PathBuf {
    #[cfg(test)]
    if std::env::var_os("VPN_TEST_DATA").is_some() {
        return app_data_dir().join("config.json");
    }
    if let Some(proj) = ProjectDirs::from("com", "aether", "AetherVPN") {
        return proj.config_dir().join("config.json");
    }
    app_data_dir().join("config.json")
}

pub fn core_dir() -> PathBuf {
    app_data_dir().join("core")
}

pub fn rules_dir() -> PathBuf {
    app_data_dir().join("rules")
}

pub fn srs_geosite_ru_path() -> PathBuf {
    rules_dir().join("geosite-category-ru.srs")
}

pub fn srs_geoip_ru_path() -> PathBuf {
    rules_dir().join("geoip-ru.srs")
}

pub fn srs_geosite_ads_path() -> PathBuf {
    rules_dir().join("geosite-category-ads-all.srs")
}

pub fn bundled_core(name: &str) -> PathBuf {
    #[cfg(test)]
    {
        let staged=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("installer/stage/x64/cores").join(name);
        if staged.is_file(){return staged}
    }
    std::env::current_exe().expect("application path").with_file_name("cores").join(name)
}

pub fn singbox_exe_path() -> PathBuf {
    let bundled = bundled_core("sing-box.exe");
    if bundled.is_file() { return bundled; }
    core_dir().join(if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    })
}

pub fn servers_file_path() -> PathBuf {
    app_data_dir().join("servers.json")
}

pub fn subscriptions_file_path() -> PathBuf {
    app_data_dir().join("subscriptions.json")
}

pub fn active_singbox_config_path() -> PathBuf {
    app_data_dir().join("active-config.json")
}

pub fn webview_data_dir() -> PathBuf {
    app_data_dir().join("webview")
}

pub fn bandwidth_file_path() -> PathBuf {
    app_data_dir().join("bandwidth.json")
}

fn save_with_backup(path:&std::path::Path,json:&[u8])->anyhow::Result<()> {
    static WRITE:std::sync::Mutex<()>=std::sync::Mutex::new(());
    let _lock=WRITE.lock().unwrap_or_else(|e|e.into_inner());
    let tmp=path.with_extension("json.tmp");
    if let Ok(previous)=std::fs::read(path){
        if previous==json{return Ok(())}
        if serde_json::from_slice::<AppConfig>(&previous).is_ok(){
            std::fs::write(&tmp,previous)?;
            std::fs::rename(&tmp,path.with_extension("previous.json"))?;
        }
    }
    std::fs::write(&tmp,json)?;
    std::fs::rename(tmp,path)?;
    Ok(())
}
#[cfg(test)]
#[test]
fn backup_survives_corruption(){
    let path=std::env::temp_dir().join(format!("rkn-test-{}.json",std::process::id()));
    save_with_backup(&path,b"{}").unwrap();
    save_with_backup(&path,b"{ }").unwrap();
    std::fs::write(&path,b"broken").unwrap();
    save_with_backup(&path,b"{}").unwrap();
    let backup=path.with_extension("previous.json");
    assert_eq!(std::fs::read(&backup).unwrap(),b"{}");
    std::fs::remove_file(path).unwrap();std::fs::remove_file(backup).unwrap();
}
