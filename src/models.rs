use serde::{Deserialize, Serialize};

use crate::bandwidth::BandwidthSummary;
use crate::config::AppConfig;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    #[serde(rename="anytls")]
    AnyTls,
    Shadowsocks,
    Hysteria2,
    Tuic,
    WireGuard,
}

impl Protocol {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::AnyTls => "AnyTLS",
            Self::Shadowsocks => "Shadowsocks",
            Self::Hysteria2 => "Hysteria2",
            Self::Tuic => "TUIC",
            Self::WireGuard => "WireGuard",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TlsSettings {
    pub enabled: bool,
    pub security: String, // "none" | "tls" | "reality"
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TransportSettings {
    pub mode: Option<String>,
    pub network: String, // "tcp" | "ws" | "grpc" | "http" | "httpupgrade"
    pub host: Option<String>,
    pub path: Option<String>,
    pub service_name: Option<String>,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct WireGuardSettings {
    pub private_key: String,
    pub peer_public_key: String,
    pub preshared_key: Option<String>,
    pub local_addresses: Vec<String>,
    pub mtu: Option<u16>,
    pub reserved: Option<[u8; 3]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub group: String,
    pub subscription_id: Option<String>,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub pair_id: Option<String>,
    pub credential: String, // UUID for vless/vmess/tuic, password for trojan/hy2/ss
    pub flow: Option<String>,
    pub method: Option<String>, // SS cipher / vmess security
    pub alter_id: u16,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub tls: TlsSettings,
    pub transport: TransportSettings,
    pub wireguard: Option<WireGuardSettings>,
    pub latency_ms: Option<u32>,
    pub last_ping_at: Option<u64>,
    pub raw_uri: Option<String>,
    pub favorite: bool,
    pub country_code: Option<String>,
}

impl ServerProfile {
    /// Applies only to our TLS endpoint, including manually imported profiles.
    pub fn personal_warp(&self) -> bool {
        !crate::free::public(self)
            && self.host.eq_ignore_ascii_case("anisolo.online")
            && self.port == 443
            && self.tls.enabled
            && !self.tls.insecure
            && matches!(self.protocol, Protocol::Vless | Protocol::Hysteria2 | Protocol::AnyTls | Protocol::Trojan)
    }
}

impl Default for ServerProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            group: "Manual".to_string(),
            subscription_id: None,
            protocol: Protocol::Vless,
            host: String::new(),
            port: 443,
            pair_id: None,
            credential: String::new(),
            flow: None,
            method: None,
            alter_id: 0,
            obfs: None,
            obfs_password: None,
            congestion_control: None,
            udp_relay_mode: None,
            tls: TlsSettings::default(),
            transport: TransportSettings {
                network: "tcp".to_string(),
                ..Default::default()
            },
            wireguard: None,
            latency_ms: None,
            last_ping_at: None,
            raw_uri: None,
            favorite: false,
            country_code: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub updated_at: u64,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_ts: Option<u64>,
    pub auto_update_hours: u32,
    pub server_count: usize,
    pub last_error: Option<String>,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            updated_at: 0,
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_ts: None,
            auto_update_hours: 12,
            server_count: 0,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnStatus {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExitIpInfo {
    pub ip: String,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActiveConnection {
    pub id: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub process_name: String,
    pub rule: String,
    pub chain: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub start: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
pub struct SpeedPoint {
    pub down_bps: u64,
    pub up_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToastNotification {
    pub id: u64,
    pub message: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreStatus {
    pub installed: bool,
    pub version: Option<String>,
    pub path: String,
    pub is_admin: bool,
    pub tun_available: bool,
    pub zapret: String,
    pub installing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RulesStatus {
    pub installed: bool,
    pub geosite_ru: bool,
    pub geoip_ru: bool,
    pub geosite_ads: bool,
    pub updating: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiagnosticsResult {
    pub tested_at: u64,
    pub connected: bool,
    pub exit_ip: Option<ExitIpInfo>,
    pub speed_dl_mbps: Option<f64>,
    pub latency_ms: Option<u32>,
    pub dns_protect: bool,
    pub warp: Option<String>,
    pub transport: Option<String>,
    pub trace_colo: Option<String>,
    pub paths: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateBannerInfo {
    pub latest_version: String,
    pub release_url: String,
    pub can_auto_install: bool,
    pub install_phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub app_version: String,
    pub vpn_status: VpnStatus,
    pub vpn_error: Option<String>,
    pub connected_since: Option<u64>,
    pub active_server: Option<ServerProfile>,
    pub route_status: Vec<String>,
    pub active_route: Option<String>,
    pub exit_ip: Option<ExitIpInfo>,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub session_down_bytes: u64,
    pub session_up_bytes: u64,
    pub active_connections_count: usize,
    pub ping_in_progress: bool,
    pub core: CoreStatus,
    pub rules: RulesStatus,
    pub diagnostics: Option<DiagnosticsResult>,
    pub diagnostics_running: bool,
    pub servers: Vec<ServerProfile>,
    pub subscriptions: Vec<Subscription>,
    pub connections: Vec<ActiveConnection>,
    pub logs: Vec<String>,
    pub speed_history: Vec<SpeedPoint>,
    pub bandwidth: BandwidthSummary,
    pub config: AppConfig,
    pub update_available: Option<UpdateBannerInfo>,
    pub toasts: Vec<ToastNotification>,
}
