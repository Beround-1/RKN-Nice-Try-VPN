use std::{
    collections::{HashMap, VecDeque},
    io::{BufRead, BufReader},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use reqwest::Proxy;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::{
    bandwidth::BandwidthTracker,
    config::{
        AppConfig, active_singbox_config_path, app_data_dir, core_dir, rules_dir,
        servers_file_path, singbox_exe_path, srs_geoip_ru_path, srs_geosite_ads_path,
        srs_geosite_ru_path, subscriptions_file_path,
    },
    models::{
        ActiveConnection, CoreStatus, DiagnosticsResult, ExitIpInfo, Protocol, RulesStatus,
        ServerProfile, SpeedPoint, StateSnapshot, Subscription, TlsSettings, ToastNotification,
        TransportSettings, UpdateBannerInfo, VpnStatus, WireGuardSettings,
    },
    parser::{build_share_uri, infer_country_code, parse_import_text, parse_wireguard_conf},
    singbox::{build_probe_config, build_singbox_config, node_tag},
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const SINGBOX_DOWNLOAD_URL: &str = "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-windows-amd64.zip";
const SRS_GEOSITE_RU_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs";
const SRS_GEOIP_RU_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs";
const SRS_GEOSITE_ADS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs";

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ServerUpdatePatch {
    pub name: Option<String>,
    pub group: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub credential: Option<String>,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub flow: Option<String>,
    pub favorite: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManualServerReq {
    pub name: String,
    pub group: Option<String>,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub credential: String,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub flow: Option<String>,
    pub network: Option<String>,
    pub path: Option<String>,
    pub pbk: Option<String>,
    pub sid: Option<String>,
    pub wg_public_key: Option<String>,
    pub wg_address: Option<String>,
}

fn is_paired_protocol(p: Protocol) -> bool {
    matches!(p, Protocol::AnyTls | Protocol::Hysteria2 | Protocol::Trojan)
}

fn route_family(p: Protocol) -> bool {
    p == Protocol::Vless || is_paired_protocol(p)
}

// A pairing reference selects profiles. Each protocol still authenticates independently.
fn same_account(a: &ServerProfile, b: &ServerProfile) -> bool {
    if crate::free::public(a) || crate::free::public(b) {
        return crate::free::public(a) && crate::free::public(b);
    }
    if a.id == b.id && !a.id.is_empty() {
        return true;
    }
    if a.credential.is_empty() || b.credential.is_empty() {
        return false;
    }
    if !route_family(a.protocol) && !route_family(b.protocol) {
        return true;
    }
    if a.subscription_id != b.subscription_id || a.personal_warp() != b.personal_warp() {
        return false;
    }
    if a.protocol == Protocol::Vless && b.protocol == Protocol::Vless {
        return a.credential == b.credential;
    }
    let group = |s: &ServerProfile| {
        if s.protocol == Protocol::Vless {
            let digest = Sha256::digest(format!("pair-v1:{}", s.credential).as_bytes());
            Some(hex::encode(&digest[..16]))
        } else if is_paired_protocol(s.protocol) {
            s.pair_id
                .as_ref()
                .filter(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()))
                .map(|id| id.to_ascii_lowercase())
        } else {
            None
        }
    };
    group(a).is_some_and(|id| Some(id) == group(b))
}

fn auto_start<'a>(
    selected: &ServerProfile,
    servers: &'a [ServerProfile],
    saved: Option<&str>,
) -> Option<&'a ServerProfile> {
    servers.iter().filter(|s| same_account(selected, s)).filter_map(|s| {
        let primary = if selected.personal_warp() {
            s.protocol == Protocol::Vless && s.transport.network == "xhttp"
        } else {
            !crate::free::public(s) && s.protocol == Protocol::Hysteria2
        };
        let remembered = saved.map(crate::xray::base_id) == Some(s.id.as_str());
        (primary || remembered).then_some(((!primary, !remembered, s.id != selected.id), s))
    }).min_by_key(|(rank, _)| *rank).map(|(_, s)| s)
}

fn reserve_rank(s: &ServerProfile, score: u32, optimize: bool) -> (u8, u32) {
    let rank = if optimize || crate::free::public(s) {
        0
    } else if s.personal_warp() {
        match s.protocol {
            Protocol::Vless if s.transport.network == "xhttp" => 0,
            Protocol::AnyTls => 1,
            _ => 2,
        }
    } else {
        u8::from(s.protocol != Protocol::Hysteria2)
    };
    (rank, score)
}

// A high second sample matters more than a lucky low first sample.
fn route_score(first: Option<u32>, second: Option<u32>, current: bool) -> Option<u32> {
    let worst = first?.max(second?);
    Some(if current {
        worst.saturating_sub(50)
    } else {
        worst
    })
}

struct MutableEngine {
    vpn_status: VpnStatus,
    vpn_error: Option<String>,
    connected_since: Option<u64>,
    active_server_id: Option<String>,
    loaded_node_ids: Vec<String>,
    routes: Vec<ServerProfile>,
    route_status: Vec<String>,
    exit_ip: Option<ExitIpInfo>,
    download_bps: u64,
    upload_bps: u64,
    session_down_bytes: u64,
    session_up_bytes: u64,
    prev_total_down: u64,
    prev_total_up: u64,
    ping_in_progress: bool,
    core_installing: bool,
    rules_updating: bool,
    diagnostics_running: bool,
    diagnostics: Option<DiagnosticsResult>,
    core_version: Option<String>,
    servers: Vec<ServerProfile>,
    subscriptions: Vec<Subscription>,
    connections: Vec<ActiveConnection>,
    logs: VecDeque<String>,
    speed_history: VecDeque<SpeedPoint>,
    toasts: VecDeque<ToastNotification>,
    child: Option<Child>,
    xray: Option<crate::xray::Bridge>,
    proxy_applied: bool,
    kill_switch_blocked: bool,
    sub_tick_counter: u64,
}

#[derive(Clone)]
pub struct VpnEngine {
    config: Arc<RwLock<AppConfig>>,
    bandwidth: Arc<BandwidthTracker>,
    inner: Arc<Mutex<MutableEngine>>,
    toast_seq: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    http_client: reqwest::Client,
    local_client: reqwest::Client,
    route_lock: Arc<tokio::sync::Mutex<()>>,
}

impl VpnEngine {
    pub fn new(config: Arc<RwLock<AppConfig>>, bandwidth: Arc<BandwidthTracker>) -> Self {
        let mut servers = load_json_vec::<ServerProfile>(&servers_file_path());
        for s in &mut servers {
            if let Some(uri) = s.raw_uri.as_deref()
                && s.protocol == Protocol::Vless
                && uri.contains("&amp;")
                && let Ok(clean) = crate::parser::parse_single_uri(uri)
                && clean.credential == s.credential
                && clean.host == s.host
            {
                s.transport = clean.transport;
                s.tls = clean.tls;
                s.flow = clean.flow;
                s.raw_uri = clean.raw_uri;
            }
            // Upgrade links imported before account pairing was introduced.
            if is_paired_protocol(s.protocol)
                && s.pair_id.is_none()
                && let Some(uri) = &s.raw_uri
                && let Ok(parsed) = crate::parser::parse_single_uri(uri)
                && s.host == parsed.host
                && s.credential == parsed.credential
            {
                s.pair_id = parsed.pair_id;
            }
            if s.transport.network == "httpupgrade"
                && let Some(raw) = &s.raw_uri
                && let Ok(parsed) = crate::parser::parse_single_uri(raw)
                && parsed.transport.network == "xhttp"
            {
                s.transport = parsed.transport;
            }
            if s.country_code.is_none() {
                s.country_code = infer_country_code(&s.name);
            }
        }
        let subscriptions = load_json_vec::<Subscription>(&subscriptions_file_path());
        let core_version = probe_singbox_version();

        let http_client = reqwest::Client::builder()
            .user_agent("RKN-Nice-Try-VPN/1.2")
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_default();

        let engine = Self {
            config,
            bandwidth,
            inner: Arc::new(Mutex::new(MutableEngine {
                vpn_status: VpnStatus::Disconnected,
                vpn_error: None,
                connected_since: None,
                active_server_id: None,
                loaded_node_ids: Vec::new(),
                routes: Vec::new(),
                route_status: Vec::new(),
                exit_ip: None,
                download_bps: 0,
                upload_bps: 0,
                session_down_bytes: 0,
                session_up_bytes: 0,
                prev_total_down: 0,
                prev_total_up: 0,
                ping_in_progress: false,
                core_installing: false,
                rules_updating: false,
                diagnostics_running: false,
                diagnostics: None,
                core_version,
                servers,
                subscriptions,
                connections: Vec::new(),
                logs: VecDeque::with_capacity(250),
                speed_history: VecDeque::from(vec![SpeedPoint::default(); 60]),
                toasts: VecDeque::with_capacity(12),
                child: None,
                xray: None,
                proxy_applied: false,
                kill_switch_blocked: false,
                sub_tick_counter: 59,
            })),
            toast_seq: Arc::new(AtomicU64::new(1)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            http_client,
            local_client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(6))
                .build()
                .unwrap_or_default(),
            route_lock: Arc::new(tokio::sync::Mutex::new(())),
        };

        engine.spawn_monitor_loop();
        engine
    }

    pub fn push_toast(&self, message: impl Into<String>, is_error: bool) {
        let msg = message.into();
        let id = self.toast_seq.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.toasts.len() >= 10 {
            guard.toasts.pop_front();
        }
        guard.toasts.push_back(ToastNotification {
            id,
            message: msg,
            is_error,
        });
    }

    pub fn push_log(&self, line: impl Into<String>) {
        let line = line.into();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.logs.len() >= 250 {
            guard.logs.pop_front();
        }
        guard.logs.push_back(line);
    }

    pub fn snapshot(&self, update_available: Option<UpdateBannerInfo>) -> StateSnapshot {
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let active_public = guard
            .routes
            .iter()
            .find(|s| crate::free::public(s) && Some(&s.id) == guard.active_server_id.as_ref())
            .cloned()
            .map(|mut s| {
                s.credential.clear();
                s.raw_uri = None;
                s
            });
        let active_server = active_public.or_else(|| {
            guard
                .active_server_id
                .as_ref()
                .and_then(|id| {
                    guard
                        .servers
                        .iter()
                        .find(|s| s.id == crate::xray::base_id(id))
                        .cloned()
                })
                .or_else(|| {
                    cfg.selected_server_id.as_ref().and_then(|id| {
                        guard
                            .servers
                            .iter()
                            .find(|s| s.id == crate::xray::base_id(id))
                            .cloned()
                    })
                })
                .or_else(|| guard.servers.first().cloned())
        });

        let core_exe = singbox_exe_path();
        let installed = core_exe.exists();
        let is_admin = is_running_as_admin();

        let gs_ru = srs_geosite_ru_path().exists();
        let gi_ru = srs_geoip_ru_path().exists();
        let gs_ads = srs_geosite_ads_path().exists();

        StateSnapshot {
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            vpn_status: guard.vpn_status,
            vpn_error: guard.vpn_error.clone(),
            connected_since: guard.connected_since,
            active_server,
            route_status: guard.route_status.clone(),
            active_route: guard
                .routes
                .iter()
                .find(|s| Some(&s.id) == guard.active_server_id.as_ref())
                .map(crate::xray::label),
            exit_ip: guard.exit_ip.clone(),
            download_bps: guard.download_bps,
            upload_bps: guard.upload_bps,
            session_down_bytes: guard.session_down_bytes,
            session_up_bytes: guard.session_up_bytes,
            active_connections_count: guard.connections.len(),
            ping_in_progress: guard.ping_in_progress,
            core: CoreStatus {
                installed,
                version: guard.core_version.clone(),
                path: core_exe.to_string_lossy().into_owned(),
                is_admin,
                tun_available: installed && is_admin,
                zapret: crate::zapret::status().into(),
                installing: guard.core_installing,
            },
            rules: RulesStatus {
                installed: gs_ru && gi_ru && gs_ads,
                geosite_ru: gs_ru,
                geoip_ru: gi_ru,
                geosite_ads: gs_ads,
                updating: guard.rules_updating,
            },
            diagnostics: guard.diagnostics.clone(),
            diagnostics_running: guard.diagnostics_running,
            servers: guard.servers.clone(),
            subscriptions: guard.subscriptions.clone(),
            connections: guard.connections.clone(),
            logs: guard.logs.iter().cloned().collect(),
            speed_history: guard.speed_history.iter().cloned().collect(),
            bandwidth: self.bandwidth.summary(),
            config: cfg,
            update_available,
            toasts: guard.toasts.iter().cloned().collect(),
        }
    }

    #[allow(dead_code)]
    pub fn clear_toasts(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.toasts.clear();
    }

    pub fn clear_logs(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.logs.clear();
    }

    fn same_profile(a: &ServerProfile, b: &ServerProfile) -> bool {
        a.protocol == b.protocol
            && a.host == b.host
            && a.port == b.port
            && !a.credential.is_empty()
            && a.credential == b.credential
            && a.tls == b.tls
            && a.transport == b.transport
            && a.flow == b.flow
            && a.pair_id == b.pair_id
            && a.obfs == b.obfs
            && a.obfs_password == b.obfs_password
    }

    pub fn import_text(&self, text: &str, group_hint: Option<&str>) -> usize {
        let imported = parse_import_text(text, group_hint, None);
        if imported.is_empty() {
            return 0;
        }
        let count = imported.len();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for mut srv in imported {
            if route_family(srv.protocol)
                && guard
                    .servers
                    .iter()
                    .any(|s| s.subscription_id.is_some() && Self::same_profile(s, &srv))
            {
                continue;
            }
            if let Some(existing) = guard.servers.iter_mut().find(|s| {
                s.id == srv.id
                    || (is_paired_protocol(srv.protocol)
                        && s.protocol == srv.protocol
                        && s.host == srv.host
                        && s.port == srv.port
                        && s.credential == srv.credential
                        && s.subscription_id == srv.subscription_id)
            }) {
                srv.id = existing.id.clone();
                srv.favorite = existing.favorite;
                *existing = srv;
            } else {
                guard.servers.push(srv);
            }
        }
        save_json_vec(&servers_file_path(), &guard.servers);
        drop(guard);
        self.ensure_selected_server();
        count
    }

    pub fn import_wireguard_file(&self, path: PathBuf) -> Result<usize, String> {
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("Read error: {e}"))?;
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("WireGuard");
        let srv = parse_wireguard_conf(&raw, name)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.servers.iter_mut().find(|s| s.id == srv.id) {
            *existing = srv;
        } else {
            guard.servers.push(srv);
        }
        save_json_vec(&servers_file_path(), &guard.servers);
        drop(guard);
        self.ensure_selected_server();
        Ok(1)
    }

    pub fn create_manual_server(&self, req: ManualServerReq) -> Result<ServerProfile, String> {
        let proto = match req.protocol.trim().to_ascii_lowercase().as_str() {
            "vless" => Protocol::Vless,
            "vmess" => Protocol::Vmess,
            "trojan" => Protocol::Trojan,
            "anytls" => Protocol::AnyTls,
            "shadowsocks" | "ss" => Protocol::Shadowsocks,
            "hysteria2" | "hy2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            "wireguard" | "wg" => Protocol::WireGuard,
            _ => return Err("Unsupported protocol".to_string()),
        };

        let host = req.host.trim().to_string();
        if host.is_empty() || req.port == 0 {
            return Err("Host and port are required".to_string());
        }

        let mut h = Sha256::new();
        h.update(req.name.as_bytes());
        h.update(host.as_bytes());
        h.update(req.port.to_string().as_bytes());
        h.update(now_unix_secs().to_string().as_bytes());
        let id = format!("srv_{}", &hex::encode(h.finalize())[..12]);

        let sec =
            if proto == Protocol::Vless && req.pbk.as_ref().is_some_and(|s| !s.trim().is_empty()) {
                "reality".to_string()
            } else if req.sni.as_ref().is_some_and(|s| !s.trim().is_empty())
                || matches!(
                    proto,
                    Protocol::Trojan | Protocol::AnyTls | Protocol::Hysteria2 | Protocol::Tuic
                )
            {
                "tls".to_string()
            } else {
                "none".to_string()
            };

        let wg = if proto == Protocol::WireGuard {
            Some(WireGuardSettings {
                private_key: req.credential.trim().to_string(),
                peer_public_key: req.wg_public_key.unwrap_or_default().trim().to_string(),
                preshared_key: None,
                local_addresses: vec![
                    req.wg_address
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "10.0.0.2/32".to_string()),
                ],
                mtu: Some(1420),
                reserved: None,
            })
        } else {
            None
        };

        let srv = ServerProfile {
            id,
            name: if req.name.trim().is_empty() {
                format!("{} {host}:{}", proto.label(), req.port)
            } else {
                req.name.trim().to_string()
            },
            group: req
                .group
                .filter(|g| !g.trim().is_empty())
                .unwrap_or_else(|| "Manual".to_string()),
            protocol: proto,
            host: host.clone(),
            port: req.port,
            credential: req.credential.trim().to_string(),
            flow: req.flow.filter(|s| !s.trim().is_empty()),
            method: if proto == Protocol::Shadowsocks {
                Some("aes-256-gcm".to_string())
            } else {
                None
            },
            tls: TlsSettings {
                enabled: sec != "none",
                security: sec,
                server_name: req.sni.filter(|s| !s.trim().is_empty()).or(Some(host)),
                fingerprint: req.fingerprint.filter(|s| !s.trim().is_empty()),
                reality_public_key: req.pbk.filter(|s| !s.trim().is_empty()),
                reality_short_id: req.sid.filter(|s| !s.trim().is_empty()),
                ..Default::default()
            },
            transport: TransportSettings {
                network: req
                    .network
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "tcp".to_string()),
                path: req.path.filter(|s| !s.trim().is_empty()),
                ..Default::default()
            },
            wireguard: wg,
            country_code: infer_country_code(&req.name),
            ..Default::default()
        };

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.servers.push(srv.clone());
        save_json_vec(&servers_file_path(), &guard.servers);
        drop(guard);
        self.ensure_selected_server();
        Ok(srv)
    }

    pub fn update_server(
        &self,
        id: &str,
        patch: ServerUpdatePatch,
    ) -> Result<ServerProfile, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(srv) = guard.servers.iter_mut().find(|s| s.id == id) else {
            return Err("Server not found".to_string());
        };
        let mut edited_conn = false;
        if let Some(name) = patch.name {
            let trimmed = name.trim().to_string();
            if !trimmed.is_empty() {
                srv.name = trimmed;
                srv.country_code = infer_country_code(&srv.name);
                edited_conn = true;
            }
        }
        if let Some(group) = patch.group {
            let trimmed = group.trim().to_string();
            if !trimmed.is_empty() {
                srv.group = trimmed;
            }
        }
        if let Some(host) = patch.host {
            let trimmed = host.trim().to_string();
            if !trimmed.is_empty() {
                srv.host = trimmed;
                edited_conn = true;
            }
        }
        if let Some(port) = patch.port
            && port > 0
        {
            srv.port = port;
            edited_conn = true;
        }
        if let Some(cred) = patch.credential {
            let trimmed = cred.trim().to_string();
            if !trimmed.is_empty() {
                srv.credential = trimmed;
                if let Some(wg) = srv.wireguard.as_mut() {
                    wg.private_key = srv.credential.clone();
                }
                edited_conn = true;
            }
        }
        if let Some(sni) = patch.sni {
            let trimmed = sni.trim().to_string();
            srv.tls.server_name = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
            edited_conn = true;
        }
        if let Some(fp) = patch.fingerprint {
            let trimmed = fp.trim().to_string();
            srv.tls.fingerprint = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
            edited_conn = true;
        }
        if let Some(flow) = patch.flow {
            let trimmed = flow.trim().to_string();
            srv.flow = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
            edited_conn = true;
        }
        if let Some(fav) = patch.favorite {
            srv.favorite = fav;
        }
        if edited_conn {
            srv.raw_uri = None;
        }
        let updated = srv.clone();
        save_json_vec(&servers_file_path(), &guard.servers);
        Ok(updated)
    }

    pub fn toggle_favorite(&self, id: &str) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(srv) = guard.servers.iter_mut().find(|s| s.id == id) else {
            return Err("Server not found".to_string());
        };
        srv.favorite = !srv.favorite;
        let fav = srv.favorite;
        save_json_vec(&servers_file_path(), &guard.servers);
        Ok(fav)
    }

    pub fn get_server_uri(&self, id: &str) -> Option<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .servers
            .iter()
            .find(|s| s.id == id)
            .map(build_share_uri)
    }

    pub async fn add_or_refresh_subscription(
        &self,
        url: String,
        name: Option<String>,
        existing_id: Option<String>,
    ) -> Result<Subscription, String> {
        let trimmed = url.trim().to_string();
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            return Err("Subscription URL must start with http:// or https://".to_string());
        }

        let managed = url::Url::parse(&trimmed).is_ok_and(|u| u.path().starts_with("/rkn-sub/"));
        let client = if managed {
            if !trimmed.starts_with("https://") {
                return Err("Для личной подписки нужен HTTPS".into());
            }
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!("RKN-Nice-Try-VPN/", env!("CARGO_PKG_VERSION")))
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|_| "Ошибка HTTPS")?
        } else {
            self.http_client.clone()
        };
        let resp = client
            .get(&trimmed)
            .send()
            .await
            .map_err(|_| "Не удалось загрузить подписку. Проверьте подключение.")?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let expected = resp
            .headers()
            .get("x-rkn-profiles")
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
        let header_info = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let title_header = resp
            .headers()
            .get("profile-title")
            .and_then(|v| v.to_str().ok())
            .map(decode_profile_title);

        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed reading subscription body: {}", e.without_url()))?;

        let refreshing = existing_id.is_some();
        let sub_id = existing_id.unwrap_or_else(|| {
            let mut h = Sha256::new();
            h.update(trimmed.as_bytes());
            format!("sub_{}", &hex::encode(h.finalize())[..10])
        });
        let sub_name = name
            .filter(|s| !s.trim().is_empty())
            .or(title_header)
            .unwrap_or_else(|| host_label_from_url(&trimmed));

        let mut parsed = parse_import_text(&body, Some(&sub_name), Some(&sub_id));
        if managed
            && (expected != Some(parsed.len())
                || parsed.len() != body.lines().filter(|s| !s.trim().is_empty()).count()
                || parsed
                    .iter()
                    .enumerate()
                    .any(|(i, s)| parsed[..i].iter().any(|other| Self::same_profile(s, other))))
        {
            return Err("Подписка неполная. Прежние профили сохранены.".into());
        }
        if parsed.is_empty() {
            return Err("No compatible VPN servers found in subscription".to_string());
        }
        for s in &mut parsed {
            s.subscription_id = Some(sub_id.clone());
            s.group = sub_name.clone();
        }

        let (upload_bytes, download_bytes, total_bytes, expire_ts) =
            parse_userinfo_header(header_info.as_deref());

        let sub = Subscription {
            id: sub_id.clone(),
            name: sub_name,
            url: trimmed,
            updated_at: now_unix_secs(),
            upload_bytes,
            download_bytes,
            total_bytes,
            expire_ts,
            auto_update_hours: 12,
            server_count: parsed.len(),
            last_error: None,
        };

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if refreshing
                && !guard
                    .subscriptions
                    .iter()
                    .any(|s| s.id == sub_id && s.url == sub.url)
            {
                return Err("Подписка удалена".into());
            }
            if managed {
                for new in &mut parsed {
                    let mut matches = guard.servers.iter().filter(|s| {
                        (s.subscription_id.is_none() || s.subscription_id.as_ref() == Some(&sub_id))
                            && Self::same_profile(s, new)
                    });
                    if let Some(old) = matches.next() {
                        let favorite = old.favorite || matches.any(|s| s.favorite);
                        new.id = old.id.clone();
                        new.favorite = favorite;
                        new.latency_ms = old.latency_ms;
                        new.last_ping_at = old.last_ping_at;
                    } else {
                        new.id = format!("{}_{}", sub_id, new.id);
                    }
                }
                guard.servers.retain(|s| {
                    s.subscription_id.is_some() || !parsed.iter().any(|p| Self::same_profile(p, s))
                });
            }
            let prev_favs: HashMap<String, bool> = guard
                .servers
                .iter()
                .filter(|s| s.subscription_id.as_deref() == Some(sub_id.as_str()))
                .map(|s| (s.id.clone(), s.favorite))
                .collect();
            for s in &mut parsed {
                if let Some(&fav) = prev_favs.get(&s.id) {
                    s.favorite |= fav;
                }
            }
            guard
                .servers
                .retain(|s| s.subscription_id.as_deref() != Some(sub_id.as_str()));
            guard.servers.extend(parsed);
            if let Some(ex) = guard.subscriptions.iter_mut().find(|x| x.id == sub.id) {
                *ex = sub.clone();
            } else {
                guard.subscriptions.push(sub.clone());
            }
            save_json_vec(&servers_file_path(), &guard.servers);
            save_json_vec(&subscriptions_file_path(), &guard.subscriptions);
        }

        self.ensure_selected_server();
        Ok(sub)
    }

    pub fn remove_subscription(&self, sub_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.subscriptions.retain(|s| s.id != sub_id);
        guard
            .servers
            .retain(|s| s.subscription_id.as_deref() != Some(sub_id));
        save_json_vec(&servers_file_path(), &guard.servers);
        save_json_vec(&subscriptions_file_path(), &guard.subscriptions);
    }

    pub fn remove_server(&self, server_id: &str) {
        let was_active = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.servers.retain(|s| s.id != server_id);
            save_json_vec(&servers_file_path(), &guard.servers);
            guard.active_server_id.as_deref().map(crate::xray::base_id) == Some(server_id)
        };
        if was_active {
            self.disconnect();
        }
        let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
        if cfg.selected_server_id.as_deref() == Some(server_id) {
            cfg.selected_server_id = None;
            let _ = cfg.save();
        }
    }

    pub fn select_server(&self, server_id: &str) {
        let (exists, connected, in_loaded) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ex = guard.servers.iter().any(|s| s.id == server_id);
            let conn = guard.vpn_status == VpnStatus::Connected;
            let loaded = guard.loaded_node_ids.iter().any(|id| id == server_id);
            (ex, conn, loaded)
        };
        if !exists {
            return;
        }
        let clash_port = {
            let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
            cfg.selected_server_id = Some(server_id.to_string());
            let _ = cfg.save();
            cfg.clash_api_port
        };

        if connected && in_loaded {
            let eng = self.clone();
            let id = server_id.to_owned();
            let target_tag = node_tag(server_id);
            tokio::spawn(async move {
                let lock = eng.route_lock.lock().await;
                let url = format!("http://127.0.0.1:{clash_port}/proxies/proxy");
                let ok = eng
                    .local_client
                    .put(&url)
                    .json(&serde_json::json!({ "name": target_tag }))
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success());
                if ok {
                    {
                        let mut g = eng.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.active_server_id = Some(id);
                        g.route_status = vec!["Проверяю подключение…".into()];
                        g.exit_ip = None;
                        g.diagnostics = None;
                    }
                    eng.push_log(format!("[Aether] Instant switch -> {target_tag}"));
                    drop(lock);
                    eng.check_routes(true).await;
                }
            });
            return;
        }

        let is_connecting = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            matches!(
                guard.vpn_status,
                VpnStatus::Connected | VpnStatus::Connecting
            )
        };
        if is_connecting {
            let engine = self.clone();
            let id = server_id.to_string();
            tokio::spawn(async move {
                let _ = engine.connect(Some(id)).await;
            });
        }
    }

    pub async fn set_auto_failover(&self, enabled: bool) {
        let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
        cfg.auto_failover = enabled;
        let _ = cfg.save();
    }

    // Probe the pair in parallel at startup. In steady state probe only the active route.
    async fn check_routes(&self, initial: bool) {
        self.evaluate_routes(initial, false).await;
    }

    // The selector can answer /delay while the application's mixed proxy is still broken.
    // Reuse the running core and only commit a switch after seeing the expected exit.
    async fn check_personal_route(
        &self,
        cfg: &AppConfig,
        nodes: &[ServerProfile],
        pid: Option<u32>,
    ) -> bool {
        let active = &nodes[0];
        let current = |g: &MutableEngine| {
            g.vpn_status == VpnStatus::Connected
                && g.child.as_ref().map(Child::id) == pid
                && g.active_server_id.as_ref() == Some(&active.id)
        };
        let mut selected = active;
        let mut exit = personal_exit(cfg.mixed_port).await;
        let mut ready = Vec::new();
        if exit.is_none() {
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !current(&g) { return false; }
                g.exit_ip = None;
                g.diagnostics = None;
                g.route_status = vec![if nodes.len() > 1 {
                    "Нет ответа WARP. Проверяю резервные профили…"
                } else {
                    "Нет ответа WARP. Повторю проверку автоматически."
                }.into()];
            }
            let candidates = &nodes[1..];
            let first = self.clash_urltest_batch(cfg.clash_api_port, candidates).await;
            ready.extend(candidates.iter()
                .filter(|s| first.get(&s.id).is_some_and(Option::is_some))
                .cloned());
            let second = self.clash_urltest_batch(cfg.clash_api_port, &ready).await;
            ready.retain(|s| second.get(&s.id).is_some_and(Option::is_some));
            ready.sort_by_key(|s| {
                let worst = route_score(first[&s.id], second[&s.id], false);
                reserve_rank(s, worst.unwrap_or(u32::MAX), false)
            });

            for candidate in &ready {
                if !current(&self.inner.lock().unwrap_or_else(|e| e.into_inner()))
                    || !self.config.read().unwrap_or_else(|e| e.into_inner()).auto_failover
                {
                    break;
                }
                if !self.select_route(cfg.clash_api_port, &candidate.id).await { continue; }
                selected = candidate;
                exit = personal_exit(cfg.mixed_port).await;
                if exit.is_some() { break; }
            }
        }
        let switched = selected.id != active.id;
        let ok = exit.is_some();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !current(&g) { return false; }
            g.active_server_id = Some(selected.id.clone());
            let restored = g.exit_ip.is_none();
            g.exit_ip = exit;
            if !ok {
                g.route_status = vec!["Выход WARP недоступен. Повторю проверку автоматически.".into()];
                return false;
            }
            if switched || restored {
                let label = crate::xray::label(selected);
                g.route_status = vec![format!("{label} · IPv4 · WARP подтверждён")];
                crate::care::remember(&selected.id);
                crate::care::event(&format!("{} · {label}", if switched { "Резерв" } else { "WARP доступен" }));
            }
        }
        if switched {
            self.push_toast(format!("Включён резерв · {}", crate::xray::label(selected)), false);
        }
        true
    }

    async fn select_route(&self, port: u16, id: &str) -> bool {
        self.local_client.put(format!("http://127.0.0.1:{port}/proxies/proxy"))
            .json(&serde_json::json!({"name":node_tag(id)}))
            .send().await.is_ok_and(|r| r.status().is_success())
    }

    async fn evaluate_routes(&self, initial: bool, optimize: bool) -> bool {
        let _serial = self.route_lock.lock().await;
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (a, mut nodes, pid, needs_exit) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.vpn_status != VpnStatus::Connected {
                return false;
            }
            let Some(a) = g
                .routes
                .iter()
                .find(|s| Some(&s.id) == g.active_server_id.as_ref())
            else {
                return false;
            };
            let mut nodes = vec![a.clone()];
            if cfg.auto_failover || optimize {
                nodes.extend(
                    g.routes
                        .iter()
                        .filter(|s| s.id != a.id && same_account(a, s))
                        .cloned(),
                );
            }
            (
                a.clone(),
                nodes,
                g.child.as_ref().map(Child::id),
                g.exit_ip.is_none(),
            )
        };
        if a.personal_warp() && !optimize {
            return self.check_personal_route(&cfg, &nodes, pid).await;
        }
        let port = cfg.clash_api_port;
        let current = |g: &MutableEngine| {
            g.vpn_status == VpnStatus::Connected
                && g.child.as_ref().map(Child::id) == pid
                && g.active_server_id.as_ref() == Some(&a.id)
        };
        let mut tests = if initial || needs_exit {
            self.clash_urltest_batch(port, &nodes).await
        } else {
            let mut tests = self
                .clash_urltest_batch(port, std::slice::from_ref(&a))
                .await;
            if tests.get(&a.id).is_some_and(Option::is_some) {
                if current(&self.inner.lock().unwrap_or_else(|e| e.into_inner())) {
                    if !crate::free::public(&a) {
                        crate::care::remember(&a.id);
                    }
                }
                return false;
            }
            tests.extend(self.clash_urltest_batch(port, &nodes[1..]).await);
            tests
        };
        let latency = |s: &ServerProfile| tests.get(&s.id).copied().flatten();
        let mut repeat = None;
        let next = if !optimize && latency(&a).is_some() {
            Some(a.clone())
        } else {
            let candidates: Vec<_> = nodes
                .iter()
                .filter(|s| latency(s).is_some())
                .cloned()
                .collect();
            repeat = Some(self.clash_urltest_batch(port, &candidates).await);
            let second = repeat.as_ref().unwrap();
            candidates
                .iter()
                .filter_map(|s| {
                    let score = route_score(
                        latency(s),
                        second.get(&s.id).copied().flatten(),
                        s.id == a.id,
                    )?;
                    Some((reserve_rank(s, score, optimize), s))
                })
                .min_by_key(|(score, _)| *score)
                .map(|(_, s)| s.clone())
        };
        let mut report = Vec::new();
        if optimize && next.is_none() {
            report.push("Ни один маршрут не прошёл две проверки HTTPS подряд".into());
        }
        if route_family(a.protocol) {
            for s in &nodes {
                let status = match tests.remove(&s.id).flatten() {
                    Some(ms) => match &repeat {
                        Some(map) => match map.get(&s.id).copied().flatten() {
                            Some(n) => format!("HTTPS {ms} мс / {n} мс"),
                            None => format!("HTTPS {ms} мс / повтор не прошёл"),
                        },
                        None => format!("HTTPS {ms} мс"),
                    },
                    None => "нет ответа HTTPS".into(),
                };
                report.push(format!("{} · {status}", crate::xray::label(s)));
            }
        }
        if next.is_none() {
            nodes.retain(|s| crate::xray::base_id(&s.id) == s.id);
            if cfg.vpn_mode != "tun" && route_family(a.protocol) {
                let mut jobs = tokio::task::JoinSet::new();
                if let Some(tls) = nodes
                    .iter()
                    .find(|s| {
                        s.transport.network == "xhttp"
                            && s.tls.security == "tls"
                            && s.tls.server_name.as_ref() == Some(&s.host)
                    })
                    .cloned()
                {
                    jobs.spawn(
                        async move { check_server_https(&tls.host, tls.port).await.to_string() },
                    );
                }
                for s in nodes
                    .into_iter()
                    .filter(|s| s.protocol != Protocol::Hysteria2)
                    .take(5)
                {
                    jobs.spawn(async move {
                        let status = endpoint_check(&s.host, s.port).await;
                        format!("{} · {status}", crate::xray::label(&s))
                    });
                }
                while let Some(Ok(line)) = jobs.join_next().await {
                    report.push(line)
                }
            }
            let mut dns_issue = report.iter().any(|line| line.contains("Ошибка DNS"));
            if !dns_issue && a.host.parse::<std::net::IpAddr>().is_err() && cfg.vpn_mode == "tun" {
                dns_issue = !matches!(
                    tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::lookup_host((a.host.as_str(), a.port))
                    )
                    .await,
                    Ok(Ok(_))
                );
            }
            if dns_issue {
                report.push(
                    "Windows не разрешает имя сервера. Проверьте DNS и подключение к сети.".into(),
                )
            }
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if current(&g) {
                crate::care::event(if dns_issue {
                    "Ошибка DNS сервера"
                } else {
                    "Нет ответа HTTPS"
                });
                g.exit_ip = None;
                if optimize || g.diagnostics.as_ref().is_some_and(|d| d.exit_ip.is_some()) {
                    g.diagnostics = None;
                }
                g.route_status = report;
            }
            return false;
        }
        let Some(next) = next else { return false };
        let switching = next.id != a.id;
        if switching {
            if !optimize
                && !self
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .auto_failover
                || !current(&self.inner.lock().unwrap_or_else(|e| e.into_inner()))
            {
                return false;
            }
            if !self.select_route(port, &next.id).await {
                self.push_toast("Не удалось переключить локальный прокси", true);
                return false;
            }
        }
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !current(&g) {
                return false;
            }
            if switching {
                g.active_server_id = Some(next.id.clone());
                g.diagnostics = None;
                g.exit_ip = None;
            }
            if optimize || needs_exit && g.diagnostics.as_ref().is_some_and(|d| d.error.is_some()) {
                g.diagnostics = None;
            }
            g.route_status = report;
            if !crate::free::public(&next) {
                crate::care::remember(&next.id);
            }
            if initial || switching || needs_exit {
                crate::care::event(&format!(
                    "{} · {}",
                    if switching {
                        "Резерв"
                    } else {
                        "HTTPS доступен"
                    },
                    next.protocol.label()
                ));
            }
        }
        if switching {
            self.push_toast(
                format!("Включён резерв · {}", crate::xray::label(&next)),
                false,
            );
        }
        if optimize && !switching {
            self.push_toast("Текущий маршрут остаётся лучшим в пределах 50 мс", false);
        }
        if switching || needs_exit || initial {
            self.refresh_exit_ip(cfg.mixed_port).await;
        }
        true
    }

    pub async fn ping_all_servers(&self) {
        let (servers, connected, loaded_ids, clash_port) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.ping_in_progress {
                return;
            }
            guard.ping_in_progress = true;
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            (
                guard.servers.clone(),
                guard.vpn_status == VpnStatus::Connected,
                guard.loaded_node_ids.clone(),
                cfg.clash_api_port,
            )
        };

        if servers.is_empty() {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.ping_in_progress = false;
            return;
        }

        let core_exe = singbox_exe_path();
        let results = if connected {
            let loaded: Vec<_> = servers
                .into_iter()
                .filter(|s| loaded_ids.contains(&s.id))
                .collect();
            self.clash_urltest_batch(clash_port, &loaded).await
        } else {
            self.run_probe_urltest_batch(&core_exe, &servers, false)
                .await
                .unwrap_or_default()
        };

        let now = now_unix_secs();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for srv in &mut guard.servers {
            srv.latency_ms = results.get(&srv.id).copied().flatten();
            srv.last_ping_at = Some(now);
        }
        guard.ping_in_progress = false;
        save_json_vec(&servers_file_path(), &guard.servers);
    }

    async fn clash_urltest_batch(
        &self,
        clash_port: u16,
        servers: &[ServerProfile],
    ) -> HashMap<String, Option<u32>> {
        #[derive(Deserialize)]
        struct DelayResp {
            delay: Option<u32>,
        }
        let sem = Arc::new(Semaphore::new(16));
        let mut handles = Vec::with_capacity(servers.len());
        for srv in servers {
            let id = srv.id.clone();
            let tag = node_tag(&id);
            let client = self.local_client.clone();
            let sem_c = Arc::clone(&sem);
            handles.push(tokio::spawn(async move {
                let _permit = sem_c.acquire().await;
                let url = format!("http://127.0.0.1:{clash_port}/proxies/{tag}/delay");
                let mut ms = None;
                for target in [
                    "https://www.gstatic.com/generate_204",
                    "https://www.cloudflare.com/cdn-cgi/trace",
                ] {
                    if let Ok(resp) = client
                        .get(format!(
                            "{url}?url={}&timeout=4500",
                            url::form_urlencoded::byte_serialize(target.as_bytes())
                                .collect::<String>()
                        ))
                        .timeout(Duration::from_millis(5100))
                        .send()
                        .await
                        && resp.status().is_success()
                        && let Ok(data) = resp.json::<DelayResp>().await
                        && let Some(value) = data.delay.filter(|n| *n > 0)
                    {
                        ms = Some(value);
                        break;
                    }
                }
                (id, ms)
            }));
        }
        let mut out = HashMap::new();
        for h in handles {
            if let Ok((id, ms)) = h.await {
                out.insert(id, ms);
            }
        }
        out
    }

    async fn run_probe_urltest_batch(
        &self,
        core_exe: &Path,
        servers: &[ServerProfile],
        confirm: bool,
    ) -> Option<HashMap<String, Option<u32>>> {
        let listener = TcpListener::bind("127.0.0.1:0").ok()?;
        let port = listener.local_addr().ok()?.port();
        drop(listener);

        let (mut probe_cfg, loaded_ids) = build_probe_config(servers, port);
        let _xray = crate::xray::prepare(&mut probe_cfg, servers).ok()?;
        let probe_path = app_data_dir().join("probe-config.json");
        if let Some(parent) = probe_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let json_str = serde_json::to_string_pretty(&probe_cfg).ok()?;
        std::fs::write(&probe_path, json_str.as_bytes()).ok()?;

        let mut cmd = Command::new(core_exe);
        cmd.args(["run", "-c", &probe_path.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "windows")]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_file(&probe_path);
                return None;
            }
        };

        crate::care::track(&child);
        let mut ready = false;
        for _ in 0..20 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let mut results = HashMap::new();
        if ready {
            let mut loaded: Vec<_> = servers
                .iter()
                .filter(|s| loaded_ids.contains(&s.id))
                .cloned()
                .collect();
            results = self.clash_urltest_batch(port, &loaded).await;
            if confirm {
                loaded.retain(|s| results.get(&s.id).is_some_and(Option::is_some));
                let second = self.clash_urltest_batch(port, &loaded).await;
                for (id, ms) in &mut results {
                    *ms = route_score(*ms, second.get(id).copied().flatten(), false);
                }
            }
        }

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&probe_path);
        if ready { Some(results) } else { None }
    }

    pub async fn connect_fastest(&self) -> Result<(), String> {
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let connected = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .vpn_status
            == VpnStatus::Connected;
        if connected {
            return if self.evaluate_routes(true, true).await {
                Ok(())
            } else {
                Err("Не удалось подтвердить стабильный маршрут HTTPS".into())
            };
        }
        let candidates = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.ping_in_progress || g.vpn_status != VpnStatus::Disconnected {
                return Err("Дождитесь завершения проверки".into());
            }
            let a = g
                .servers
                .iter()
                .find(|s| Some(&s.id) == cfg.selected_server_id.as_ref())
                .or(g.servers.first())
                .ok_or("Сначала добавьте сервер")?;
            let paired = route_family(a.protocol);
            let nodes: Vec<_> = g
                .servers
                .iter()
                .filter(|s| !paired || same_account(a, s))
                .cloned()
                .collect();
            g.ping_in_progress = true;
            nodes
        };
        let result = self
            .run_probe_urltest_batch(&singbox_exe_path(), &candidates, true)
            .await
            .unwrap_or_default();
        let id = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.ping_in_progress = false;
            if g.vpn_status != VpnStatus::Disconnected
                || self
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .selected_server_id
                    != cfg.selected_server_id
            {
                return Err("Состояние подключения изменилось".into());
            }
            for s in &mut g.servers {
                if let Some(ms) = result.get(&s.id) {
                    s.latency_ms = *ms;
                    s.last_ping_at = Some(now_unix_secs());
                }
            }
            candidates
                .iter()
                .filter(|s| g.servers.iter().any(|v| v.id == s.id))
                .filter_map(|s| Some((result.get(&s.id).copied().flatten()?, s.id.clone())))
                .min_by_key(|p| p.0)
                .map(|p| p.1)
                .ok_or("Нет доступных маршрутов HTTPS")?
        };
        {
            let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
            cfg.selected_server_id = Some(id.clone());
            let _ = cfg.save();
        }
        self.connect(Some(id)).await
    }

    pub async fn connect(&self, server_id: Option<String>) -> Result<(), String> {
        if server_id
            .as_deref()
            .is_some_and(|id| id.starts_with("free-"))
        {
            return Err("Откройте вкладку бесплатных серверов".into());
        }
        self.connect_inner(server_id, None).await
    }
    pub async fn connect_free(&self, id: String) -> Result<(), String> {
        let candidate = crate::free::selection(&id).ok_or("Проверка устарела. Обновите список.")?;
        if self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .vpn_status
            != VpnStatus::Disconnected
        {
            return Err("Сначала отключите текущее соединение".into());
        }
        self.connect_inner(Some(id), Some(candidate)).await
    }
    async fn connect_inner(
        &self,
        server_id: Option<String>,
        catalog: Option<(Vec<ServerProfile>, ServerProfile)>,
    ) -> Result<(), String> {
        let mut cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if crate::zapret::blocked(&cfg.vpn_mode, catalog.is_some()) {
            return Err("Перед включением TUN или публичного сервера выключите Zapret".into());
        }
        if cfg.vpn_mode == "tun" && !is_running_as_admin() {
            let msg = if cfg.language == "ru" {
                "Для режима TUN требуются права администратора. Выберите «Включить TUN» или используйте Системный прокси."
            } else {
                "TUN mode requires Administrator privileges. Elevate or switch to System Proxy."
            };
            self.push_toast(msg, true);
            return Err(msg.to_string());
        }

        let core_exe = singbox_exe_path();
        if !core_exe.exists() {
            let msg = "sing-box core is not installed";
            self.push_toast(msg, true);
            return Err(msg.to_string());
        }

        if cfg.auto_failover && server_id.is_none() && !cfg!(test) {
            if tokio::task::spawn_blocking(crate::care::network).await.unwrap_or(false) {
                crate::free::network_changed();
            }
        }
        let auto_route = if server_id.is_none() && cfg.auto_failover {
            crate::care::preferred()
        } else {
            None
        };
        let (all_servers, target_server) = if let Some((nodes, target)) = catalog {
            cfg.allow_lan = false;
            (nodes, Some(target))
        } else {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let automatic = server_id.is_none() && cfg.auto_failover;
            let wanted = server_id.or_else(|| cfg.selected_server_id.clone());
            let picked = wanted
                .as_ref()
                .and_then(|id| {
                    guard
                        .servers
                        .iter()
                        .find(|s| s.id == crate::xray::base_id(id))
                        .cloned()
                })
                .or_else(|| guard.servers.first().cloned());
            let saved = crate::care::preferred();
            let preferred = picked.as_ref().filter(|_| automatic)
                .and_then(|a| auto_start(a, &guard.servers, saved.as_deref()));
            (guard.servers.clone(), preferred.cloned().or(picked))
        };

        let Some(mut server) = target_server else {
            let msg = if cfg.language == "ru" {
                "Сначала добавьте сервер или подписку"
            } else {
                "Add a server or subscription first"
            };
            self.push_toast(msg, true);
            return Err(msg.to_string());
        };

        // Stop existing session if running
        self.stop_child_only();

        // IPv4 policy is session-wide. Switching to another policy must rebuild the core.
        let mut all_servers = all_servers;
        all_servers.retain(|s| s.personal_warp() == server.personal_warp());
        let mut routes = all_servers.clone();
        routes.sort_by_key(|s| (
            !same_account(&server, s),
            reserve_rank(s, 0, false),
            s.protocol != Protocol::AnyTls,
        ));
        let seed = if is_paired_protocol(server.protocol) {
            all_servers
                .iter()
                .find(|s| s.protocol == Protocol::Vless && same_account(&server, s))
                .unwrap_or(&server)
        } else {
            &server
        };
        if !crate::free::public(&server) {
            routes.extend(crate::xray::variants(&all_servers, seed));
        }
        if !server.personal_warp()
            && let Some(saved) = auto_route
            && crate::xray::base_id(&saved) == server.id
            && let Some(variant) = routes.iter().find(|s| s.id == saved)
        {
            server = variant.clone();
        }
        let (mut sb_cfg, mut loaded_ids) = build_singbox_config(&routes, &server, &cfg);
        let xray = match crate::xray::prepare(&mut sb_cfg, &routes).or_else(|err| {
            if routes.len() == all_servers.len() {
                return Err(err);
            }
            self.push_log(format!("Дополнительные режимы недоступны. {err}"));
            routes = all_servers.clone();
            if let Some(base) = all_servers
                .iter()
                .find(|s| s.id == crate::xray::base_id(&server.id))
            {
                server = base.clone();
            }
            (sb_cfg, loaded_ids) = build_singbox_config(&routes, &server, &cfg);
            crate::xray::prepare(&mut sb_cfg, &routes)
        }) {
            Ok(bridge) => bridge,
            Err(error) => {
                let native: Vec<_> = all_servers
                    .iter()
                    .filter(|s| s.transport.network != "xhttp")
                    .cloned()
                    .collect();
                if server.transport.network == "xhttp" {
                    let Some(backup) = native
                        .iter()
                        .filter(|s| cfg.auto_failover && same_account(&server, s))
                        .min_by_key(|s| reserve_rank(s, 0, false))
                    else {
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.vpn_status = VpnStatus::Error;
                        g.vpn_error = Some(error.clone());
                        return Err(error);
                    };
                    server = backup.clone();
                }
                self.push_toast(format!("{error}. Используется {}", server.name), true);
                (sb_cfg, loaded_ids) = build_singbox_config(&native, &server, &cfg);
                None
            }
        };
        if cfg.mixed_port == cfg.clash_api_port
            || [cfg.mixed_port, cfg.clash_api_port]
                .iter()
                .any(|port| TcpListener::bind(("127.0.0.1", *port)).is_err())
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.vpn_status = VpnStatus::Error;
            let msg = format!(
                "Порт {} или {} занят. Закройте другие VPN-клиенты.",
                cfg.mixed_port, cfg.clash_api_port
            );
            g.vpn_error = Some(msg.clone());
            return Err(msg);
        }

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.vpn_status = VpnStatus::Connecting;
            guard.vpn_error = None;
            guard.active_server_id = Some(server.id.clone());
            guard.routes = routes
                .into_iter()
                .filter(|r| loaded_ids.contains(&r.id))
                .collect();
            guard.route_status = vec!["Проверяю подключение…".into()];
            guard.loaded_node_ids = loaded_ids;
            guard.diagnostics = None;
            guard.exit_ip = None;
            guard.session_down_bytes = 0;
            guard.session_up_bytes = 0;
            guard.prev_total_down = 0;
            guard.prev_total_up = 0;
            guard.connections.clear();
            guard.kill_switch_blocked = false;
        }

        let cfg_path = active_singbox_config_path();
        if let Some(parent) = cfg_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let pretty = serde_json::to_string_pretty(&sb_cfg)
            .map_err(|e| format!("Config serialization failed: {e}"))?;
        std::fs::write(&cfg_path, pretty.as_bytes())
            .map_err(|e| format!("Failed writing sing-box config: {e}"))?;

        let check_out =
            run_hidden_command(&core_exe, &["check", "-c", &cfg_path.to_string_lossy()]);
        match check_out {
            Ok(out) if !out.status.success() => {
                let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.vpn_status = VpnStatus::Error;
                guard.vpn_error = Some(err_txt.clone());
                drop(guard);
                self.push_log(format!("[ERROR] sing-box check failed: {err_txt}"));
                self.push_toast(format!("Config error: {err_txt}"), true);
                return Err(err_txt);
            }
            Err(err) => {
                let msg = format!("Failed launching sing-box check: {err}");
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.vpn_status = VpnStatus::Error;
                guard.vpn_error = Some(msg.clone());
                return Err(msg);
            }
            Ok(_) => {}
        }

        let mut cmd = Command::new(&core_exe);
        cmd.args(["run", "-c", &cfg_path.to_string_lossy()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "windows")]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning sing-box: {e}"))?;

        crate::care::track(&child);
        if let Some(stdout) = child.stdout.take() {
            let eng = self.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    eng.push_log(line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let eng = self.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    eng.push_log(line);
                }
            });
        }

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.child = Some(child);
            guard.xray = xray;
        }

        let clash_port = cfg.clash_api_port;
        let mixed_port = cfg.mixed_port;
        let mut ready = false;
        for _ in 0..25 {
            if TcpStream::connect(("127.0.0.1", clash_port)).await.is_ok()
                && TcpStream::connect(("127.0.0.1", mixed_port)).await.is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(160)).await;
        }

        let _ = std::fs::remove_file(&cfg_path);
        if !ready {
            self.disconnect();
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.vpn_status = VpnStatus::Error;
            guard.vpn_error = Some("sing-box did not become ready in time".to_string());
            return Err("sing-box startup timeout".to_string());
        }

        if cfg.vpn_mode == "system_proxy" {
            if let Err(err) = system_proxy(Some(mixed_port)) {
                self.disconnect();
                return Err(format!("Ошибка системного прокси: {err}"));
            }
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.proxy_applied = true;
        }

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.vpn_status = VpnStatus::Connected;
            guard.connected_since = Some(now_unix_secs());
        }
        self.push_log(format!(
            "[Aether] Connected to {} ({}) via {}",
            server.name,
            server.protocol.label(),
            cfg.vpn_mode
        ));

        let eng = self.clone();
        tokio::spawn(async move {
            eng.check_routes(true).await;
        });

        Ok(())
    }

    pub fn is_public(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_server_id
            .as_deref()
            .is_some_and(|id| id.starts_with("free-"))
    }
    pub fn disconnect(&self) {
        if self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .child
            .is_some()
        {
            crate::care::event("Отключено");
        }
        self.stop_child_only();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.proxy_applied || guard.kill_switch_blocked {
            if let Err(e) = system_proxy(None) {
                warn!("Не удалось восстановить прокси Windows: {e}");
            }
            guard.proxy_applied = false;
            guard.kill_switch_blocked = false;
        }
        guard.vpn_status = VpnStatus::Disconnected;
        guard.vpn_error = None;
        guard.connected_since = None;
        guard.loaded_node_ids.clear();
        guard.routes.clear();
        guard.route_status.clear();
        guard.active_server_id = None;
        guard.diagnostics = None;
        guard.exit_ip = None;
        guard.download_bps = 0;
        guard.upload_bps = 0;
        guard.connections.clear();
        drop(guard);
        self.bandwidth.flush();
        self.push_log("[Aether] Disconnected cleanly".to_string());
    }

    pub fn shutdown(&self) {
        crate::zapret::stop();
        self.stop_flag.store(true, Ordering::Relaxed);
        self.disconnect();
    }

    fn stop_child_only(&self) {
        let mut child_opt = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.xray.take();
            guard.child.take()
        };
        if let Some(mut child) = child_opt.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub async fn install_core(&self) -> Result<String, String> {
        if crate::config::bundled_core("sing-box.exe").is_file() {
            return probe_singbox_version()
                .ok_or("Переустановите клиент для восстановления ядра".into());
        }
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.core_installing {
                return Err("Installation already in progress".to_string());
            }
            guard.core_installing = true;
        }

        let res = self.download_and_extract_singbox().await;
        let version = probe_singbox_version();

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.core_installing = false;
            guard.core_version = version.clone();
        }

        match res {
            Ok(()) => {
                let v = version.unwrap_or_else(|| "1.14.8".to_string());
                self.push_toast(format!("sing-box v{v} installed"), false);
                Ok(v)
            }
            Err(err) => {
                self.push_toast(format!("Core install failed: {err}"), true);
                Err(err)
            }
        }
    }

    async fn download_and_extract_singbox(&self) -> Result<(), String> {
        let dir = core_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("Dir error: {e}"))?;
        let zip_path = dir.join("sing-box.zip");
        let resp = self
            .http_client
            .get(SINGBOX_DOWNLOAD_URL)
            .send()
            .await
            .map_err(|e| format!("Download error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let bytes = resp.bytes().await.map_err(|e| format!("Read error: {e}"))?;
        std::fs::write(&zip_path, &bytes).map_err(|e| format!("Write error: {e}"))?;

        let target_exe = singbox_exe_path();
        #[cfg(target_os = "windows")]
        {
            let ps_script = format!(
                "$tmp = Join-Path $env:TEMP 'aether-sb-unpack'; \
                 if (Test-Path $tmp) {{ Remove-Item -Recurse -Force $tmp }}; \
                 Expand-Archive -Path '{}' -DestinationPath $tmp -Force; \
                 $bin = Get-ChildItem -Path $tmp -Filter 'sing-box.exe' -Recurse | Select-Object -First 1; \
                 Copy-Item $bin.FullName '{}' -Force; \
                 Remove-Item -Recurse -Force $tmp",
                zip_path.to_string_lossy().replace('\'', "''"),
                target_exe.to_string_lossy().replace('\'', "''")
            );
            let out = run_hidden_command(
                &PathBuf::from("powershell"),
                &["-NoProfile", "-NonInteractive", "-Command", &ps_script],
            )
            .map_err(|e| format!("Extraction spawn error: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).into_owned());
            }
        }
        let _ = std::fs::remove_file(&zip_path);
        if !target_exe.exists() {
            return Err("sing-box.exe missing after extraction".to_string());
        }
        Ok(())
    }

    /// Downloads official SagerNet binary `.srs` rule-set databases atomically into `rules_dir()`.
    pub async fn update_rule_sets(&self) -> Result<(), String> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.rules_updating {
                return Err("Rule-sets update already in progress".to_string());
            }
            guard.rules_updating = true;
        }

        let targets = [
            (SRS_GEOSITE_RU_URL, srs_geosite_ru_path()),
            (SRS_GEOIP_RU_URL, srs_geoip_ru_path()),
            (SRS_GEOSITE_ADS_URL, srs_geosite_ads_path()),
        ];

        let dir = rules_dir();
        let res: Result<(), String> = async {
            std::fs::create_dir_all(&dir).map_err(|e| format!("Rules dir error: {e}"))?;
            for (url, dest) in targets {
                let resp = self
                    .http_client
                    .get(url)
                    .send()
                    .await
                    .map_err(|e| format!("Rule download error: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("HTTP {} for {url}", resp.status().as_u16()));
                }
                let bytes = resp.bytes().await.map_err(|e| format!("Read error: {e}"))?;
                let tmp = dest.with_extension("srs.tmp");
                std::fs::write(&tmp, &bytes).map_err(|e| format!("Write error: {e}"))?;
                if dest.exists() {
                    let _ = std::fs::remove_file(&dest);
                }
                std::fs::rename(&tmp, &dest).map_err(|e| format!("Rename error: {e}"))?;
            }
            Ok(())
        }
        .await;

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.rules_updating = false;
        }

        match res {
            Ok(()) => {
                self.push_toast("Базы маршрутизации .srs обновлены", false);
                Ok(())
            }
            Err(err) => {
                self.push_toast(format!("Ошибка обновления .srs: {err}"), true);
                Err(err)
            }
        }
    }

    /// Runs live tunnel speedtest and Exit IP / Cloudflare trace leak verification.
    // Only check loaded profiles belonging to this account.
    async fn diagnose_pair(&self, active: &Option<String>) -> Vec<String> {
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let nodes = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(a) = g.routes.iter().find(|s| Some(&s.id) == active.as_ref()) else {
                return vec![];
            };
            if !route_family(a.protocol)
                || a.credential.is_empty()
                || g.vpn_status != VpnStatus::Connected
            {
                return vec![];
            }
            g.routes
                .iter()
                .filter(|s| same_account(a, s) && g.loaded_node_ids.contains(&s.id))
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
        };
        let direct = async {
            let mut jobs = Vec::new();
            for s in &nodes {
                let udp = s.protocol == Protocol::Hysteria2;
                let (host, port, tun) = (s.host.clone(), s.port, cfg.vpn_mode == "tun");
                jobs.push(tokio::spawn(async move {
                    if udp {
                        "UDP / QUIC"
                    } else if tun {
                        "TUN"
                    } else {
                        endpoint_check(&host, port).await
                    }
                }));
            }
            let mut results = Vec::new();
            for job in jobs {
                results.push(job.await.unwrap_or("Ошибка TCP"))
            }
            results
        };
        let (ports, tests) =
            tokio::join!(direct, self.clash_urltest_batch(cfg.clash_api_port, &nodes));
        nodes
            .iter()
            .zip(ports)
            .map(|(s, port)| {
                let kind = crate::xray::label(s);
                let result = match tests.get(&s.id).copied().flatten() {
                    Some(n) => format!("HTTPS {n} мс"),
                    None => "HTTPS не прошёл".into(),
                };
                format!("{kind} · {port} · {result}")
            })
            .collect()
    }

    pub async fn run_diagnostics(&self) -> DiagnosticsResult {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.diagnostics_running {
                return guard.diagnostics.clone().unwrap_or_default();
            }
            guard.diagnostics_running = true;
        }

        let (connected, mixed_port, dns_protect, active, transport) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            (
                guard.vpn_status == VpnStatus::Connected,
                cfg.mixed_port,
                cfg.dns_protect,
                guard.active_server_id.clone(),
                guard
                    .routes
                    .iter()
                    .find(|s| Some(&s.id) == guard.active_server_id.as_ref())
                    .map(crate::xray::label),
            )
        };

        let client_res = if connected {
            Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
                .map_err(|e| e.to_string())
                .and_then(|proxy| {
                    reqwest::Client::builder()
                        .proxy(proxy)
                        .user_agent("RKN-Nice-Try-VPN-Diag/1.2")
                        .timeout(Duration::from_secs(12))
                        .build()
                        .map_err(|e| e.to_string())
                })
        } else {
            Err("Сначала подключите VPN".to_string())
        };

        let mut diag = DiagnosticsResult {
            transport,
            tested_at: now_unix_secs(),
            connected,
            dns_protect,
            ..Default::default()
        };

        let checks = self.diagnose_pair(&active);
        let measure = async {
            match client_res {
                Err(err) => {
                    diag.error = Some(err);
                }
                Ok(client) => {
                    let t0 = Instant::now();
                    if let Some((ip, warp, colo)) = trace(&client).await {
                        diag.latency_ms = Some(t0.elapsed().as_millis().max(1) as u32);
                        diag.exit_ip = Some(ip);
                        diag.warp = warp;
                        diag.trace_colo = colo;
                    } else {
                        diag.error = Some("Не удалось проверить выход через Cloudflare".into());
                    }
                    let gstatic_ok = client
                        .get("https://www.gstatic.com/generate_204")
                        .send()
                        .await
                        .is_ok_and(|r| r.status().as_u16() == 204);
                    if !gstatic_ok {
                        diag.error = Some("Проверка HTTPS не прошла (gstatic)".into());
                    }
                    if diag.exit_ip.is_none() && !gstatic_ok {
                        diag.error = Some("Оба сайта недоступны через локальный прокси".into());
                        return;
                    }
                    let dl_start = Instant::now();
                    if let Ok(mut resp) = client
                        .get("https://speed.cloudflare.com/__down?bytes=5000000")
                        .send()
                        .await
                    {
                        let mut total_bytes: u64 = 0;
                        while let Ok(Some(chunk)) = resp.chunk().await {
                            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                        }
                        let secs = dl_start.elapsed().as_secs_f64().max(0.05);
                        if total_bytes == 5_000_000 && resp.status().is_success() {
                            let mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
                            diag.speed_dl_mbps = Some((mbps * 10.0).round() / 10.0);
                        }
                    }
                }
            }
        };
        let (paths, ()) = tokio::join!(checks, measure);
        diag.paths = paths;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.diagnostics_running = false;
        if guard.active_server_id != active
            || connected != (guard.vpn_status == VpnStatus::Connected)
        {
            return DiagnosticsResult::default();
        }
        guard.diagnostics = Some(diag.clone());
        guard.exit_ip = diag.exit_ip.clone();
        diag
    }

    async fn refresh_exit_ip(&self, mixed_port: u16) {
        let Ok(proxy) = Proxy::all(format!("http://127.0.0.1:{mixed_port}")) else {
            return;
        };
        let Ok(client) = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_secs(10))
            .build()
        else {
            return;
        };

        let active = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_server_id
            .clone();
        if let Some(info) = fetch_exit_ip_with_client(&client).await {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.vpn_status == VpnStatus::Connected && guard.active_server_id == active {
                guard.exit_ip = Some(info);
            }
        }
    }

    fn ensure_selected_server(&self) {
        let first_id = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.servers.first().map(|s| s.id.clone())
        };
        if let Some(fid) = first_id {
            let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
            if cfg.selected_server_id.is_none() {
                cfg.selected_server_id = Some(fid);
                let _ = cfg.save();
            }
        }
    }

    fn spawn_monitor_loop(&self) {
        let eng = self.clone();
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let monitor = eng.clone();
                tokio::spawn(async move {
                    let mut poll = 0u32;
                    while !monitor.stop_flag.load(Ordering::Relaxed) {
                        let before = now_unix_secs();
                        tokio::time::sleep(Duration::from_secs(12)).await;
                        let wake = now_unix_secs().saturating_sub(before) > 24;
                        let changed = if (wake || poll % 10 == 0) && !cfg!(test) {
                            tokio::task::spawn_blocking(crate::care::network)
                                .await
                                .unwrap_or(false)
                        } else {
                            false
                        };
                        poll = poll.wrapping_add(1);
                        if changed { crate::free::network_changed(); }
                        if wake || changed {
                            let mut g = monitor.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if g.vpn_status == VpnStatus::Connected {
                                g.exit_ip = None;
                                g.diagnostics = None;
                                crate::care::event(if wake {
                                    "Выход из сна · проверка"
                                } else {
                                    "Сеть изменилась · проверка"
                                });
                            }
                        }
                        monitor.check_routes(wake || changed).await;
                    }
                });
                while !eng.stop_flag.load(Ordering::Relaxed) {
                    eng.tick_once().await;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        });
    }

    async fn tick_once(&self) {
        let (status, clash_port, should_check_subs) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());

            if let Some(child) = guard.child.as_mut()
                && let Ok(Some(exit_status)) = child.try_wait()
            {
                guard.child = None;
                guard.xray.take();
                let was_active = matches!(
                    guard.vpn_status,
                    VpnStatus::Connected | VpnStatus::Connecting
                );
                if was_active {
                    crate::care::event("Ядро остановилось");
                    let msg = format!("sing-box exited unexpectedly ({exit_status})");
                    warn!("{msg}");
                    guard.vpn_status = VpnStatus::Error;
                    guard.vpn_error = Some(msg.clone());
                    guard.download_bps = 0;
                    guard.upload_bps = 0;
                    guard.connections.clear();
                    if cfg.kill_switch && cfg.vpn_mode == "system_proxy" {
                        if let Err(e) = system_proxy(Some(9)) {
                            warn!("Сбой Kill Switch: {e}");
                        }
                        guard.kill_switch_blocked = true;
                    } else if guard.proxy_applied {
                        if let Err(e) = system_proxy(None) {
                            warn!("Не удалось восстановить прокси Windows: {e}");
                        }
                        guard.proxy_applied = false;
                    }
                    drop(guard);
                    self.push_log(format!("[WATCHDOG] {msg}"));
                    self.push_toast(msg, true);
                    return;
                }
            }

            guard.sub_tick_counter = guard.sub_tick_counter.saturating_add(1);
            let check_subs = guard.sub_tick_counter.is_multiple_of(60);
            (guard.vpn_status, cfg.clash_api_port, check_subs)
        };

        if should_check_subs {
            if !cfg!(test) {
                crate::free::schedule(false);
            }
            if !self.is_public() {
                self.check_due_subscriptions();
            }
        }

        if status != VpnStatus::Connected {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.speed_history.len() >= 60 {
                guard.speed_history.pop_front();
            }
            guard.speed_history.push_back(SpeedPoint::default());
            return;
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ClashMeta {
            host: Option<String>,
            destination_ip: Option<String>,
            destination_port: Option<String>,
            network: Option<String>,
            process_path: Option<String>,
        }
        #[derive(Deserialize)]
        struct ClashConn {
            id: Option<String>,
            upload: Option<u64>,
            download: Option<u64>,
            start: Option<String>,
            chains: Option<Vec<String>>,
            rule: Option<String>,
            metadata: Option<ClashMeta>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ClashConnsResp {
            download_total: Option<u64>,
            upload_total: Option<u64>,
            connections: Option<Vec<ClashConn>>,
        }

        let url = format!("http://127.0.0.1:{clash_port}/connections");
        if let Ok(resp) = self.local_client.get(&url).send().await
            && let Ok(parsed) = resp.json::<ClashConnsResp>().await
        {
            let total_down = parsed.download_total.unwrap_or(0);
            let total_up = parsed.upload_total.unwrap_or(0);
            let mapped: Vec<ActiveConnection> = parsed
                .connections
                .unwrap_or_default()
                .into_iter()
                .take(150)
                .map(|c| {
                    let meta = c.metadata.as_ref();
                    let proc_name = meta
                        .and_then(|m| m.process_path.as_deref())
                        .and_then(|p| p.rsplit(['\\', '/']).next())
                        .unwrap_or("")
                        .to_string();
                    ActiveConnection {
                        id: c.id.unwrap_or_default(),
                        host: meta
                            .and_then(|m| m.host.clone())
                            .filter(|h| !h.is_empty())
                            .or_else(|| meta.and_then(|m| m.destination_ip.clone()))
                            .unwrap_or_default(),
                        destination_ip: meta
                            .and_then(|m| m.destination_ip.clone())
                            .unwrap_or_default(),
                        destination_port: meta
                            .and_then(|m| m.destination_port.clone())
                            .unwrap_or_default(),
                        network: meta.and_then(|m| m.network.clone()).unwrap_or_default(),
                        process_name: proc_name,
                        rule: c.rule.unwrap_or_default(),
                        chain: c.chains.unwrap_or_default().join(" → "),
                        upload_bytes: c.upload.unwrap_or(0),
                        download_bytes: c.download.unwrap_or(0),
                        start: c.start.unwrap_or_default(),
                    }
                })
                .collect();

            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let down_delta = total_down.saturating_sub(guard.prev_total_down);
            let up_delta = total_up.saturating_sub(guard.prev_total_up);
            guard.prev_total_down = total_down;
            guard.prev_total_up = total_up;
            guard.download_bps = down_delta;
            guard.upload_bps = up_delta;
            guard.session_down_bytes = total_down;
            guard.session_up_bytes = total_up;
            guard.connections = mapped;
            if guard.speed_history.len() >= 60 {
                guard.speed_history.pop_front();
            }
            guard.speed_history.push_back(SpeedPoint {
                down_bps: down_delta,
                up_bps: up_delta,
            });
            drop(guard);

            self.bandwidth.record_delta(down_delta, up_delta);
        }
    }

    fn check_due_subscriptions(&self) {
        let now = now_unix_secs();
        let due: Vec<Subscription> = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .subscriptions
                .iter()
                .filter(|s| {
                    s.auto_update_hours > 0
                        && now.saturating_sub(s.updated_at) >= u64::from(s.auto_update_hours) * 3600
                })
                .cloned()
                .collect()
        };
        for sub in due {
            let eng = self.clone();
            tokio::spawn(async move {
                if eng
                    .add_or_refresh_subscription(sub.url, Some(sub.name), Some(sub.id.clone()))
                    .await
                    .is_err()
                {
                    let mut g = eng.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(s) = g
                        .subscriptions
                        .iter_mut()
                        .find(|s| s.id == sub.id && s.updated_at == sub.updated_at)
                    {
                        s.last_error = Some("Нет обновления. Сохранены прежние профили.".into());
                    }
                }
            });
        }
    }
}

async fn fetch_exit_ip_with_client(client: &reqwest::Client) -> Option<ExitIpInfo> {
    trace(client).await.map(|t| t.0)
}

async fn personal_exit(port: u16) -> Option<ExitIpInfo> {
    let client = reqwest::Client::builder()
        .proxy(Proxy::all(format!("http://127.0.0.1:{port}")).ok()?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build().ok()?;
    for url in ["https://www.cloudflare.com/cdn-cgi/trace", "https://one.one.one.one/cdn-cgi/trace"] {
        if let Some((ip, Some(warp), _)) = trace_url(&client, url).await
            && matches!(warp.as_str(), "on" | "plus")
            && ip.ip.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return Some(ip);
        }
    }
    None
}

async fn trace(client: &reqwest::Client) -> Option<(ExitIpInfo, Option<String>, Option<String>)> {
    trace_url(client, "https://www.cloudflare.com/cdn-cgi/trace").await
}

async fn trace_url(client: &reqwest::Client, url: &str) -> Option<(ExitIpInfo, Option<String>, Option<String>)> {
    let body = client
        .get(url)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .await
        .ok()?;
    let field = |prefix: &str| {
        body.lines()
            .find_map(|s| s.strip_prefix(prefix))
            .map(|v| v.trim().to_owned())
    };
    let ip = field("ip=")?.parse::<std::net::IpAddr>().ok()?.to_string();
    let loc = field("loc=");
    let warp = field("warp=");
    let isp = match warp.as_deref() {
        Some("on" | "plus") => Some("Cloudflare WARP".into()),
        _ => None,
    };
    Some((
        ExitIpInfo {
            ip,
            country: loc.clone(),
            country_code: loc,
            city: None,
            isp,
        },
        warp,
        field("colo="),
    ))
}

// Test only the configured TLS origin. Do not forward the key, path or headers,
// follow redirects, use third-party diagnostic sites directly, or weaken TLS.
async fn check_server_https(host: &str, port: u16) -> &'static str {
    let Ok(mut url) = url::Url::parse("https://localhost/") else {
        return "Некорректный адрес";
    };
    if url.set_host(Some(host)).is_err() || url.set_port(Some(port)).is_err() {
        return "Некорректный адрес";
    }
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()
    else {
        return "Ошибка проверки TLS";
    };
    match client.head(url).send().await {
        Ok(_) => "HTTPS сервера доступен",
        Err(e) if e.is_timeout() => "HTTPS сервера — тайм-аут",
        Err(_) => "HTTPS сервера — ошибка соединения или TLS",
    }
}

async fn endpoint_check(host: &str, port: u16) -> &'static str {
    match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        Ok(Ok(mut ips)) => {
            if ips.next().is_none() {
                "Нет адреса DNS"
            } else if tcp_ping_ms(host, port).await.is_some() {
                "TCP OK"
            } else {
                "TCP — нет ответа"
            }
        }
        _ => "Ошибка DNS",
    }
}

async fn tcp_ping_ms(host: &str, port: u16) -> Option<u32> {
    let start = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_millis(2500),
        TcpStream::connect((host, port)),
    )
    .await;
    match res {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}

pub fn apply_windows_autostart(enable: bool, elevated: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let task_name = "RKN_Nice_Try_VPN_Autostart";
        let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let run_val = "RKN_Nice_Try_VPN";

        // Always clear previous entries first so mode switches don't leave duplicates
        let _ = run_hidden_command(
            &PathBuf::from("schtasks.exe"),
            &["/Delete", "/TN", task_name, "/F"],
        );
        let _ = run_hidden_command(
            &PathBuf::from("reg.exe"),
            &["delete", run_key, "/v", run_val, "/f"],
        );

        if !enable {
            return Ok(());
        }

        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let quoted_exe = format!("\"{}\"", exe.to_string_lossy());

        if elevated {
            if !is_running_as_admin() {
                return Err(
                    "Для автозапуска без окна UAC сначала выберите «Включить TUN»".to_string(),
                );
            }
            let out = run_hidden_command(
                &PathBuf::from("schtasks.exe"),
                &[
                    "/Create",
                    "/TN",
                    task_name,
                    "/TR",
                    &quoted_exe,
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "HIGHEST",
                    "/F",
                ],
            )
            .map_err(|e| format!("schtasks failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
        } else {
            let out = run_hidden_command(
                &PathBuf::from("reg.exe"),
                &[
                    "add",
                    run_key,
                    "/v",
                    run_val,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &quoted_exe,
                    "/f",
                ],
            )
            .map_err(|e| format!("reg add failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (enable, elevated);
        Ok(())
    }
}

pub fn is_running_as_admin() -> bool {
    #[cfg(target_os = "windows")]
    {
        // SAFETY: `IsUserAnAdmin` takes no pointers and queries current process token elevation.
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

#[derive(serde::Serialize, Deserialize, Debug, PartialEq, Clone)]
struct ProxySnapshot {
    enabled: Option<u32>,
    server: Option<String>,
    bypass: Option<String>,
}
#[derive(serde::Serialize, Deserialize)]
struct ProxyBackup {
    previous: ProxySnapshot,
    applied: ProxySnapshot,
}

fn read_setting<T: winreg::types::FromRegValue>(
    key: &winreg::RegKey,
    name: &str,
) -> std::io::Result<Option<T>> {
    match key.get_value(name) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn write_setting<T: winreg::types::ToRegValue>(
    key: &winreg::RegKey,
    name: &str,
    value: &Option<T>,
) -> std::io::Result<()> {
    if let Some(v) = value {
        return key.set_value(name, v);
    }
    match key.delete_value(name) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
impl ProxySnapshot {
    fn read(key: &winreg::RegKey) -> std::io::Result<Self> {
        Ok(Self {
            enabled: read_setting(key, "ProxyEnable")?,
            server: read_setting(key, "ProxyServer")?,
            bypass: read_setting(key, "ProxyOverride")?,
        })
    }
    fn write(&self, key: &winreg::RegKey) -> std::io::Result<()> {
        write_setting(key, "ProxyServer", &self.server)?;
        write_setting(key, "ProxyOverride", &self.bypass)?;
        write_setting(key, "ProxyEnable", &self.enabled)
    }
}

fn update_proxy(
    key: &winreg::RegKey,
    path: &std::path::Path,
    port: Option<u16>,
) -> anyhow::Result<()> {
    let current = ProxySnapshot::read(key)?;
    let previous = if path.exists() {
        let backup: ProxyBackup = serde_json::from_slice(&std::fs::read(path)?)?;
        if backup.applied != current {
            // Windows or a different application has taken control.
            std::fs::remove_file(path)?;
            if port.is_some() {
                anyhow::bail!("Прокси Windows изменён другой программой")
            }
            return Ok(());
        }
        backup.previous
    } else if port.is_none() {
        return Ok(());
    } else {
        current.clone()
    };
    if let Some(port) = port {
        let applied=ProxySnapshot{enabled:Some(1),server:Some(format!("127.0.0.1:{port}")),bypass:Some("localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>".into())};
        let data = serde_json::to_vec(&ProxyBackup {
            previous: previous.clone(),
            applied: applied.clone(),
        })?;
        std::fs::create_dir_all(
            path.parent()
                .ok_or_else(|| anyhow::anyhow!("Missing data directory"))?,
        )?;
        let temp = path.with_extension("tmp");
        std::fs::write(&temp, data)?;
        std::fs::rename(temp, path)?;
        if let Err(e) = applied.write(key) {
            previous.write(key)?;
            std::fs::remove_file(path)?;
            return Err(e.into());
        }
    } else {
        previous.write(key)?;
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn system_proxy(port: Option<u16>) -> anyhow::Result<()> {
    let path = app_data_dir().join("proxy-session.json");
    if port.is_none() && !path.exists() {
        return Ok(());
    }
    let key = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        winreg::enums::KEY_QUERY_VALUE | winreg::enums::KEY_SET_VALUE,
    )?;
    update_proxy(&key, &path, port)?;
    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            hinternet: *mut std::ffi::c_void,
            dwoption: u32,
            lpbuffer: *const std::ffi::c_void,
            dwbufferlength: u32,
        ) -> i32;
    }
    // SAFETY: Null handle broadcasts `INTERNET_OPTION_SETTINGS_CHANGED` (39) and `INTERNET_OPTION_REFRESH` (37).
    unsafe {
        let _ = InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null(), 0);
        let _ = InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null(), 0);
    }
    Ok(())
}

fn probe_singbox_version() -> Option<String> {
    let exe = singbox_exe_path();
    if !exe.exists() {
        return None;
    }
    let out = run_hidden_command(&exe, &["version"]).ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().last())
        .map(str::to_string)
}

fn run_hidden_command(exe: &PathBuf, args: &[&str]) -> std::io::Result<std::process::Output> {
    let mut cmd = Command::new(exe);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output()
}

fn parse_userinfo_header(
    header: Option<&str>,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let Some(h) = header else {
        return (None, None, None, None);
    };
    let mut up = None;
    let mut down = None;
    let mut total = None;
    let mut expire = None;
    for part in h.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let val = v.trim().parse::<u64>().ok();
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => up = val,
                "download" => down = val,
                "total" => total = val,
                "expire" => expire = val,
                _ => {}
            }
        }
    }
    (up, down, total, expire)
}

fn decode_profile_title(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("base64:")
        && let Some(decoded) = crate::parser::decode_base64_utf8(rest)
    {
        return decoded;
    }
    raw.trim().to_string()
}

fn host_label_from_url(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "Subscription".to_string())
}

fn load_json_vec<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Vec<T> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<T>>(&b).ok())
        .unwrap_or_default()
}

fn save_json_vec<T: serde::Serialize>(path: &PathBuf, items: &[T]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, json.as_bytes()).is_ok() {
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn ensure_clean_exit_proxy() {
    if let Err(e) = system_proxy(None) {
        warn!("Не удалось восстановить прокси Windows: {e}");
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "Requires a private two-profile input on stdin and bundled cores"]
async fn live_pair() {
    assert!(std::env::var_os("VPN_TEST_DATA").is_some());
    let input = std::io::read_to_string(std::io::stdin()).unwrap();
    let mut profiles = parse_import_text(&input, None, None);
    assert_eq!(profiles.len(), 2);
    profiles.sort_by_key(|p| p.transport.network != "xhttp");
    assert!(profiles[0].transport.network == "xhttp" && profiles[1].tls.security == "reality");
    assert!(profiles[0].credential == profiles[1].credential);
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let cfg = AppConfig {
        vpn_mode: "manual".into(),
        mixed_port: free(),
        clash_api_port: free(),
        ..Default::default()
    };
    let engine = VpnEngine::new(
        Arc::new(RwLock::new(cfg)),
        Arc::new(BandwidthTracker::load()),
    );
    engine.inner.lock().unwrap().servers = profiles.clone();
    let result = async {
        engine
            .connect(Some(profiles[0].id.clone()))
            .await
            .map_err(|_| "connect")?;
        let tls_status = check_server_https(&profiles[0].host, profiles[0].port).await;
        println!("XHTTP check {tls_status}");
        let d = engine.run_diagnostics().await;
        println!(
            "XHTTP WARP={:?} HTTPS={:?} speed={:?}",
            d.warp, d.error, d.speed_dl_mbps
        );
        engine.inner.lock().unwrap().xray.take();
        for _ in 0..45 {
            if engine.inner.lock().unwrap().active_server_id.as_ref() == Some(&profiles[1].id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let switched =
            engine.inner.lock().unwrap().active_server_id.as_ref() == Some(&profiles[1].id);
        println!("switched={switched}");
        let b = engine.run_diagnostics().await;
        println!("switched probes {:?} {:?}", d.paths, b.paths);
        println!(
            "REALITY WARP={:?} HTTPS={:?} speed={:?}",
            b.warp, b.error, b.speed_dl_mbps
        );
        engine.disconnect();
        // Force a DNS failure for the primary, keeping its TLS name intact.
        let mut broken = profiles.clone();
        broken[0].host = "missing.invalid".into();
        engine.inner.lock().unwrap().servers = broken;
        engine
            .connect(Some(profiles[0].id.clone()))
            .await
            .map_err(|_| "dns test")?;
        let (api, mixed) = {
            let cfg = engine.config.read().unwrap();
            (cfg.clash_api_port, cfg.mixed_port)
        };
        let mut extra_ok = true;
        {
            let _lock = engine.route_lock.lock().await;
            for (base, suffix) in [(0, "_http1"), (1, "_xr")] {
                let target = node_tag(&format!("{}{suffix}", profiles[base].id));
                let selected = engine
                    .local_client
                    .put(format!("http://127.0.0.1:{api}/proxies/proxy"))
                    .json(&serde_json::json!({"name":target}))
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success());
                let client = reqwest::Client::builder()
                    .proxy(Proxy::all(format!("http://127.0.0.1:{mixed}")).unwrap())
                    .timeout(Duration::from_secs(10))
                    .build()
                    .unwrap();
                let ok = selected
                    && trace(&client)
                        .await
                        .is_some_and(|(_, warp, _)| warp.as_deref() == Some("on"));
                println!("switched {suffix} WARP={ok}");
                extra_ok &= ok;
            }
        }
        engine.disconnect();
        profiles[1].host = "127.0.0.1".into();
        profiles[1].port = free();
        engine.inner.lock().unwrap().servers = profiles.clone();
        engine
            .connect(Some(profiles[1].id.clone()))
            .await
            .map_err(|_| "reverse")?;
        engine.check_routes(true).await;
        let reverse =
            engine.inner.lock().unwrap().active_server_id.as_ref() == Some(&profiles[0].id);
        println!("switched back={reverse}");
        Ok::<_, &str>(
            reverse
                && extra_ok
                && d.paths.len() == 4
                && d.paths.iter().all(|s| s.contains(" мс"))
                && b.paths[0].contains("не прошёл")
                && b.paths[1].contains(" мс")
                && switched
                && [d, b]
                    .iter()
                    .all(|r| r.error.is_none() && r.warp.as_deref() == Some("on")),
        )
    }
    .await;
    engine.shutdown();
    assert_eq!(result, Ok(true));
}

#[test]
fn restore_only_owned_proxy_values() {
    // Use a fresh per-test key, never Windows Internet Settings.
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let id = hex::encode(nonce);
    let path = std::env::temp_dir().join(format!("vpn-proxy-{id}.json"));
    let keyname = format!(r"Software\AetherVpnTest_{id}");
    let root = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let (key, _) = root.create_subkey(&keyname).unwrap();
    key.set_value("ProxyEnable", &1u32).unwrap();
    key.set_value("ProxyServer", &"proxy.test:8123").unwrap();
    let initial = ProxySnapshot::read(&key).unwrap();
    update_proxy(&key, &path, Some(10808)).unwrap();
    update_proxy(&key, &path, Some(9)).unwrap();
    update_proxy(&key, &path, None).unwrap();
    assert_eq!(initial, ProxySnapshot::read(&key).unwrap());
    update_proxy(&key, &path, Some(10808)).unwrap();
    key.set_value("ProxyServer", &"changed.test:1234").unwrap();
    update_proxy(&key, &path, None).unwrap();
    assert_eq!(
        ProxySnapshot::read(&key).unwrap().server.as_deref(),
        Some("changed.test:1234")
    );
    assert!(!path.exists());
    drop(key);
    root.delete_subkey(&keyname).unwrap();
}

#[cfg(test)]
#[test]
fn score_requires_consistent_https() {
    assert_eq!(route_score(Some(1), None, false), None);
    assert_eq!(route_score(None, Some(1), true), None);
    assert_eq!(route_score(Some(20), Some(380), false), Some(380));
    assert_eq!(route_score(Some(70), Some(100), true), Some(50));
    assert_eq!(route_score(Some(1), Some(20), true), Some(0));
}

#[cfg(test)]
#[test]
fn personal_priority_is_scoped() {
    let x = crate::parser::parse_single_uri("vless://11111111-2222-3333-4444-555555555555@anisolo.online:443?type=xhttp&security=tls&sni=anisolo.online").unwrap();
    let mut h = crate::parser::parse_single_uri("hy2://test@anisolo.online:443?sni=anisolo.online").unwrap();
    h.pair_id = Some(hex::encode(&Sha256::digest(format!("pair-v1:{}", x.credential))[..16]));
    let mut other = x.clone();
    other.subscription_id = Some("another".into());
    other.id = "other".into();
    let profiles = [h.clone(), other, x.clone()];
    assert!(auto_start(&h, &profiles, Some(&h.id)).is_some_and(|s| s.id == x.id));
    assert!(reserve_rank(&x, 400, false) < reserve_rank(&h, 20, false));
    assert!(reserve_rank(&x, 400, true) > reserve_rank(&h, 20, true));
    let mut public = x.clone();
    public.id = "free-example".to_string();
    assert!(!public.personal_warp());
    assert!(!same_account(&public, &x));
}

#[cfg(test)]
#[tokio::test]
#[ignore = "Uses personal profiles on stdin and isolated local ports"]
async fn live_personal_recovery() {
    assert!(std::env::var_os("VPN_TEST_DATA").is_some());
    let profiles = parse_import_text(&std::io::read_to_string(std::io::stdin()).unwrap(), None, Some("isolated"));
    assert!(profiles.len() == 3 && profiles.iter().all(ServerProfile::personal_warp));
    let udp = profiles.iter().find(|s| s.protocol == Protocol::Hysteria2).unwrap();
    let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let cfg = AppConfig {
        vpn_mode: "manual".into(), mixed_port: free(), clash_api_port: free(),
        selected_server_id: Some(udp.id.clone()), auto_failover: true, ..Default::default()
    };
    let engine = VpnEngine::new(Arc::new(RwLock::new(cfg)), Arc::new(BandwidthTracker::load()));
    engine.inner.lock().unwrap().servers = profiles;
    let test = async {
        engine.connect(None).await.map_err(|_| "startup")?;
        for _ in 0..100 {
            if engine.inner.lock().unwrap().exit_ip.is_some() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let verified = |protocol| {
            let snap = engine.snapshot(None);
            snap.active_server.is_some_and(|s| s.protocol == protocol)
                && snap.exit_ip.is_some_and(|ip| ip.isp.as_deref() == Some("Cloudflare WARP")
                    && ip.ip.parse::<std::net::Ipv4Addr>().is_ok())
        };
        if !verified(Protocol::Vless) { return Err("XHTTP IPv4 WARP"); }
        println!("XHTTP IPv4 WARP confirmed");
        let pid = {
            let mut g = engine.inner.lock().unwrap();
            g.xray.take();
            g.child.as_ref().map(Child::id)
        };
        for _ in 0..200 {
            if verified(Protocol::AnyTls) { break; }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if !verified(Protocol::AnyTls) || engine.inner.lock().unwrap().child.as_ref().map(Child::id) != pid {
            return Err("automatic AnyTLS recovery");
        }
        println!("AnyTLS IPv4 WARP confirmed after terminating the Xray bridge");
        Ok(())
    }.await;
    engine.shutdown();
    assert_eq!(test, Ok(()));
}

#[cfg(test)]
#[test]
fn extra_protocol_pairing() {
    let parse = crate::parser::parse_single_uri;
    let mut h = parse(
        "hy2://demo@example.com:443?sni=example.com&amp;pair=0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    let t = parse("trojan://other@example.com:443?pair=0123456789abcdef0123456789abcdef").unwrap();
    assert!(same_account(&h, &t) && same_account(&t, &h));
    let nodes = [t.clone(), h.clone()];
    assert_eq!(auto_start(&t, &nodes, Some(&t.id)).unwrap().protocol, Protocol::Hysteria2);
    assert!(reserve_rank(&h, 400, false) < reserve_rank(&t, 10, false));
    assert!(reserve_rank(&h, 400, true) > reserve_rank(&t, 10, true));
    assert!(auto_start(&t, &nodes[..1], None).is_none());
    h.subscription_id = Some("other".into());
    assert!(!same_account(&h, &t));
    assert!(auto_start(&t, std::slice::from_ref(&h), Some(&h.id)).is_none());
    h.subscription_id = None;
    h.pair_id = None;
    assert!(!same_account(&t, &h));
    assert!(
        parse("hy2://demo@example.com:443?insecure=1&pair=0123456789abcdef0123456789abcdef")
            .is_err()
    );
}

#[cfg(test)]
#[test]
fn pairing_is_scoped() {
    let mut v = ServerProfile {
        id: "one".into(),
        credential: "test".into(),
        ..Default::default()
    };
    let mut t = ServerProfile {
        id: "two".into(),
        credential: "other".into(),
        protocol: Protocol::AnyTls,
        ..Default::default()
    };
    assert!(!same_account(&v, &t));
    t.pair_id = Some(hex::encode(&Sha256::digest(b"pair-v1:test")[..16]));
    assert!(same_account(&v, &t) && same_account(&t, &v));
    v.credential = "other user".into();
    assert!(!same_account(&v, &t) && !same_account(&t, &v));
}

#[cfg(test)]
#[tokio::test]
#[ignore = "Reads VLESS pair and AnyTLS from stdin, uses private loopback ports"]
async fn live_triple() {
    assert!(std::env::var_os("VPN_TEST_DATA").is_some());
    let input = std::io::read_to_string(std::io::stdin()).unwrap();
    let profiles = parse_import_text(&input, None, None);
    assert!(matches!(profiles.len(), 3 | 5));
    let t = profiles
        .iter()
        .find(|s| s.protocol == Protocol::AnyTls)
        .unwrap();
    assert!(profiles.iter().all(|s| same_account(s, t)));
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let cfg = AppConfig {
        vpn_mode: "manual".into(),
        mixed_port: free(),
        clash_api_port: free(),
        ..Default::default()
    };
    let engine = VpnEngine::new(
        Arc::new(RwLock::new(cfg)),
        Arc::new(BandwidthTracker::load()),
    );
    let test = async {
        let mut bad = profiles.clone();
        for n in &mut bad {
            n.host = "127.0.0.1".into();
            n.port = free();
            n.latency_ms = Some(1);
        }
        engine.inner.lock().unwrap().servers = bad;
        if engine.connect_fastest().await.is_ok() || engine.inner.lock().unwrap().child.is_some() {
            return Err("stale ping");
        }
        engine.inner.lock().unwrap().servers = profiles.clone();
        engine.connect_fastest().await.map_err(|_| "cold start")?;
        for _ in 0..100 {
            if engine.inner.lock().unwrap().exit_ip.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if engine.snapshot(None).exit_ip.and_then(|i| i.isp).as_deref() != Some("Cloudflare WARP") {
            return Err("cold warp");
        }
        println!("route stale ping rejected, cold start WARP OK");
        engine.disconnect();
        if profiles.len() == 5 && !t.personal_warp() {
            engine.connect(None).await.map_err(|_| "auto start")?;
            for _ in 0..100 {
                if engine.snapshot(None).exit_ip.is_some() { break; }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let snap = engine.snapshot(None);
            if snap.active_server.map(|s| s.protocol) != Some(Protocol::Hysteria2)
                || snap.exit_ip.and_then(|i| i.isp).as_deref() != Some("Cloudflare WARP")
            {
                return Err("auto Hysteria2");
            }
            println!("route auto Hysteria2 WARP OK");
            engine.disconnect();
        }
        let mut cases = vec![
            (None, Protocol::AnyTls),
            (Some(Protocol::AnyTls), Protocol::Vless),
            (Some(Protocol::Vless), Protocol::AnyTls),
        ];
        if t.personal_warp() && profiles.iter().any(|s| s.protocol == Protocol::Hysteria2) {
            cases.extend([
                (Some(Protocol::Vless), Protocol::Hysteria2),
                (Some(Protocol::Hysteria2), Protocol::Vless),
            ]);
        }
        if profiles.len() == 5 {
            cases.extend([
                (Some(Protocol::AnyTls), Protocol::Hysteria2),
                (Some(Protocol::Hysteria2), Protocol::Trojan),
                (Some(Protocol::Trojan), Protocol::Hysteria2),
            ]);
        }
        for (failed, expected) in cases {
            let mut nodes = profiles.clone();
            let mut id = t.id.clone();
            for n in &mut nodes {
                if failed.is_some() && n.protocol != expected {
                    if n.personal_warp() {
                        n.tls.server_name = Some("invalid.example".into());
                    } else {
                        n.host = "127.0.0.1".into();
                        n.port = free();
                    }
                    if Some(n.protocol) == failed {
                        id = n.id.clone();
                    }
                }
            }
            engine.inner.lock().unwrap().servers = nodes;
            engine.connect(Some(id)).await.map_err(|_| "launch")?;
            for _ in 0..100 {
                if engine.inner.lock().unwrap().exit_ip.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let snap = engine.snapshot(None);
            let chosen = snap.active_server.map(|s| s.protocol).ok_or("active")?;
            let warp = snap
                .exit_ip
                .is_some_and(|ip| ip.isp.as_deref() == Some("Cloudflare WARP"));
            println!("route failed={failed:?} selected={chosen:?} warp={warp}");
            if !warp || chosen != expected {
                return Err("route");
            }
            if failed.is_none() {
                let pid = engine.inner.lock().unwrap().child.as_ref().map(Child::id);
                engine.connect_fastest().await.map_err(|_| "fastest")?;
                let g = engine.snapshot(None);
                if pid.is_none()
                    || engine.inner.lock().unwrap().child.as_ref().map(Child::id) != pid
                    || !g.route_status.iter().any(|s| s.contains(" мс / "))
                    || g.exit_ip.and_then(|ip| ip.isp).as_deref() != Some("Cloudflare WARP")
                {
                    return Err("hot switch");
                }
                println!("route double HTTPS and same process OK");
                if std::env::var_os("RKN_GAME_TEST").is_some() {
                    let port = engine.snapshot(None).config.mixed_port;
                    let result =
                        tokio::time::timeout(Duration::from_secs(20), crate::care::game(port))
                            .await
                            .ok()
                            .flatten();
                    println!("route game {result:?}");
                }
                let d = engine.run_diagnostics().await;
                println!(
                    "paths {} success {}",
                    d.paths.len(),
                    d.paths.iter().filter(|p| p.contains(" мс")).count()
                );
                let seed = profiles.iter().find(|s| s.protocol == Protocol::Vless).unwrap();
                let expected_paths = profiles.len() + crate::xray::variants(&profiles, seed).len();
                if d.paths.len() != expected_paths || !d.paths.iter().all(|p| p.contains(" мс"))
                {
                    return Err("probes");
                }
            }
            engine.disconnect();
        }
        Ok::<_, &str>(())
    }
    .await;
    engine.shutdown();
    assert_eq!(test, Ok(()));
}

#[cfg(test)]
#[tokio::test]
#[ignore = "Reads private subscription and manual profiles from stdin in a temporary test directory"]
async fn live_subscription() {
    assert!(std::env::var_os("VPN_TEST_DATA").is_some());
    let input = std::io::read_to_string(std::io::stdin()).unwrap();
    let (url, lines) = input.split_once('\n').unwrap();
    let engine = VpnEngine::new(
        Arc::new(RwLock::new(AppConfig {
            vpn_mode: "manual".into(),
            ..Default::default()
        })),
        Arc::new(BandwidthTracker::load()),
    );
    for line in lines.lines() {
        engine.import_text(line, None);
    }
    assert_eq!(engine.snapshot(None).servers.len(), 5);
    engine.inner.lock().unwrap().servers[0].favorite = true;
    let summary = crate::care::health(url.trim())
        .await
        .expect("service status");
    assert!(summary["web"] == true && summary["extra"] == true && summary["anytls"] == true);
    for _ in 0..2 {
        let sub = engine
            .add_or_refresh_subscription(url.into(), None, None)
            .await
            .unwrap();
        assert_eq!(sub.server_count, 5);
        let snap = engine.snapshot(None);
        assert_eq!(snap.servers.len(), 5);
        assert_eq!(snap.subscriptions.len(), 1);
        assert!(snap.servers.iter().any(|s| s.favorite));
        assert!(
            snap.servers
                .iter()
                .all(|s| s.subscription_id.as_ref() == Some(&sub.id)
                    && same_account(s, &snap.servers[0]))
        );
    }
    engine.inner.lock().unwrap().subscriptions[0].updated_at = 0;
    engine.check_due_subscriptions();
    for _ in 0..100 {
        if engine.snapshot(None).subscriptions[0].updated_at > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let snap = engine.snapshot(None);
    assert!(snap.subscriptions[0].updated_at > 0);
    assert_eq!(snap.servers.len(), 5);
    assert_eq!(snap.subscriptions[0].auto_update_hours, 12);
    engine.shutdown();
}
