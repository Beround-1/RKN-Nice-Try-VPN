use std::{
    collections::{HashMap, VecDeque},
    io::{BufRead, BufReader},
    path::PathBuf,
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
use tracing::{info, warn};

use crate::{
    bandwidth::BandwidthTracker,
    config::{
        AppConfig, active_singbox_config_path, core_dir, servers_file_path, singbox_exe_path,
        subscriptions_file_path,
    },
    models::{
        ActiveConnection, CoreStatus, ExitIpInfo, ServerProfile, SpeedPoint, StateSnapshot,
        Subscription, ToastNotification, UpdateBannerInfo, VpnStatus,
    },
    parser::{parse_import_text, parse_wireguard_conf},
    singbox::build_singbox_config,
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const SINGBOX_DOWNLOAD_URL: &str = "https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-windows-amd64.zip";

struct MutableEngine {
    vpn_status: VpnStatus,
    vpn_error: Option<String>,
    connected_since: Option<u64>,
    active_server_id: Option<String>,
    exit_ip: Option<ExitIpInfo>,
    download_bps: u64,
    upload_bps: u64,
    session_down_bytes: u64,
    session_up_bytes: u64,
    prev_total_down: u64,
    prev_total_up: u64,
    ping_in_progress: bool,
    core_installing: bool,
    core_version: Option<String>,
    servers: Vec<ServerProfile>,
    subscriptions: Vec<Subscription>,
    connections: Vec<ActiveConnection>,
    logs: VecDeque<String>,
    speed_history: VecDeque<SpeedPoint>,
    toasts: VecDeque<ToastNotification>,
    child: Option<Child>,
    proxy_applied: bool,
    kill_switch_blocked: bool,
}

#[derive(Clone)]
pub struct VpnEngine {
    config: Arc<RwLock<AppConfig>>,
    bandwidth: Arc<BandwidthTracker>,
    inner: Arc<Mutex<MutableEngine>>,
    toast_seq: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    http_client: reqwest::Client,
}

impl VpnEngine {
    pub fn new(config: Arc<RwLock<AppConfig>>, bandwidth: Arc<BandwidthTracker>) -> Self {
        let servers = load_json_vec::<ServerProfile>(&servers_file_path());
        let subscriptions = load_json_vec::<Subscription>(&subscriptions_file_path());
        let core_version = probe_singbox_version();

        let http_client = reqwest::Client::builder()
            .user_agent("AetherVPN/1.0")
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
                exit_ip: None,
                download_bps: 0,
                upload_bps: 0,
                session_down_bytes: 0,
                session_up_bytes: 0,
                prev_total_down: 0,
                prev_total_up: 0,
                ping_in_progress: false,
                core_installing: false,
                core_version,
                servers,
                subscriptions,
                connections: Vec::new(),
                logs: VecDeque::with_capacity(250),
                speed_history: VecDeque::from(vec![SpeedPoint::default(); 60]),
                toasts: VecDeque::with_capacity(12),
                child: None,
                proxy_applied: false,
                kill_switch_blocked: false,
            })),
            toast_seq: Arc::new(AtomicU64::new(1)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            http_client,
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
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let active_server = guard
            .active_server_id
            .as_ref()
            .and_then(|id| guard.servers.iter().find(|s| &s.id == id).cloned())
            .or_else(|| {
                cfg.selected_server_id
                    .as_ref()
                    .and_then(|id| guard.servers.iter().find(|s| &s.id == id).cloned())
            })
            .or_else(|| guard.servers.first().cloned());

        let core_exe = singbox_exe_path();
        let installed = core_exe.exists();
        let is_admin = is_running_as_admin();

        StateSnapshot {
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            vpn_status: guard.vpn_status,
            vpn_error: guard.vpn_error.clone(),
            connected_since: guard.connected_since,
            active_server,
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
                installing: guard.core_installing,
            },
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

    pub fn import_text(&self, text: &str, group_hint: Option<&str>) -> usize {
        let imported = parse_import_text(text, group_hint, None);
        if imported.is_empty() {
            return 0;
        }
        let count = imported.len();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for srv in imported {
            if let Some(existing) = guard.servers.iter_mut().find(|s| s.id == srv.id) {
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

        let resp = self
            .http_client
            .get(&trimmed)
            .send()
            .await
            .map_err(|e| format!("Network error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }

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
            .map_err(|e| format!("Failed reading subscription body: {e}"))?;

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
            guard.active_server_id.as_deref() == Some(server_id)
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
        let exists = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.servers.iter().any(|s| s.id == server_id)
        };
        if !exists {
            return;
        }
        {
            let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
            cfg.selected_server_id = Some(server_id.to_string());
            let _ = cfg.save();
        }
        let is_connected = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            matches!(
                guard.vpn_status,
                VpnStatus::Connected | VpnStatus::Connecting
            )
        };
        if is_connected {
            let engine = self.clone();
            let id = server_id.to_string();
            tokio::spawn(async move {
                let _ = engine.connect(Some(id)).await;
            });
        }
    }

    pub async fn ping_all_servers(&self) {
        let targets: Vec<(String, String, u16)> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.ping_in_progress {
                return;
            }
            guard.ping_in_progress = true;
            guard
                .servers
                .iter()
                .map(|s| (s.id.clone(), s.host.clone(), s.port))
                .collect()
        };

        let mut handles = Vec::with_capacity(targets.len());
        for (id, host, port) in targets {
            handles.push(tokio::spawn(async move {
                let latency = tcp_ping_ms(&host, port).await;
                (id, latency)
            }));
        }

        let mut results = HashMap::new();
        for h in handles {
            if let Ok((id, latency)) = h.await {
                results.insert(id, latency);
            }
        }

        let now = now_unix_secs();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for srv in &mut guard.servers {
            if let Some(lat) = results.get(&srv.id) {
                srv.latency_ms = *lat;
                srv.last_ping_at = Some(now);
            }
        }
        guard.ping_in_progress = false;
        save_json_vec(&servers_file_path(), &guard.servers);
    }

    pub async fn connect_fastest(&self) -> Result<(), String> {
        self.ping_all_servers().await;
        let best_id = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .servers
                .iter()
                .filter_map(|s| s.latency_ms.map(|ms| (ms, s.id.clone())))
                .min_by_key(|(ms, _)| *ms)
                .map(|(_, id)| id)
                .or_else(|| guard.servers.first().map(|s| s.id.clone()))
        };
        let Some(id) = best_id else {
            return Err("No servers available".to_string());
        };
        {
            let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
            cfg.selected_server_id = Some(id.clone());
            let _ = cfg.save();
        }
        self.connect(Some(id)).await
    }

    pub async fn connect(&self, server_id: Option<String>) -> Result<(), String> {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        if cfg.vpn_mode == "tun" && !is_running_as_admin() {
            let msg = if cfg.language == "ru" {
                "Для режима TUN требуются права администратора. Нажмите «Перезапустить как Администратор» в шапке или используйте Системный прокси."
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

        let target_server = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let wanted = server_id.or_else(|| cfg.selected_server_id.clone());
            wanted
                .as_ref()
                .and_then(|id| guard.servers.iter().find(|s| &s.id == id).cloned())
                .or_else(|| guard.servers.first().cloned())
        };

        let Some(server) = target_server else {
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

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.vpn_status = VpnStatus::Connecting;
            guard.vpn_error = None;
            guard.active_server_id = Some(server.id.clone());
            guard.exit_ip = None;
            guard.session_down_bytes = 0;
            guard.session_up_bytes = 0;
            guard.prev_total_down = 0;
            guard.prev_total_up = 0;
            guard.connections.clear();
            guard.kill_switch_blocked = false;
        }

        let sb_cfg = build_singbox_config(&server, &cfg);
        let cfg_path = active_singbox_config_path();
        if let Some(parent) = cfg_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let pretty = serde_json::to_string_pretty(&sb_cfg)
            .map_err(|e| format!("Config serialization failed: {e}"))?;
        std::fs::write(&cfg_path, pretty.as_bytes())
            .map_err(|e| format!("Failed writing sing-box config: {e}"))?;

        // Validate config via `sing-box check` before spawning
        let check_out = run_hidden_command(&core_exe, &["check", "-c", &cfg_path.to_string_lossy()]);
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

        let mut child = cmd.spawn().map_err(|e| format!("Failed spawning sing-box: {e}"))?;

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
        }

        // Wait up to 4 seconds for mixed port or clash API port to start listening
        let clash_port = cfg.clash_api_port;
        let mixed_port = cfg.mixed_port;
        let mut ready = false;
        for _ in 0..25 {
            if TcpStream::connect(("127.0.0.1", clash_port)).await.is_ok()
                || TcpStream::connect(("127.0.0.1", mixed_port)).await.is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(160)).await;
        }

        if !ready {
            self.disconnect();
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.vpn_status = VpnStatus::Error;
            guard.vpn_error = Some("sing-box did not become ready in time".to_string());
            return Err("sing-box startup timeout".to_string());
        }

        if cfg.vpn_mode == "system_proxy" {
            set_windows_system_proxy(true, Some(mixed_port));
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
            eng.refresh_exit_ip(mixed_port).await;
        });

        Ok(())
    }

    pub fn disconnect(&self) {
        self.stop_child_only();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.proxy_applied || guard.kill_switch_blocked {
            set_windows_system_proxy(false, None);
            guard.proxy_applied = false;
            guard.kill_switch_blocked = false;
        }
        guard.vpn_status = VpnStatus::Disconnected;
        guard.vpn_error = None;
        guard.connected_since = None;
        guard.exit_ip = None;
        guard.download_bps = 0;
        guard.upload_bps = 0;
        guard.connections.clear();
        drop(guard);
        self.bandwidth.flush();
        self.push_log("[Aether] Disconnected cleanly".to_string());
    }

    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.disconnect();
    }

    fn stop_child_only(&self) {
        let mut child_opt = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.child.take()
        };
        if let Some(mut child) = child_opt.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub async fn install_core(&self) -> Result<String, String> {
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

        if let Ok(resp) = client
            .get("http://ip-api.com/json/?fields=status,country,countryCode,city,isp,query")
            .send()
            .await
            && let Ok(v) = resp.json::<serde_json::Value>().await
            && v.get("status").and_then(|s| s.as_str()) == Some("success")
        {
            let info = ExitIpInfo {
                ip: v
                    .get("query")
                    .and_then(|s| s.as_str())
                    .unwrap_or_default()
                    .to_string(),
                country: v.get("country").and_then(|s| s.as_str()).map(str::to_string),
                country_code: v
                    .get("countryCode")
                    .and_then(|s| s.as_str())
                    .map(str::to_string),
                city: v.get("city").and_then(|s| s.as_str()).map(str::to_string),
                isp: v.get("isp").and_then(|s| s.as_str()).map(str::to_string),
            };
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.vpn_status == VpnStatus::Connected {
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
                while !eng.stop_flag.load(Ordering::Relaxed) {
                    eng.tick_once().await;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        });
    }

    async fn tick_once(&self) {
        let (status, clash_port, kill_switch, vpn_mode) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());

            // Watchdog on sing-box child
            if let Some(child) = guard.child.as_mut()
                && let Ok(Some(exit_status)) = child.try_wait()
            {
                guard.child = None;
                let was_active = matches!(
                    guard.vpn_status,
                    VpnStatus::Connected | VpnStatus::Connecting
                );
                if was_active {
                    let msg = format!("sing-box exited unexpectedly ({exit_status})");
                    warn!("{msg}");
                    guard.vpn_status = VpnStatus::Error;
                    guard.vpn_error = Some(msg.clone());
                    guard.download_bps = 0;
                    guard.upload_bps = 0;
                    guard.connections.clear();
                    if cfg.kill_switch && cfg.vpn_mode == "system_proxy" {
                        // Dead-port proxy blocks leaks until user disconnects
                        set_windows_system_proxy(true, Some(9));
                        guard.kill_switch_blocked = true;
                    } else if guard.proxy_applied {
                        set_windows_system_proxy(false, None);
                        guard.proxy_applied = false;
                    }
                    drop(guard);
                    self.push_log(format!("[WATCHDOG] {msg}"));
                    self.push_toast(msg, true);
                    return;
                }
            }

            (
                guard.vpn_status,
                cfg.clash_api_port,
                cfg.kill_switch,
                cfg.vpn_mode.clone(),
            )
        };

        let _ = (kill_switch, vpn_mode);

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
        if let Ok(resp) = self.http_client.get(&url).send().await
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
}

async fn tcp_ping_ms(host: &str, port: u16) -> Option<u32> {
    let start = Instant::now();
    let res = tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect((host, port)))
        .await;
    match res {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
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

pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let exe_w: Vec<u16> = exe.to_string_lossy().encode_utf16().chain([0]).collect();
        let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
        // SAFETY: `ShellExecuteW` receives null-terminated UTF-16 verb and executable path.
        let code = unsafe {
            windows_sys::Win32::UI::Shell::ShellExecuteW(
                std::ptr::null_mut(),
                verb_w.as_ptr(),
                exe_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            ) as isize
        };
        if code <= 32 {
            return Err(format!("UAC elevation cancelled or failed (code {code})"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Elevation only supported on Windows".to_string())
    }
}

pub fn set_windows_system_proxy(enable: bool, port: Option<u16>) {
    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let enable_val = if enable { "1" } else { "0" };
        let _ = run_hidden_command(
            &PathBuf::from("reg.exe"),
            &["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", enable_val, "/f"],
        );
        if enable && let Some(p) = port {
            let server = format!("127.0.0.1:{p}");
            let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
            let _ = run_hidden_command(
                &PathBuf::from("reg.exe"),
                &["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"],
            );
            let _ = run_hidden_command(
                &PathBuf::from("reg.exe"),
                &["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", bypass, "/f"],
            );
        }
        #[link(name = "wininet")]
        unsafe extern "system" {
            fn InternetSetOptionW(
                hinternet: *mut std::ffi::c_void,
                dwoption: u32,
                lpbuffer: *const std::ffi::c_void,
                dwbufferlength: u32,
            ) -> i32;
        }
        // SAFETY: Null handle with `INTERNET_OPTION_SETTINGS_CHANGED` (39) and `INTERNET_OPTION_REFRESH` (37)
        // broadcasts WinINet proxy updates across desktop apps without pointers or buffers.
        unsafe {
            let _ = InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null(), 0);
            let _ = InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null(), 0);
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (enable, port);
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
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
    set_windows_system_proxy(false, None);
    info!("Verified Windows system proxy disabled cleanly");
}
