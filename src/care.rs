use crate::{
    config::app_data_dir,
    vpn_engine::{ensure_clean_exit_proxy, is_running_as_admin},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    os::windows::{io::AsRawHandle, process::CommandExt},
    process::{Child, Command},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::{JobObjects::*, Threading::*},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// The non-inheritable handle is retained until process exit, including an abnormal exit.
pub fn track(child: &Child) {
    if !track_checked(child) { tracing::warn!("Core is not in the cleanup job"); }
}

pub fn track_checked(child: &Child) -> bool {
    static JOB: OnceLock<usize> = OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if h.is_null() {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&info) as u32,
        ) == 0
        {
            CloseHandle(h);
            return 0;
        }
        h as usize
    });
    job != 0 && unsafe { AssignProcessToJobObject(job as _, child.as_raw_handle()) } != 0
}
pub fn start_watcher() {
    if let Ok(exe) = std::env::current_exe() {
        if Command::new(exe)
            .arg("--watch-parent")
            .arg(std::process::id().to_string())
            .creation_flags(0x08000000)
            .spawn()
            .is_err()
        {
            tracing::warn!("Could not start proxy recovery")
        }
    }
}
pub fn watcher() -> bool {
    if std::env::args().nth(1).as_deref() != Some("--watch-parent") {
        return false;
    }
    if let Some(pid) = std::env::args().nth(2).and_then(|p| p.parse().ok()) {
        // Wait only; never terminate the supplied PID.
        unsafe {
            let h = OpenProcess(0x00100000, 0, pid);
            if h.is_null() {
                return true;
            }
            let status = WaitForSingleObject(h, u32::MAX);
            CloseHandle(h);
            if status != 0 {
                return true;
            }
        }
        if app_data_dir().join("proxy-session.json").exists()
            && let Ok(_lock) = crate::mode::acquire()
        {
            if !crate::config::AppConfig::load().kill_switch {
                ensure_clean_exit_proxy()
            }
        }
    }
    true
}

fn ps(script: &str, app: &str, rate: u32) -> Option<String> {
    let root = std::env::var_os("SystemRoot")?;
    let output = Command::new(
        std::path::PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    )
    .args(["-NoProfile", "-NonInteractive", "-Command", script])
    .env("RKN_APP", app)
    .env("RKN_RATE", rate.to_string())
    .creation_flags(0x08000000)
    .output()
    .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
fn valid_app(app: &str) -> bool {
    app.len() > 4
        && app.len() <= 100
        && app.to_ascii_lowercase().ends_with(".exe")
        && app
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._- ".contains(&c))
}
pub fn qos(app: String, rate: u32) -> bool {
    if !valid_app(&app) || rate > 10000 || !is_running_as_admin() {
        return false;
    }
    ps(r#"$ErrorActionPreference='Stop'
 $name='RKN-VPN-Upload-'+$env:RKN_APP
 $policy=Get-NetQosPolicy -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue
 if($policy){Remove-NetQosPolicy -PolicyStore ActiveStore -Name $name -Confirm:$false}
 if([int]$env:RKN_RATE -gt 0){
   New-NetQosPolicy -PolicyStore ActiveStore -Name $name -AppPathNameMatchCondition $env:RKN_APP -ThrottleRateActionBitsPerSecond ([int64]$env:RKN_RATE * 1000000) -NetworkProfile All | Out-Null
   if(!(Get-NetQosPolicy -PolicyStore ActiveStore -Name $name)){exit 1}
 }
 'OK'"#,&app,rate).as_deref()==Some("OK")
}

#[derive(Default, Serialize, Deserialize)]
struct Book {
    #[serde(skip)]
    current: String,
    routes: BTreeMap<String, String>,
    history: VecDeque<(u64, String)>,
}
fn book() -> &'static Mutex<Book> {
    static B: OnceLock<Mutex<Book>> = OnceLock::new();
    B.get_or_init(|| {
        Mutex::new(
            std::fs::read(app_data_dir().join("stability.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default(),
        )
    })
}
fn persist(b: &Book) {
    let path = app_data_dir().join("stability.json");
    let tmp = path.with_extension("tmp");
    if let Ok(bytes) = serde_json::to_vec(b)
        && std::fs::write(&tmp, bytes).is_ok()
    {
        let _ = std::fs::rename(tmp, path);
    }
}
pub fn event(line: &str) {
    let mut b = book().lock().unwrap_or_else(|e| e.into_inner());
    if b.history.front().is_some_and(|v| v.1 == line) {
        return;
    }
    b.history.push_front((now(), line.into()));
    b.history.truncate(60);
    persist(&b);
}
pub fn history() -> Value {
    let b = book().lock().unwrap_or_else(|e| e.into_inner());
    json!({"history":b.history,"identified":!b.current.is_empty(),"saved":b.routes.contains_key(&b.current),"backup":crate::config::config_file_path().with_extension("previous.json").exists()})
}
pub fn network() -> bool {
    if cfg!(test) {
        return false;
    }
    let Some(profile)=ps(r#"$ErrorActionPreference='Stop'
 $ids=@(Get-NetConnectionProfile | Where-Object {$_.IPv4Connectivity -eq 'Internet' -or $_.IPv6Connectivity -eq 'Internet'} | ForEach-Object {[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Name+'|'+$_.InstanceID))} | Sort-Object)
 $ids -join ','"#,"",0).filter(|s|!s.is_empty()) else{return false};
    let key = hex::encode(&Sha256::digest(profile.as_bytes())[..16]);
    let mut b = book().lock().unwrap_or_else(|e| e.into_inner());
    let changed = !b.current.is_empty() && b.current != key;
    b.current = key;
    changed
}
pub fn preferred() -> Option<String> {
    let b = book().lock().unwrap_or_else(|e| e.into_inner());
    b.routes.get(&b.current).cloned()
}
pub fn remember(id: &str) {
    let mut b = book().lock().unwrap_or_else(|e| e.into_inner());
    let key = b.current.clone();
    if key.is_empty() || b.routes.get(&key).is_some_and(|s| s == id) {
        return;
    }
    if b.routes.len() >= 32 && !b.routes.contains_key(&key) {
        b.routes.pop_first();
    }
    b.routes.insert(key, id.into());
    persist(&b);
}

pub async fn health(url: &str) -> Option<Value> {
    let mut u = url::Url::parse(url).ok()?;
    if u.scheme() != "https" {
        return None;
    }
    let token = u.path().strip_prefix("/rkn-sub/")?.to_string();
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    u.set_path(&format!("/rkn-health/{token}"));
    let c = reqwest::Client::builder()
        .user_agent(concat!("RKN-Nice-Try-VPN/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(7))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let v = c
        .get(u)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<Value>()
        .await
        .ok()?;
    Some(
        json!({"cpu":v["cpu"].as_u64()?.min(100),"ram":v["ram"].as_u64()?.min(100),"at":v["at"].as_u64()?,"anytls":v["anytls"].as_bool()?,"extra":v["extra"].as_bool()?,"web":v["web"].as_bool()?,"probe":v["probe"].as_bool()}),
    )
}

fn stats(samples: &[Option<u64>]) -> Value {
    let hits: Vec<_> = samples.iter().copied().flatten().collect();
    let jitter = if hits.len() > 1 {
        Some(hits.windows(2).map(|p| p[0].abs_diff(p[1])).sum::<u64>() / (hits.len() - 1) as u64)
    } else {
        None
    };
    json!({"sent":samples.len(),"ok":hits.len(),"avg":hits.iter().sum::<u64>().checked_div(hits.len() as u64),"jitter":jitter})
}
// Send probes exclusively through the local SOCKS UDP association.
pub async fn game(port: u16) -> Option<Value> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
        time::timeout,
    };
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    tcp.write_all(&[5, 1, 0]).await.ok()?;
    let mut hello = [0; 2];
    tcp.read_exact(&mut hello).await.ok()?;
    if hello != [5, 0] {
        return None;
    }
    tcp.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
    let mut head = [0; 4];
    tcp.read_exact(&mut head).await.ok()?;
    if head[..3] != [5, 0, 0] {
        return None;
    }
    let mut addr = vec![
        0;
        match head[3] {
            1 => 4,
            4 => 16,
            _ => return None,
        }
    ];
    tcp.read_exact(&mut addr).await.ok()?;
    let relay = tcp.read_u16().await.ok()?;
    let udp = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    udp.connect(("127.0.0.1", relay)).await.ok()?;
    let mut samples = vec![];
    for _ in 0..12 {
        let host = b"stun.cloudflare.com";
        let mut packet = vec![0, 0, 0, 3, host.len() as u8];
        packet.extend_from_slice(host);
        packet.extend_from_slice(&3478u16.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        let mut tx = [0; 12];
        getrandom::fill(&mut tx).ok()?;
        packet.extend_from_slice(&tx);
        let started = Instant::now();
        udp.send(&packet).await.ok()?;
        let hit = timeout(Duration::from_millis(900), async {
            let mut response = [0; 2048];
            loop {
                let n = udp.recv(&mut response).await.ok()?;
                let offset = match response[3] {
                    1 => 10,
                    4 => 22,
                    3 => 7 + response[4] as usize,
                    _ => continue,
                };
                if n >= offset + 20
                    && response[offset..offset + 2] == [1, 1]
                    && response[offset + 8..offset + 20] == tx
                {
                    return Some(started.elapsed().as_millis() as u64);
                }
            }
        })
        .await
        .ok()
        .flatten();
        samples.push(hit);
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    drop(tcp);
    Some(stats(&samples))
}
async fn family(c: &reqwest::Client, url: &str) -> Option<bool> {
    let txt = c
        .get(url)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .await
        .ok()?;
    let warp = txt.lines().find_map(|s| s.strip_prefix("warp="))?;
    Some(matches!(warp, "on" | "plus"))
}
async fn resolvers(c: &reqwest::Client) -> Option<Vec<String>> {
    let id = c
        .get("https://bash.ws/id")
        .send()
        .await
        .ok()?
        .text()
        .await
        .ok()?;
    let id = id.trim();
    if id.is_empty() || id.len() > 40 || !id.bytes().all(|v| v.is_ascii_digit()) {
        return None;
    }
    let mut jobs = tokio::task::JoinSet::new();
    for n in 1..=5 {
        let domain = format!("{n}.{id}.bash.ws");
        jobs.spawn(async move {
            let _ = tokio::net::lookup_host((domain, 443)).await;
        });
    }
    let _ = tokio::time::timeout(Duration::from_secs(6), async {
        while jobs.join_next().await.is_some() {}
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let rows = c
        .get(format!("https://bash.ws/dnsleak/test/{id}?json=2"))
        .send()
        .await
        .ok()?
        .json::<Vec<Value>>()
        .await
        .ok()?;
    let mut out = vec![];
    for row in rows.iter().filter(|r| r["type"] == "dns").take(12) {
        if let Some(ip) = row["ip"]
            .as_str()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        {
            out.push(format!(
                "{ip} {} {}",
                row["asn"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(80)
                    .collect::<String>(),
                row["country_name"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(80)
                    .collect::<String>()
            ));
        }
    }
    if out.is_empty() { None } else { Some(out) }
}
pub async fn privacy(port: u16) -> Option<Value> {
    let c = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let p = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?)
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let (v4, v6, dns, proxy) = tokio::join!(
        family(&c, "https://1.1.1.1/cdn-cgi/trace"),
        family(&c, "https://[2606:4700:4700::1111]/cdn-cgi/trace"),
        resolvers(&p),
        family(&p, "https://www.cloudflare.com/cdn-cgi/trace")
    );
    Some(json!({"v4":v4,"v6":v6,"dns":dns,"proxy":proxy}))
}
#[cfg(test)]
#[test]
fn metrics() {
    let s = stats(&[Some(100), Some(130), None, Some(120)]);
    assert_eq!(s["jitter"], 20);
    assert_eq!(s["ok"], 3);
    assert!(stats(&[None])["avg"].is_null());
    assert!(!valid_app("a*.exe"));
    assert!(!valid_app("a;cmd.exe"));
    assert!(valid_app("Game client.exe"));
}
