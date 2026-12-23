//! Opt-in catalog. Never writes downloaded profiles to the personal store.
use crate::{
    care,
    config::{app_data_dir, singbox_exe_path},
    models::{Protocol, ServerProfile},
    parser::{decode_base64_utf8, parse_single_uri},
    singbox::{build_probe_config, node_tag},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    net::{Ipv4Addr, TcpListener},
    process::Stdio,
    sync::{Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    process::Command,
    time::{sleep, timeout},
};
const SOURCES: &[(&str, &str)] = &[
    (
        "Splate",
        "https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/refs/heads/main/subscriptions/vless.txt",
    ),
    (
        "Imnocrew SS",
        "https://raw.githubusercontent.com/imnocrew/vpn-configs/master/top200-ss.txt",
    ),
    (
        "3inker",
        "https://raw.githubusercontent.com/3inker/v2ray-subscription/main/subs/all_not_ru.txt",
    ),
    (
        "Imnocrew",
        "https://raw.githubusercontent.com/imnocrew/vpn-configs/master/top200.txt",
    ),
    (
        "IgaReck",
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    ),
    (
        "Zieng2",
        "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
    ),
    (
        "3inker RU",
        "https://raw.githubusercontent.com/3inker/v2ray-subscription/main/subs/all_ru.txt",
    ),
    (
        "IgaReck SS",
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    ),
    (
        "IgaReck Mobile",
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    ),
    (
        "Splate RU",
        "https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/refs/heads/main/subscriptions/ru.txt",
    ),
];
const PERIOD: u64 = 3 * 3600;
const FAST: u64 = 15 * 60;
const LIMIT: usize = 24;
const MAX_ROWS: usize = 60;
#[derive(Default, Serialize, Deserialize)]
struct Stats {
    enabled: bool,
    #[serde(default)]
    expanded: bool,
    #[serde(default)]
    full: bool,
    scores: BTreeMap<String, Vec<bool>>,
    cursor: usize,
}
impl Stats {
    fn source_count(&self) -> usize {
        if !self.expanded {
            2
        } else if self.full {
            SOURCES.len()
        } else {
            8
        }
    }
}

#[derive(Clone)]
struct Entry {
    node: ServerProfile,
    country: String,
    ms: u64,
    speed: Option<u64>,
    youtube: bool,
    discord: bool,
    google: bool,
    source: usize,
    checked: u64,
}
#[derive(Default)]
struct Catalog {
    stats: Stats,
    entries: Vec<Entry>,
    generation: u64,
    busy: bool,
    at: u64,
    next: u64,
    started: u64,
    found: usize,
    eligible: usize,
    done: usize,
    total: usize,
    feeds: usize,
    reports: Vec<Option<usize>>,
    error: String,
}
fn lock() -> MutexGuard<'static, Catalog> {
    static STORE: OnceLock<Mutex<Catalog>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            let stats = std::fs::read(app_data_dir().join("catalog.json"))
                .ok()
                .and_then(|s| serde_json::from_slice(&s).ok())
                .unwrap_or_default();
            Mutex::new(Catalog {
                stats,
                ..Default::default()
            })
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn persist(s: &Stats) -> bool {
    let file = app_data_dir().join("catalog.json");
    let tmp = file.with_extension("tmp");
    let _ = std::fs::create_dir_all(app_data_dir());
    serde_json::to_vec(s)
        .ok()
        .is_some_and(|b| std::fs::write(&tmp, b).is_ok() && std::fs::rename(&tmp, file).is_ok())
}
pub fn public(s: &ServerProfile) -> bool {
    s.id.starts_with("free-")
}
pub(crate) fn public_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(a, 0 | 10 | 127 | 224..=255)
        && !ip.is_private()
        && !ip.is_documentation()
        && !ip.is_link_local()
        && !matches!((a, b), (100, 64..=127) | (198, 18..=19))
        && !matches!((a, b, c), (192, 0, 0) | (192, 88, 99))
}
fn host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}
fn candidate(line: &str) -> Option<ServerProfile> {
    let line = line.trim();
    if line.len() > 3072
        || ![
            "ss://",
            "vmess://",
            "tuic://",
            "vless://",
            "trojan://",
            "hysteria2://",
            "hy2://",
            "anytls://",
        ]
        .iter()
        .any(|p| line.starts_with(p))
    {
        return None;
    }
    let mut s = parse_single_uri(line).ok()?;
    let ip = s.host.parse::<Ipv4Addr>().ok()?;
    if !public_ip(ip)
        || ip.to_string() != s.host
        || !matches!(
            s.port,
            443 | 8443 | 2053 | 2083 | 2087 | 2096 | 8080 | 19999
        )
        || s.credential.is_empty()
        || s.credential.len() > 256
        || s.credential.chars().any(char::is_control)
    {
        return None;
    }
    if s.protocol == Protocol::Shadowsocks {
        if !matches!(
            s.method.as_deref(),
            Some("aes-256-gcm" | "aes-128-gcm" | "chacha20-ietf-poly1305")
        ) || line.contains("plugin=")
        {
            return None;
        }
    } else {
        if s.tls.insecure
            || !s.tls.enabled
            || !matches!(s.tls.security.as_str(), "tls" | "reality")
            || !s.tls.server_name.as_deref().is_some_and(host)
            || !matches!(
                s.transport.network.as_str(),
                "tcp" | "ws" | "grpc" | "httpupgrade" | ""
            )
            || s.transport.host.as_deref().is_some_and(|v| !host(v))
            || s.transport
                .path
                .iter()
                .chain(s.transport.service_name.iter())
                .chain(s.tls.alpn.iter())
                .any(|v| v.chars().any(char::is_control))
        {
            return None;
        }
        if s.tls.security == "reality"
            && (s.protocol != Protocol::Vless
                || !s
                    .tls
                    .reality_public_key
                    .as_ref()
                    .is_some_and(|s| s.len() == 43))
        {
            return None;
        }
        let uuid = |id: &str| {
            id.len() == 36
                && id.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
        };
        if matches!(s.protocol, Protocol::Vless | Protocol::Vmess) && !uuid(&s.credential) {
            return None;
        }
        if s.protocol == Protocol::Vmess
            && (s.alter_id != 0
                || !matches!(
                    s.method.as_deref(),
                    Some("auto" | "aes-128-gcm" | "chacha20-poly1305")
                ))
        {
            return None;
        }
        if s.protocol == Protocol::Tuic
            && (!s
                .credential
                .split_once(':')
                .is_some_and(|(id, p)| uuid(id) && !p.is_empty())
                || !matches!(
                    s.congestion_control.as_deref(),
                    Some("bbr" | "cubic" | "new_reno")
                )
                || !matches!(s.udp_relay_mode.as_deref(), Some("native" | "quic")))
        {
            return None;
        }
    }
    s.country_code = None;
    s.raw_uri = None;
    s.pair_id = None;
    s.subscription_id = None;
    s.group = "Public".into();
    s.name.clear();
    s.id.clear();
    let digest = Sha256::digest(serde_json::to_vec(&s).ok()?);
    s.id = format!("free-{}", hex::encode(&digest[..12]));
    s.name = format!("Публичный · {}", s.protocol.label());
    Some(s)
}
async fn read(c: &reqwest::Client, url: &str, max: usize) -> Option<Vec<u8>> {
    let mut resp = c.get(url).send().await.ok()?;
    if !resp.status().is_success() || resp.content_length().is_some_and(|n| n > max as u64) {
        return None;
    }
    let mut body = Vec::new();
    while let Some(part) = resp.chunk().await.ok()? {
        if body.len() + part.len() > max {
            return None;
        }
        body.extend_from_slice(&part)
    }
    Some(body)
}
fn collect(body: &str) -> (usize, Vec<ServerProfile>) {
    let decoded;
    let body = body.trim_start_matches('\u{feff}').trim();
    let text = if body.contains("://") {
        body
    } else {
        let compact: String = body.split_ascii_whitespace().collect();
        decoded = decode_base64_utf8(&compact).unwrap_or_default();
        &decoded
    };
    let mut count = 0;
    let nodes = text
        .lines()
        .take(1500)
        .filter_map(|l| {
            let line = l.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            count += 1;
            candidate(line)
        })
        .collect();
    (count, nodes)
}
async fn check(mut node: ServerProfile, source: usize) -> Option<Entry> {
    let port = TcpListener::bind("127.0.0.1:0")
        .ok()?
        .local_addr()
        .ok()?
        .port();
    let mut random = [0; 20];
    getrandom::fill(&mut random).ok()?;
    let secret = hex::encode(random);
    let (mut cfg, _) = build_probe_config(std::slice::from_ref(&node), 0);
    cfg.as_object_mut()?.remove("experimental");
    cfg["outbounds"]
        .as_array_mut()?
        .retain(|o| o["type"] != "direct");
    cfg["route"]["final"] = json!(node_tag(&node.id));
    cfg["inbounds"] = json!([{"type":"http","listen":"127.0.0.1","listen_port":port,"users":[{"username":"probe","password":secret}]}]);
    let mut child = Command::new(singbox_exe_path())
        .args(["run", "-c", "stdin"])
        .creation_flags(0x08000000)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child
        .stdin
        .take()?
        .write_all(&serde_json::to_vec(&cfg).ok()?)
        .await
        .ok()?;
    for _ in 0..25 {
        if child.try_wait().ok()?.is_some() {
            return None;
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        sleep(Duration::from_millis(70)).await;
    }
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
        .ok()?
        .basic_auth("probe", &secret);
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()
        .ok()?;
    let t = Instant::now();
    let txt =
        String::from_utf8(read(&client, "https://www.cloudflare.com/cdn-cgi/trace", 4096).await?)
            .ok()?;
    let ms = t.elapsed().as_millis().max(1) as u64;
    let loc = txt.lines().find_map(|l| l.strip_prefix("loc="))?;
    if loc.len() != 2 || !loc.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    txt.lines()
        .find_map(|l| l.strip_prefix("ip="))?
        .parse::<std::net::IpAddr>()
        .ok()?;
    let empty = |url: &'static str| {
        let c = client.clone();
        async move {
            c.get(url)
                .send()
                .await
                .is_ok_and(|r| r.status().as_u16() == 204)
        }
    };
    let (youtube, google, d) = tokio::join!(
        empty("https://www.youtube.com/generate_204"),
        empty("https://www.gstatic.com/generate_204"),
        read(&client, "https://discord.com/api/v10/gateway", 4096)
    );
    let discord = d
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| v["url"].as_str().is_some_and(|u| u.starts_with("wss://")));
    if !google && !youtube && !discord {
        return None;
    }
    let t = Instant::now();
    let speed = read(
        &client,
        "https://speed.cloudflare.com/__down?bytes=131072",
        131072,
    )
    .await
    .filter(|b| b.len() == 131072)
    .map(|b| (b.len() as u64 * 8) / (t.elapsed().as_millis().max(1) as u64));
    node.name = format!("Публичный · {loc} · {}", node.protocol.label());
    node.country_code = Some(loc.into());
    let _ = child.kill().await;
    Some(Entry {
        node,
        country: loc.into(),
        ms,
        speed,
        youtube,
        discord,
        google,
        source,
        checked: care::now(),
    })
}

fn score(history: &[bool]) -> u64 {
    (history.iter().filter(|x| **x).count() as u64 * 100) / (history.len() as u64).max(1)
}
fn live(c: &Catalog) -> bool {
    c.stats.enabled && c.at > 0 && care::now().saturating_sub(c.at) < PERIOD * 2
}
fn fresh(c: &Catalog, e: &Entry) -> bool {
    let ttl = if c.stats.expanded { 3600 } else { PERIOD * 2 };
    care::now().saturating_sub(e.checked) < ttl
}
pub fn selection(id: &str) -> Option<(Vec<ServerProfile>, ServerProfile)> {
    let c = lock();
    if !live(&c) {
        return None;
    }
    let s = c
        .entries
        .iter()
        .find(|e| e.node.id == id && fresh(&c, e))?
        .node
        .clone();
    let mut group = vec![s.clone()];
    group.extend(
        c.entries
            .iter()
            .filter(|e| e.node.id != id && fresh(&c, e))
            .take(7)
            .map(|e| e.node.clone()),
    );
    Some((group, s))
}
pub fn status() -> Value {
    let c = lock();
    let mut rows = vec![];
    if live(&c) {
        for e in c.entries.iter().filter(|e| fresh(&c, e)) {
            let history = c
                .stats
                .scores
                .get(&e.node.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            rows.push(json!({"id":e.node.id,"country":e.country,"protocol":e.node.protocol.label(),"ms":e.ms,"kbps":e.speed,"youtube":e.youtube,"discord":e.discord,"google":e.google,"source":SOURCES[e.source].0,"checked":e.checked,"rating":score(history),"samples":history.len()}))
        }
    }
    let reports: Vec<_> = c
        .reports
        .iter()
        .enumerate()
        .map(|(i, count)| {
            let name = SOURCES[i].0;
            let ready = rows.iter().filter(|row| row["source"] == name).count();
            json!({"name":name,"eligible":count,"ready":ready})
        })
        .collect();
    json!({"enabled":c.stats.enabled,"expanded":c.stats.expanded,"sources":c.stats.source_count(),"available":SOURCES.len(),"reports":reports,"started":c.started,"busy":c.busy,"last":c.at,"next":c.next,"error":c.error,"found":c.found,"eligible":c.eligible,"done":c.done,"total":c.total,"feeds":c.feeds,"rows":rows})
}
fn invalidate(c: &mut Catalog) {
    c.generation = c.generation.wrapping_add(1);
    c.busy = false;
    c.entries.clear();
    c.next = 0;
    c.started = 0;
    c.at = 0;
    c.done = 0;
    c.total = 0;
    c.found = 0;
    c.eligible = 0;
    c.feeds = 0;
    c.reports.clear();
    c.error.clear();
}
pub fn network_changed() {
    {
        let mut c = lock();
        if !c.stats.enabled || !c.stats.expanded {
            return;
        }
        invalidate(&mut c);
    }
    schedule(false);
}
pub fn toggle(enable: bool) -> bool {
    let mut c = lock();
    let previous = (c.stats.enabled, c.stats.expanded, c.stats.full);
    if previous == (enable, enable, enable) {
        return true;
    }
    c.stats.enabled = enable;
    c.stats.expanded = enable;
    c.stats.full = enable;
    if !persist(&c.stats) {
        (c.stats.enabled, c.stats.expanded, c.stats.full) = previous;
        return false;
    }
    invalidate(&mut c);
    true
}
pub fn schedule(manual: bool) {
    let generation = {
        let mut c = lock();
        let now = care::now();
        if !c.stats.enabled
            || c.busy
            || (manual && now.saturating_sub(c.started) < 120)
            || (!manual && now < c.next)
        {
            return;
        }
        c.started = now;
        c.busy = true;
        c.done = 0;
        c.total = 0;
        c.found = 0;
        c.eligible = 0;
        c.feeds = 0;
        c.reports.clear();
        c.error.clear();
        c.generation
    };
    tokio::spawn(async move {
        let result = tokio::spawn(refresh(generation)).await;
        let mut c = lock();
        if c.generation != generation {
            return;
        }
        c.busy = false;
        if !matches!(result, Ok(Some(()))) {
            c.next = care::now() + 900;
            c.error =
                "Каталоги не ответили или нет совместимых записей. Повтор через 15 минут.".into();
        }
    });
}
async fn refresh(generation: u64) -> Option<()> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("RKN-Nice-Try-VPN/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(12))
        .build()
        .ok()?;
    let mut feeds = vec![];
    let mut found = 0;
    let expanded = lock().stats.expanded;
    let sources = &SOURCES[..lock().stats.source_count()];
    let mut reports = vec![None; sources.len()];
    let mut tasks = tokio::task::JoinSet::new();
    for (i, &(_, url)) in sources.iter().enumerate() {
        let client = client.clone();
        tasks.spawn(async move {
            let raw = read(&client, url, 2_000_000).await?;
            let body = String::from_utf8(raw).ok()?;
            Some((i, collect(&body)))
        });
    }
    while let Some(result) = tasks.join_next().await {
        if lock().generation != generation {
            return None;
        }
        if let Ok(Some((i, (n, mut list)))) = result {
            reports[i] = Some(list.len());
            found += n;
            if !list.is_empty() {
                list.reverse();
                feeds.push((i, list));
            }
        }
    }
    feeds.sort_by_key(|(i, _)| *i);
    let mut seen = HashSet::new();
    let mut all = vec![];
    loop {
        let mut more = false;
        for (i, list) in &mut feeds {
            if let Some(s) = list.pop() {
                more = true;
                if seen.insert(s.id.clone()) {
                    all.push((s, *i))
                }
            }
        }
        if !more {
            break;
        }
    }

    let mut batch = vec![];
    {
        let mut c = lock();
        if c.generation != generation {
            return None;
        }
        c.reports = reports;
        c.found = found;
        c.feeds = feeds.len();
        c.eligible = all.len();
        if all.is_empty() {
            return None;
        }
        let limit = if expanded { LIMIT } else { 12 };
        let offset = c.stats.cursor % all.len();
        all.rotate_left(offset);
        let mut endpoints = HashSet::new();
        let mut old = c.entries.clone();
        old.sort_by_key(|e| e.checked);
        for e in old.iter().take(limit / 3) {
            if let Some(pair) = all.iter().find(|(s, _)| s.id == e.node.id)
                && endpoints.insert(pair.0.host.clone())
            {
                batch.push(pair.clone());
            }
        }
        let mut advanced = 0;
        for (s, i) in all {
            if batch.len() >= limit {
                break;
            }
            advanced += 1;
            if endpoints.insert(s.host.clone()) {
                batch.push((s, i));
            }
        }
        c.stats.cursor = (offset + advanced) % c.eligible;
        c.total = batch.len();
        let valid: HashSet<_> = feeds.iter().map(|(i, _)| *i).collect();
        let now = care::now();
        c.entries.retain(|e| {
            expanded
                && now.saturating_sub(e.checked) < 3600
                && (!valid.contains(&e.source) || seen.contains(&e.node.id))
        });
    }
    for pair in batch.chunks(2) {
        let mut tasks = tokio::task::JoinSet::new();
        for (s, i) in pair.iter().cloned() {
            if lock().generation != generation {
                return None;
            }
            tasks.spawn(async move {
                let id = s.id.clone();
                let value = timeout(Duration::from_secs(23), check(s, i))
                    .await
                    .ok()
                    .flatten();
                (id, value)
            });
        }
        while !tasks.is_empty() {
            tokio::select! {
              item=tasks.join_next()=>{
                  let (id,value)=item?.ok()?;
                  let mut c=lock();if c.generation!=generation{return None}
                  c.done+=1;
                  let h=c.stats.scores.entry(id.clone()).or_default();h.push(value.is_some());if h.len()>10{h.remove(0);}
                  c.entries.retain(|e| e.node.id != id);
                  if let Some(entry)=value {
                      c.entries.retain(|e| e.node.host != entry.node.host);
                      c.entries.insert(0,entry);
                      c.entries.truncate(MAX_ROWS);
                      c.at=care::now();
                  }
              }
              _=sleep(Duration::from_millis(300))=>{if lock().generation!=generation{return None}}
            }
        }
    }
    let mut c = lock();
    if c.generation != generation {
        return None;
    }
    let Catalog { entries, stats, .. } = &mut *c;
    entries.sort_by_key(|e| {
        (
            std::cmp::Reverse(score(
                stats
                    .scores
                    .get(&e.node.id)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            )),
            e.ms,
        )
    });
    for e in entries.iter() {
        seen.insert(e.node.id.clone());
    }
    stats.scores.retain(|k, _| seen.contains(k));
    c.at = care::now();
    c.next = c.at + if expanded { FAST } else { PERIOD };
    if c.entries.is_empty() {
        c.error = "Нет узлов, прошедших проверку HTTPS. Личные подключения не изменены.".into()
    }
    let _ = persist(&c.stats);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_expiry_and_network_change() {
        let mut c = Catalog::default();
        c.stats.enabled = true;
        c.stats.expanded = true;
        c.at = care::now();
        let mut e = Entry {
            node: candidate("trojan://test@1.1.1.1:443").unwrap(),
            country: "DE".into(),
            ms: 100,
            speed: None,
            youtube: true,
            discord: false,
            google: true,
            source: 0,
            checked: c.at,
        };
        assert!(fresh(&c, &e));
        e.checked -= 3600;
        assert!(!fresh(&c, &e));
        c.entries.push(e);
        c.busy = true;
        invalidate(&mut c);
        assert!(!live(&c) && !c.busy && c.entries.is_empty() && c.generation == 1);
        let legacy: Stats =
            serde_json::from_str(r#"{"enabled":true,"scores":{},"cursor":0}"#).unwrap();
        assert!(!legacy.expanded);
    }
    #[test]
    fn feed_formats_and_migration() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let raw = "# public\n\ntrojan://test@1.1.1.1:443\n";
        let encoded = STANDARD.encode(raw);
        let wrapped = format!("\u{feff}{}\r\n{}", &encoded[..8], &encoded[8..]);
        for text in [raw, &wrapped] {
            let (count, rows) = collect(text);
            assert_eq!((count, rows.len()), (1, 1));
        }
        let mut old: Stats =
            serde_json::from_str(r#"{"enabled":true,"expanded":true,"scores":{},"cursor":0}"#)
                .unwrap();
        assert_eq!(old.source_count(), 8);
        old.full = true;
        assert_eq!(old.source_count(), SOURCES.len());
        assert_eq!(
            SOURCES.iter().map(|s| s.1).collect::<HashSet<_>>().len(),
            SOURCES.len()
        );
    }
    #[test]
    fn extra_public_protocols() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let msg = r#"{"add":"1.1.1.1","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","net":"ws","tls":"tls","sni":"example.com"}"#;
        let vm = |s: &str| candidate(&format!("vmess://{}", STANDARD.encode(s)));
        assert!(vm(msg).is_some());
        assert!(vm(&msg.replace("tls", "none")).is_none());
        let tuic = "tuic://11111111-1111-1111-1111-111111111111:demo@1.1.1.1:443?sni=example.com";
        assert!(candidate(tuic).is_some());
        assert!(candidate(&tuic.replace(":demo", "")).is_none());
        assert!(candidate(&format!("{tuic}&allowInsecure=1")).is_none());
    }
    #[test]
    fn restrictions() {
        assert_eq!(score(&[false, true, true, true]), 75);
        for addr in [
            "127.0.0.1",
            "10.0.0.5",
            "169.254.169.254",
            "100.64.2.1",
            "192.168.0.1",
            "224.1.1.1",
            "198.19.1.1",
            "localhost",
            "[::1]",
        ] {
            assert!(candidate(&format!("trojan://test@{addr}:443")).is_none());
        }
        assert!(candidate("trojan://test@1.1.1.1:443?allowInsecure=1").is_none());
        assert!(candidate("trojan://test@1.1.1.1:22").is_none());
        let a = candidate("trojan://test@1.1.1.1:443#A").unwrap();
        assert_eq!(collect("trojan://test@1.1.1.1:443#A").1.len(), 1);
        let mut c = Catalog::default();
        c.at = care::now();
        assert!(!live(&c));
        c.stats.enabled = true;
        assert!(live(&c));
        c.at -= 2 * PERIOD;
        assert!(!live(&c));
        let b = candidate("trojan://test@1.1.1.1:443#B").unwrap();
        assert_eq!(a.id, b.id);
        assert!(a.raw_uri.is_none());
        assert!(public(&a));
    }
    #[tokio::test]
    #[ignore = "Opt-in check of published public feeds, no OS proxy changes"]
    async fn live_catalog() {
        assert!(std::env::var_os("VPN_TEST_DATA").is_some());
        assert!(toggle(true));
        schedule(false);
        for _ in 0..3100 {
            if !lock().busy {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        assert!(!lock().busy);
        assert!(lock().next > care::now());
        schedule(false);
        assert!(!lock().busy);
        let state = status();
        println!(
            "catalog {} feeds, {} total, {} unique, {} tested, {} ready",
            state["feeds"],
            state["found"],
            state["eligible"],
            state["done"],
            state["rows"].as_array().unwrap().len()
        );
        for r in state["rows"].as_array().unwrap() {
            println!(
                "row {} {} {} {} {} {} {}",
                r["country"],
                r["protocol"],
                r["ms"],
                r["kbps"],
                r["google"],
                r["youtube"],
                r["discord"]
            )
        }
        let id = state["rows"][0]["id"].as_str().unwrap();
        assert!(selection(id).is_some());
        use std::sync::{Arc, RwLock};
        let port = || {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let config = crate::config::AppConfig {
            vpn_mode: "manual".into(),
            clash_api_port: port(),
            mixed_port: port(),
            ..Default::default()
        };
        let engine = crate::vpn_engine::VpnEngine::new(
            Arc::new(RwLock::new(config)),
            Arc::new(crate::bandwidth::BandwidthTracker::load()),
        );
        engine.import_text("trojan://private@private.example:443#Private", None);
        let original = engine.snapshot(None).config.selected_server_id;
        assert!(engine.connect(Some(id.to_string())).await.is_err());
        engine.connect_free(id.into()).await.unwrap();
        for _ in 0..100 {
            if engine.snapshot(None).exit_ip.is_some() {
                break;
            }
            sleep(Duration::from_millis(250)).await;
        }
        let snap = engine.snapshot(None);
        engine.disconnect();
        assert!(snap.exit_ip.is_some());
        assert_eq!(snap.servers.len(), 1);
        assert!(
            snap.active_server
                .is_some_and(|s| public(&s) && s.credential.is_empty())
        );
        assert_eq!(engine.snapshot(None).config.selected_server_id, original);
        assert!(!engine.is_public());
        engine.shutdown();
        assert!(toggle(false));
        assert!(selection(id).is_none());
    }
}
