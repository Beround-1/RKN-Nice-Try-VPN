use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{Value, json};
use url::Url;

use crate::config::{
    AppConfig, srs_geoip_ru_path, srs_geosite_ads_path, srs_geosite_ru_path,
};
use crate::models::{Protocol, ServerProfile};

const AD_BLOCK_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads.youtube.com",
    "an.yandex.ru",
    "mc.yandex.ru",
    "adfox.ru",
    "adsrvr.org",
    "adnxs.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
];

const SMART_RU_DIRECT_SUFFIXES: &[&str] = &[
    "ru",
    "su",
    "xn--p1ai",
    "yandex.com",
    "vk.com",
    "mail.ru",
    "sberbank.ru",
    "tbank.ru",
    "ozon.ru",
    "wildberries.ru",
    "avito.ru",
    "gosuslugi.ru",
    "kinopoisk.ru",
    "rutube.ru",
];

const GAMING_DIRECT_SUFFIXES: &[&str] = &[
    "steampowered.com",
    "steamcontent.com",
    "steamstatic.com",
    "valvesoftware.com",
    "epicgames.com",
    "riotgames.com",
    "battle.net",
    "blizzard.com",
    "ea.com",
    "ubisoft.com",
];

const GAMING_DIRECT_PROCESSES: &[&str] = &[
    "steam.exe",
    "steamwebhelper.exe",
    "cs2.exe",
    "dota2.exe",
    "valorant.exe",
    "EpicGamesLauncher.exe",
    "Battle.net.exe",
    "Overwatch.exe",
];

pub fn node_tag(id: &str) -> String {
    format!("node_{id}")
}

/// Builds a multi-node `sing-box` v1.14.8 config with `selector`, and local `.srs` rule-sets.
/// Returns `(config_json, loaded_server_ids)`.
pub fn build_singbox_config(
    servers: &[ServerProfile],
    active_server: &ServerProfile,
    cfg: &AppConfig,
) -> (Value, Vec<String>) {
    let batch = collect_node_batch(servers, Some(active_server), 100);
    let loaded_ids: Vec<String> = batch.iter().map(|s| s.id.clone()).collect();
    let node_tags: Vec<String> = batch.iter().map(|s| node_tag(&s.id)).collect();

    let (endpoints, mut node_outbounds) = build_nodes_egress(&batch);

    let mut outbounds = vec![json!({
        "type": "selector", "tag":"proxy", "outbounds": node_tags,
        "default": node_tag(&active_server.id), "interrupt_exist_connections": true
    })];
    outbounds.append(&mut node_outbounds);
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    let has_geosite_ru = srs_geosite_ru_path().exists();
    let has_geoip_ru = srs_geoip_ru_path().exists();
    let has_geosite_ads = srs_geosite_ads_path().exists();

    let mut dns = build_dns(cfg, has_geosite_ru);
    let inbounds = build_inbounds(cfg);
    let mut route = build_route(cfg, has_geosite_ru, has_geoip_ru, has_geosite_ads);
    if active_server.personal_warp() {
        dns["strategy"] = json!("ipv4_only");
        // Keep the IPv6 TUN route so literal IPv6 cannot fall through to Windows.
        dns["rules"].as_array_mut().unwrap().insert(0, json!({
            "query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"
        }));
        route["default_domain_resolver"] = json!({"server":"dns_local","strategy":"ipv4_only"});
        route["rules"].as_array_mut().unwrap().insert(0, json!({
            "ip_version": 6, "action": "reject"
        }));
    }

    let mut root = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", cfg.clash_api_port)
            }
        }
    });

    if !endpoints.is_empty()
        && let Some(obj) = root.as_object_mut()
    {
        obj.insert("endpoints".to_string(), Value::Array(endpoints));
    }

    (root, loaded_ids)
}

/// Builds a lightweight inbound-free `sing-box` probe config for true URL-test pinging when disconnected.
pub fn build_probe_config(servers: &[ServerProfile], clash_port: u16) -> (Value, Vec<String>) {
    let batch = collect_node_batch(servers, None, 100);
    let loaded_ids: Vec<String> = batch.iter().map(|s| s.id.clone()).collect();
    let (endpoints, mut outbounds) = build_nodes_egress(&batch);
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    let mut root = json!({
        "log": { "level": "error" },
        "dns": {
            "servers": [{ "type": "local", "tag": "dns_local" }],
            "final": "dns_local"
        },
        "inbounds": [],
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": "dns_local"
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}")
            }
        }
    });

    if !endpoints.is_empty()
        && let Some(obj) = root.as_object_mut()
    {
        obj.insert("endpoints".to_string(), Value::Array(endpoints));
    }

    (root, loaded_ids)
}

fn collect_node_batch(
    servers: &[ServerProfile],
    active: Option<&ServerProfile>,
    limit: usize,
) -> Vec<ServerProfile> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(a) = active
        && seen.insert(a.id.clone())
    {
        out.push(a.clone());
    }
    for s in servers {
        if out.len() >= limit {
            break;
        }
        if seen.insert(s.id.clone()) {
            out.push(s.clone());
        }
    }
    out
}

fn build_dns(cfg: &AppConfig, has_geosite_ru: bool) -> Value {
    let mut remote = json!({
        "type": "https",
        "tag": "dns_remote",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query",
        "detour": "proxy"
    });

    if let Ok(parsed) = Url::parse(cfg.dns_remote.trim())
        && let Some(host) = parsed.host_str()
    {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_string(), json!("https"));
        obj.insert("tag".to_string(), json!("dns_remote"));
        obj.insert("server".to_string(), json!(host));
        obj.insert(
            "server_port".to_string(),
            json!(parsed.port_or_known_default().unwrap_or(443)),
        );
        let path = if parsed.path().is_empty() || parsed.path() == "/" {
            "/dns-query"
        } else {
            parsed.path()
        };
        obj.insert("path".to_string(), json!(path));
        obj.insert("detour".to_string(), json!("proxy"));
        if host.parse::<IpAddr>().is_err() {
            obj.insert("domain_resolver".to_string(), json!("dns_local"));
        }
        remote = Value::Object(obj);
    }

    let local = json!({
        "type": "local",
        "tag": "dns_local"
    });

    let mut rules: Vec<Value> = Vec::new();
    if cfg.routing_profile == "smart_ru" && has_geosite_ru {
        rules.push(json!({
            "rule_set": ["geosite-ru"],
            "server": "dns_local"
        }));
    }
    let direct_domains = collect_direct_domain_suffixes(cfg);
    if !direct_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": direct_domains,
            "server": "dns_local"
        }));
    }

    json!({
        "servers": [remote, local],
        "rules": rules,
        "final": if cfg.dns_protect { "dns_remote" } else { "dns_local" },
        "strategy": "prefer_ipv4"
    })
}

fn build_inbounds(cfg: &AppConfig) -> Vec<Value> {
    let listen = if cfg.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen,
        "listen_port": cfg.mixed_port,
        "set_system_proxy": false
    })];

    if cfg.vpn_mode == "tun" {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "AetherTUN",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": cfg.tun_mtu,
            "auto_route": true,
            "strict_route": cfg.kill_switch,
            "stack": cfg.tun_stack
        }));
    }

    inbounds
}

fn build_nodes_egress(servers: &[ServerProfile]) -> (Vec<Value>, Vec<Value>) {
    let mut endpoints = Vec::new();
    let mut outbounds = Vec::new();

    for server in servers {
        let tag = node_tag(&server.id);
        if server.transport.network == "xhttp" || server.id.ends_with("_xr") {
            // Resolved by xray::prepare before either core starts.
            outbounds.push(json!({"type":"xray-bridge","tag":tag}));
            continue;
        }
        match server.protocol {
            Protocol::WireGuard => {
                let wg = server.wireguard.clone().unwrap_or_default();
                let addrs = if wg.local_addresses.is_empty() {
                    vec!["10.0.0.2/32".to_string()]
                } else {
                    wg.local_addresses
                };
                let mut peer = json!({
                    "address": server.host,
                    "port": server.port,
                    "public_key": wg.peer_public_key,
                    "allowed_ips": ["0.0.0.0/0", "::/0"]
                });
                if let Some(psk) = wg.preshared_key.filter(|s| !s.is_empty()) {
                    peer["preshared_key"] = json!(psk);
                }
                if let Some(res) = wg.reserved {
                    peer["reserved"] = json!(res);
                }
                endpoints.push(json!({
                    "type": "wireguard",
                    "tag": tag,
                    "address": addrs,
                    "private_key": wg.private_key,
                    "mtu": wg.mtu.unwrap_or(1420),
                    "peers": [peer]
                }));
            }
            Protocol::Vless => {
                let mut ob = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": server.host,
                    "server_port": server.port,
                    "uuid": server.credential
                });
                if let Some(flow) = &server.flow
                    && !flow.is_empty()
                {
                    ob["flow"] = json!(flow);
                }
                attach_tls_and_transport(&mut ob, server, false);
                outbounds.push(ob);
            }
            Protocol::Vmess => {
                let mut ob = json!({
                    "type": "vmess",
                    "tag": tag,
                    "server": server.host,
                    "server_port": server.port,
                    "uuid": server.credential,
                    "security": server.method.clone().unwrap_or_else(|| "auto".to_string()),
                    "alter_id": server.alter_id
                });
                attach_tls_and_transport(&mut ob, server, false);
                outbounds.push(ob);
            }
            Protocol::AnyTls => {
                let mut tls=json!({"enabled":true,"server_name":server.tls.server_name.as_ref().unwrap_or(&server.host)});
                if !server.tls.alpn.is_empty(){tls["alpn"]=json!(server.tls.alpn);}
                outbounds.push(json!({"type":"anytls","tag":tag,"server":server.host,"server_port":server.port,"password":server.credential,"tls":tls}));
            }
            Protocol::Trojan => {
                let mut ob = json!({
                    "type": "trojan",
                    "tag": tag,
                    "server": server.host,
                    "server_port": server.port,
                    "password": server.credential
                });
                attach_tls_and_transport(&mut ob, server, true);
                outbounds.push(ob);
            }
            Protocol::Shadowsocks => {
                outbounds.push(json!({
                    "type": "shadowsocks",
                    "tag": tag,
                    "server": server.host,
                    "server_port": server.port,
                    "method": server.method.clone().unwrap_or_else(|| "aes-256-gcm".to_string()),
                    "password": server.credential
                }));
            }
            Protocol::Hysteria2 => {
                let mut ob = json!({
                    "type": "hysteria2",
                    "tag": tag,
                    "server": server.host,
                    "server_port": server.port,
                    "password": server.credential
                });
                if let Some(obfs) = &server.obfs
                    && !obfs.is_empty()
                {
                    ob["obfs"] = json!({
                        "type": obfs,
                        "password": server.obfs_password.clone().unwrap_or_default()
                    });
                }
                attach_tls_and_transport(&mut ob, server, true);
                outbounds.push(ob);
            }
            Protocol::Tuic => {
                let (uuid, password) = match server.credential.split_once(':') {
                    Some((u, p)) => (u.to_string(), p.to_string()),
                    None => (server.credential.clone(), String::new()),
                };
                let mut ob = json!({
                    "type": "tuic",
                    "tag": tag,
                    "server": server.host,
                    "server_port": server.port,
                    "uuid": uuid,
                    "password": password,
                    "congestion_control": server.congestion_control.clone().unwrap_or_else(|| "bbr".to_string()),
                    "udp_relay_mode": server.udp_relay_mode.clone().unwrap_or_else(|| "native".to_string())
                });
                attach_tls_and_transport(&mut ob, server, true);
                outbounds.push(ob);
            }
        }
    }

    (endpoints, outbounds)
}

fn attach_tls_and_transport(ob: &mut Value, server: &ServerProfile, force_tls: bool) {
    let tls_enabled = force_tls || server.tls.enabled;
    if tls_enabled {
        let mut tls = json!({
            "enabled": true,
            "server_name": server.tls.server_name.clone().unwrap_or_else(|| server.host.clone()),
            "insecure": server.tls.insecure
        });
        if !server.tls.alpn.is_empty() {
            tls["alpn"] = json!(server.tls.alpn);
        }
        if let Some(fp) = &server.tls.fingerprint
            && !fp.is_empty()
        {
            tls["utls"] = json!({
                "enabled": true,
                "fingerprint": fp
            });
        }
        if server.tls.security.eq_ignore_ascii_case("reality")
            && let Some(pbk) = &server.tls.reality_public_key
            && !pbk.is_empty()
        {
            let mut reality = json!({
                "enabled": true,
                "public_key": pbk
            });
            if let Some(sid) = &server.tls.reality_short_id
                && !sid.is_empty()
            {
                reality["short_id"] = json!(sid);
            }
            tls["reality"] = reality;
        }
        ob["tls"] = tls;
    }

    match server.transport.network.as_str() {
        "ws" => {
            let mut tr = json!({
                "type": "ws",
                "path": server.transport.path.clone().unwrap_or_else(|| "/".to_string())
            });
            if let Some(host) = &server.transport.host
                && !host.is_empty()
            {
                tr["headers"] = json!({ "Host": host });
            }
            ob["transport"] = tr;
        }
        "grpc" => {
            ob["transport"] = json!({
                "type": "grpc",
                "service_name": server.transport.service_name.clone().unwrap_or_else(|| "grpc".to_string())
            });
        }
        "http" => {
            let mut tr = json!({
                "type": "http",
                "path": server.transport.path.clone().unwrap_or_else(|| "/".to_string())
            });
            if let Some(host) = &server.transport.host
                && !host.is_empty()
            {
                tr["host"] = json!([host]);
            }
            ob["transport"] = tr;
        }
        "httpupgrade" => {
            let mut tr = json!({
                "type": "httpupgrade",
                "path": server.transport.path.clone().unwrap_or_else(|| "/".to_string())
            });
            if let Some(host) = &server.transport.host
                && !host.is_empty()
            {
                tr["host"] = json!(host);
            }
            ob["transport"] = tr;
        }
        _ => {}
    }
}

fn build_route(
    cfg: &AppConfig,
    has_geosite_ru: bool,
    has_geoip_ru: bool,
    has_geosite_ads: bool,
) -> Value {
    let mut rule_sets: Vec<Value> = Vec::new();
    if cfg.routing_profile == "smart_ru" {
        if has_geosite_ru {
            rule_sets.push(json!({
                "tag": "geosite-ru",
                "type": "local",
                "format": "binary",
                "path": srs_geosite_ru_path().to_string_lossy()
            }));
        }
        if has_geoip_ru {
            rule_sets.push(json!({
                "tag": "geoip-ru",
                "type": "local",
                "format": "binary",
                "path": srs_geoip_ru_path().to_string_lossy()
            }));
        }
    }
    if cfg.block_ads && has_geosite_ads {
        rule_sets.push(json!({
            "tag": "geosite-ads",
            "type": "local",
            "format": "binary",
            "path": srs_geosite_ads_path().to_string_lossy()
        }));
    }

    let mut rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    if cfg.block_ads {
        if has_geosite_ads {
            rules.push(json!({
                "rule_set": ["geosite-ads"],
                "action": "reject"
            }));
        }
        rules.push(json!({
            "domain_suffix": AD_BLOCK_SUFFIXES,
            "action": "reject"
        }));
    }

    // Per-app split tunneling rules
    let (bypass_names, bypass_paths) = split_process_entries(&cfg.custom_bypass_apps);
    if !bypass_names.is_empty() {
        rules.push(json!({ "process_name": bypass_names, "outbound": "direct" }));
    }
    if !bypass_paths.is_empty() {
        rules.push(json!({ "process_path": bypass_paths, "outbound": "direct" }));
    }

    let (proxy_names, proxy_paths) = split_process_entries(&cfg.custom_proxy_apps);
    if !proxy_names.is_empty() {
        rules.push(json!({ "process_name": proxy_names, "outbound": "proxy" }));
    }
    if !proxy_paths.is_empty() {
        rules.push(json!({ "process_path": proxy_paths, "outbound": "proxy" }));
    }

    if cfg.routing_profile == "gaming" {
        rules.push(json!({
            "process_name": GAMING_DIRECT_PROCESSES,
            "outbound": "direct"
        }));
    }

    // Custom proxy domains take precedence over general direct rules
    let proxy_domains = clean_domains(&cfg.custom_proxy_domains);
    if !proxy_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": proxy_domains,
            "outbound": "proxy"
        }));
    }

    if cfg.routing_profile == "smart_ru" {
        let mut ru_sets = Vec::new();
        if has_geosite_ru {
            ru_sets.push("geosite-ru");
        }
        if has_geoip_ru {
            ru_sets.push("geoip-ru");
        }
        if !ru_sets.is_empty() {
            rules.push(json!({
                "rule_set": ru_sets,
                "outbound": "direct"
            }));
        }
    }

    let direct_domains = collect_direct_domain_suffixes(cfg);
    if !direct_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": direct_domains,
            "outbound": "direct"
        }));
    }

    let mut route = json!({
        "rules": rules,
        "default_domain_resolver": "dns_local",
        "auto_detect_interface": true,
        "final": "proxy"
    });
    if !rule_sets.is_empty()
        && let Some(obj) = route.as_object_mut()
    {
        obj.insert("rule_set".to_string(), Value::Array(rule_sets));
    }
    route
}

fn collect_direct_domain_suffixes(cfg: &AppConfig) -> Vec<String> {
    let mut domains = Vec::new();
    match cfg.routing_profile.as_str() {
        "smart_ru" => {
            for d in SMART_RU_DIRECT_SUFFIXES {
                domains.push((*d).to_string());
            }
        }
        "gaming" => {
            for d in GAMING_DIRECT_SUFFIXES {
                domains.push((*d).to_string());
            }
        }
        _ => {}
    }
    for custom in clean_domains(&cfg.custom_bypass_domains) {
        if custom != "localhost" && !domains.contains(&custom) {
            domains.push(custom);
        }
    }
    domains
}

fn clean_domains(raw: &[String]) -> Vec<String> {
    raw.iter()
        .map(|s| {
            s.trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_process_entries(items: &[String]) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut paths = Vec::new();
    for item in items {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if t.contains('\\') || t.contains('/') {
            paths.push(t.to_string());
        } else {
            names.push(t.to_string());
        }
    }
    (names, paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::singbox_exe_path;
    use crate::parser::{parse_single_uri, parse_wireguard_conf};
    use std::process::Command;

    #[test]
    fn personal_ipv4_policy() {
        let personal = parse_single_uri("anytls://test@anisolo.online:443?sni=anisolo.online&alpn=anytls").unwrap();
        let other = parse_single_uri("anytls://test@example.org:443?sni=example.org&alpn=anytls").unwrap();
        for mode in ["tun", "system_proxy"] {
            let cfg = AppConfig { vpn_mode: mode.into(), ..Default::default() };
            let make = |s: &ServerProfile| build_singbox_config(std::slice::from_ref(s), s, &cfg).0;
            let config = make(&personal);
            assert_eq!(config["dns"]["strategy"], "ipv4_only");
            assert_eq!(config["dns"]["rules"][0]["query_type"][0], "AAAA");
            assert_eq!(config["route"]["rules"][0]["ip_version"], 6);
            assert_eq!(config["route"]["rules"][0]["action"], "reject");
            assert_eq!(make(&other)["dns"]["strategy"], "prefer_ipv4");
            let mut proc = Command::new(singbox_exe_path()).args(["check","-c","stdin"])
                .stdin(std::process::Stdio::piped()).spawn().unwrap();
            serde_json::to_writer(proc.stdin.take().unwrap(), &config).unwrap();
            assert!(proc.wait().unwrap().success());
        }
    }

    #[test]
    fn generated_configs_pass_singbox_check() {
        let exe = singbox_exe_path();
        assert!(exe.exists(), "sing-box.exe must be installed at {:?}", exe);

        let samples = vec![
            parse_single_uri("anytls://test@example.org:443?sni=example.org&alpn=anytls#Demo").unwrap(),
            parse_single_uri("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=xhttp&mode=packet-up&alpn=h2#XHTTP").unwrap(),
            parse_single_uri("vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2&type=tcp#VLESS").unwrap(),
            parse_single_uri("trojan://mypass@tr.example.com:443?sni=tr.example.com#Trojan").unwrap(),
            parse_single_uri("hy2://pass123@hy.example.com:443?obfs=salamander&obfs-password=opw&sni=hy.example.com&insecure=1#HY2").unwrap(),
            parse_single_uri("tuic://11111111-1111-1111-1111-111111111111:secret@tuic.example.com:443?congestion_control=bbr&alpn=h3#TUIC").unwrap(),
            parse_single_uri("ss://aes-256-gcm:secretpass@1.2.3.4:8388#SS").unwrap(),
            parse_wireguard_conf("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.66.2/32\nMTU = 1420\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 5.6.7.8:51820\nAllowedIPs = 0.0.0.0/0\n", "WG").unwrap(),
        ];

        for mode in ["system_proxy", "tun"] {
            let mut cfg = AppConfig::default();
            cfg.vpn_mode = mode.to_string();
            cfg.routing_profile = "smart_ru".to_string();
            cfg.custom_bypass_apps = vec!["steam.exe".to_string()];
            cfg.custom_proxy_domains = vec!["youtube.com".to_string()];

            let (mut sb_json, loaded) = build_singbox_config(&samples, &samples[0], &cfg);
            let _bridge=crate::xray::prepare(&mut sb_json,&samples).unwrap();
            assert_eq!(loaded.len(), samples.len());
            let tmp = std::env::temp_dir().join(format!("aether-sb-multi-{mode}.json"));
            std::fs::write(&tmp, serde_json::to_string_pretty(&sb_json).unwrap()).unwrap();
            let out = Command::new(&exe)
                .args(["check", "-c", &tmp.to_string_lossy()])
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "sing-box check failed for multi-node ({}): {}",
                mode,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let (mut probe_json, probe_ids) = build_probe_config(&samples, 29091);
        let _bridge=crate::xray::prepare(&mut probe_json,&samples).unwrap();
        assert_eq!(probe_ids.len(), samples.len());
        let tmp_probe = std::env::temp_dir().join("aether-sb-probe.json");
        std::fs::write(&tmp_probe, serde_json::to_string_pretty(&probe_json).unwrap()).unwrap();
        let out = Command::new(&exe)
            .args(["check", "-c", &tmp_probe.to_string_lossy()])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&tmp_probe);
        assert!(
            out.status.success(),
            "sing-box probe check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
