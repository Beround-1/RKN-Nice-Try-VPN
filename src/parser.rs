use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use crate::models::{Protocol, ServerProfile, TlsSettings, TransportSettings, WireGuardSettings};

const URI_PREFIXES: &[&str] = &[
    "vless://",
    "vmess://",
    "trojan://",
    "anytls://",
    "ss://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "wireguard://",
    "wg://",
];

/// Parses URIs, base64 subscription payloads, or WireGuard `.conf` content into `ServerProfile`s.
pub fn parse_import_text(
    input: &str,
    group_hint: Option<&str>,
    subscription_id: Option<&str>,
) -> Vec<ServerProfile> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        let name = group_hint.unwrap_or("WireGuard Tunnel");
        if let Ok(mut profile) = parse_wireguard_conf(trimmed, name) {
            if let Some(sub) = subscription_id {
                profile.subscription_id = Some(sub.to_string());
            }
            if let Some(grp) = group_hint {
                profile.group = grp.to_string();
            }
            return vec![profile];
        }
    }

    let expanded = if looks_like_uri_list(trimmed) {
        trimmed.to_string()
    } else if let Some(decoded) = decode_base64_utf8(trimmed) {
        decoded
    } else {
        trimmed.to_string()
    };

    let mut out = Vec::new();
    for raw_line in expanded.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
        let line=if line.starts_with('<') && line.ends_with('>'){
            &line[1..line.len()-1]
        }else{line};
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(mut profile) = parse_single_uri(line) {
            if let Some(grp) = group_hint
                && !grp.trim().is_empty()
            {
                profile.group = grp.trim().to_string();
            }
            profile.subscription_id = subscription_id.map(str::to_string);
            assign_unique_id(&mut profile, out.len());
            out.push(profile);
        }
    }
    out
}

fn looks_like_uri_list(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    URI_PREFIXES.iter().any(|p| lower.contains(p))
}

pub fn parse_single_uri(raw: &str) -> Result<ServerProfile, String> {
    let line = raw.trim();
    let lower = line.to_ascii_lowercase();
    let cleaned;
    let line=if lower.starts_with("vless://") || lower.starts_with("anytls://") || lower.starts_with("trojan://") || lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        cleaned=line.replace("&amp;", "&").replace(['\u{200b}','\u{feff}'],"");
        cleaned.as_str()
    }else{line};
    let mut profile = if lower.starts_with("vless://") {
        parse_vless(line)?
    } else if lower.starts_with("vmess://") {
        parse_vmess(line)?
    } else if lower.starts_with("anytls://") {
        let url=Url::parse(line).map_err(|_|"Invalid AnyTLS URI")?;
        let host=url.host_str().filter(|s|!s.is_empty()).ok_or("Missing host")?.trim_matches(['[',']']).to_string();
        let credential=decode_percent(url.username());
        if credential.is_empty() || url.password().is_some(){return Err("Use a URL-encoded AnyTLS password".into())}
        let port=url.port().unwrap_or(443);
        let params=query_map(&url);
        let pair_id=params.get("pair").filter(|id|id.len()==32 && id.bytes().all(|c|c.is_ascii_hexdigit())).cloned();
        let mut tls=build_tls(&params,"tls",&host);
        tls.insecure=false;
        ServerProfile{pair_id,protocol:Protocol::AnyTls,name:fragment_name(&url).unwrap_or_else(||format!("AnyTLS {host}:{port}")),host,port,credential,tls,..Default::default()}
    } else if lower.starts_with("trojan://") {
        parse_trojan(line)?
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(line)?
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2(line)?
    } else if lower.starts_with("tuic://") {
        parse_tuic(line)?
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard_uri(line)?
    } else {
        return Err("Unsupported URI scheme".to_string());
    };

    if matches!(profile.protocol, Protocol::Trojan | Protocol::Hysteria2) {
        let uri=Url::parse(line).map_err(|_|"Invalid link")?;
        profile.pair_id=query_map(&uri).remove("pair").filter(|id|id.len()==32 && id.bytes().all(|c|c.is_ascii_hexdigit()));
        if profile.pair_id.is_some() && (!profile.tls.enabled || profile.tls.insecure || profile.credential.is_empty()){
            return Err("Paired profiles require verified TLS and credentials".into());
        }
    }
    profile.raw_uri = Some(line.to_string());
    if profile.name.trim().is_empty() {
        profile.name = format!("{} {}:{}", profile.protocol.label(), profile.host, profile.port);
    }
    if profile.country_code.is_none() {
        profile.country_code = infer_country_code(&profile.name);
    }
    assign_unique_id(&mut profile, 0);
    Ok(profile)
}

fn parse_vless(raw: &str) -> Result<ServerProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid VLESS URI: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Missing host")?
        .to_string();
    let port = url.port().unwrap_or(443);
    let credential = decode_percent(url.username());
    if credential.is_empty() {
        return Err("Missing VLESS UUID".to_string());
    }
    let q = query_map(&url);
    let security = q.get("security").cloned().unwrap_or_else(|| "none".to_string());
    let tls = build_tls(&q, &security, &host);
    let transport = build_transport(&q);

    Ok(ServerProfile {
        name: fragment_name(&url).unwrap_or_else(|| format!("VLESS {host}:{port}")),
        protocol: Protocol::Vless,
        host,
        port,
        credential,
        flow: non_empty(q.get("flow")),
        tls,
        transport,
        ..Default::default()
    })
}

fn parse_trojan(raw: &str) -> Result<ServerProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid Trojan URI: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Missing host")?
        .to_string();
    let port = url.port().unwrap_or(443);
    let credential = decode_percent(url.username());
    if credential.is_empty() {
        return Err("Missing Trojan password".to_string());
    }
    let q = query_map(&url);
    let security = q.get("security").cloned().unwrap_or_else(|| "tls".to_string());
    let tls = build_tls(&q, &security, &host);
    let transport = build_transport(&q);

    Ok(ServerProfile {
        name: fragment_name(&url).unwrap_or_else(|| format!("Trojan {host}:{port}")),
        protocol: Protocol::Trojan,
        host,
        port,
        credential,
        tls,
        transport,
        ..Default::default()
    })
}

fn parse_vmess(raw: &str) -> Result<ServerProfile, String> {
    let payload = raw
        .get(8..)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Empty VMess URI")?;
    let json_str = decode_base64_utf8(payload).ok_or("Invalid base64 in VMess URI")?;
    let v: Value = serde_json::from_str(&json_str).map_err(|e| format!("Invalid VMess JSON: {e}"))?;

    let host = json_str_field(&v, "add").ok_or("Missing VMess host (add)")?;
    let port = json_u16_field(&v, "port").unwrap_or(443);
    let credential = json_str_field(&v, "id").ok_or("Missing VMess id")?;
    let name = json_str_field(&v, "ps").unwrap_or_else(|| format!("VMess {host}:{port}"));
    let alter_id = json_u16_field(&v, "aid").unwrap_or(0);
    let method = json_str_field(&v, "scy").or_else(|| Some("auto".to_string()));
    let net = json_str_field(&v, "net").unwrap_or_else(|| "tcp".to_string());
    let tls_flag = json_str_field(&v, "tls").unwrap_or_default();
    let sni = json_str_field(&v, "sni").or_else(|| json_str_field(&v, "host"));

    let mut tls = TlsSettings::default();
    if tls_flag.eq_ignore_ascii_case("tls") {
        tls.enabled = true;
        tls.security = "tls".to_string();
        tls.server_name = sni.filter(|s| !s.is_empty()).or_else(|| Some(host.clone()));
        tls.fingerprint = json_str_field(&v, "fp");
        if let Some(alpn) = json_str_field(&v, "alpn") {
            tls.alpn = split_csv(&alpn);
        }
    } else {
        tls.security = "none".to_string();
    }

    let transport = TransportSettings {
        mode: None,
        network: normalize_network(&net),
        host: json_str_field(&v, "host"),
        path: json_str_field(&v, "path"),
        service_name: json_str_field(&v, "path"),
        headers: Vec::new(),
    };

    Ok(ServerProfile {
        name,
        protocol: Protocol::Vmess,
        host,
        port,
        credential,
        method,
        alter_id,
        tls,
        transport,
        ..Default::default()
    })
}

fn parse_shadowsocks(raw: &str) -> Result<ServerProfile, String> {
    let body = raw.get(5..).ok_or("Invalid ss URI")?;
    let (without_frag, frag) = match body.split_once('#') {
        Some((left, right)) => (left, Some(decode_percent(right))),
        None => (body, None),
    };
    let (main_part, query_part) = match without_frag.split_once('?') {
        Some((left, right)) => (left, Some(right)),
        None => (without_frag, None),
    };

    let (method, password, host, port) = if let Some((userinfo, hostport)) = main_part.split_once('@')
    {
        let (method, password) = if userinfo.contains(':') {
            let (m, p) = userinfo.split_once(':').ok_or("Invalid ss userinfo")?;
            (decode_percent(m), decode_percent(p))
        } else {
            let decoded =
                decode_base64_utf8(userinfo).ok_or("Invalid base64 in ss userinfo")?;
            let (m, p) = decoded.split_once(':').ok_or("Invalid decoded ss userinfo")?;
            (m.to_string(), p.to_string())
        };
        let (h, prt) = split_host_port(hostport)?;
        (method, password, h, prt)
    } else {
        let decoded = decode_base64_utf8(main_part).ok_or("Invalid legacy ss base64")?;
        let (userinfo, hostport) = decoded
            .rsplit_once('@')
            .ok_or("Missing @ in decoded ss URI")?;
        let (m, p) = userinfo.split_once(':').ok_or("Invalid ss cipher:pass")?;
        let (h, prt) = split_host_port(hostport)?;
        (m.to_string(), p.to_string(), h, prt)
    };

    let _ = query_part;
    Ok(ServerProfile {
        name: frag
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("SS {host}:{port}")),
        protocol: Protocol::Shadowsocks,
        host,
        port,
        credential: password,
        method: Some(method),
        ..Default::default()
    })
}

fn parse_hysteria2(raw: &str) -> Result<ServerProfile, String> {
    let normalized = if raw.to_ascii_lowercase().starts_with("hy2://") {
        format!("https://{}", raw.get(6..).unwrap_or_default())
    } else {
        format!("https://{}", raw.get(12..).unwrap_or_default())
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Invalid Hysteria2 URI: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Missing host")?
        .to_string();
    let port = url.port().unwrap_or(443);
    let credential = decode_percent(url.username());
    let q = query_map(&url);
    let tls = build_tls(&q, "tls", &host);

    Ok(ServerProfile {
        name: fragment_name(&url).unwrap_or_else(|| format!("Hysteria2 {host}:{port}")),
        protocol: Protocol::Hysteria2,
        host,
        port,
        credential,
        obfs: non_empty(q.get("obfs")),
        obfs_password: non_empty(q.get("obfs-password")),
        tls,
        ..Default::default()
    })
}

fn parse_tuic(raw: &str) -> Result<ServerProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid TUIC URI: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Missing host")?
        .to_string();
    let port = url.port().unwrap_or(443);
    let uuid = decode_percent(url.username());
    let password = url.password().map(decode_percent).unwrap_or_default();
    let credential = if password.is_empty() {
        uuid
    } else {
        format!("{uuid}:{password}")
    };
    let q = query_map(&url);
    let mut tls = build_tls(&q, "tls", &host);
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h3".to_string()];
    }

    Ok(ServerProfile {
        name: fragment_name(&url).unwrap_or_else(|| format!("TUIC {host}:{port}")),
        protocol: Protocol::Tuic,
        host,
        port,
        credential,
        congestion_control: non_empty(q.get("congestion_control")).or_else(|| Some("bbr".to_string())),
        udp_relay_mode: non_empty(q.get("udp_relay_mode")).or_else(|| Some("native".to_string())),
        tls,
        ..Default::default()
    })
}

fn parse_wireguard_uri(raw: &str) -> Result<ServerProfile, String> {
    let normalized = if let Some(rest) = raw.strip_prefix("wireguard://") {
        format!("https://{rest}")
    } else if let Some(rest) = raw.strip_prefix("wg://") {
        format!("https://{rest}")
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Invalid WireGuard URI: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Missing host")?
        .to_string();
    let port = url.port().unwrap_or(51820);
    let private_key = decode_percent(url.username());
    let q = query_map(&url);
    let peer_public_key = q
        .get("publickey")
        .or_else(|| q.get("pbk"))
        .cloned()
        .unwrap_or_default();
    let local_addresses = q
        .get("address")
        .or_else(|| q.get("ip"))
        .map(|s| ensure_cidr_list(split_csv(s)))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);
    let mtu = q.get("mtu").and_then(|m| m.parse::<u16>().ok());
    let reserved = q.get("reserved").and_then(|s| parse_reserved(s));

    Ok(ServerProfile {
        name: fragment_name(&url).unwrap_or_else(|| format!("WireGuard {host}:{port}")),
        protocol: Protocol::WireGuard,
        host,
        port,
        credential: private_key.clone(),
        wireguard: Some(WireGuardSettings {
            private_key,
            peer_public_key,
            preshared_key: non_empty(q.get("presharedkey")).or_else(|| non_empty(q.get("psk"))),
            local_addresses,
            mtu,
            reserved,
        }),
        ..Default::default()
    })
}

/// Parses a standard WireGuard `.conf` file into a `ServerProfile`.
pub fn parse_wireguard_conf(conf: &str, name_hint: &str) -> Result<ServerProfile, String> {
    let mut section = "";
    let mut private_key = String::new();
    let mut local_addresses = Vec::new();
    let mut mtu = None;
    let mut peer_public_key = String::new();
    let mut preshared_key = None;
    let mut endpoint = String::new();

    for raw_line in conf.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']');
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if section.eq_ignore_ascii_case("Interface") {
                match key.as_str() {
                    "privatekey" => private_key = val.to_string(),
                    "address" => local_addresses = ensure_cidr_list(split_csv(val)),
                    "mtu" => mtu = val.parse::<u16>().ok(),
                    _ => {}
                }
            } else if section.eq_ignore_ascii_case("Peer") {
                match key.as_str() {
                    "publickey" => peer_public_key = val.to_string(),
                    "presharedkey" => preshared_key = Some(val.to_string()),
                    "endpoint" => endpoint = val.to_string(),
                    _ => {}
                }
            }
        }
    }

    if private_key.is_empty() || peer_public_key.is_empty() || endpoint.is_empty() {
        return Err("Incomplete WireGuard configuration".to_string());
    }
    let (host, port) = split_host_port(&endpoint)?;
    if local_addresses.is_empty() {
        local_addresses.push("10.0.0.2/32".to_string());
    }

    let mut profile = ServerProfile {
        name: name_hint.to_string(),
        protocol: Protocol::WireGuard,
        host,
        port,
        credential: private_key.clone(),
        country_code: infer_country_code(name_hint),
        wireguard: Some(WireGuardSettings {
            private_key,
            peer_public_key,
            preshared_key,
            local_addresses,
            mtu,
            reserved: None,
        }),
        ..Default::default()
    };
    assign_unique_id(&mut profile, 0);
    Ok(profile)
}

fn build_tls(q: &HashMap<String, String>, security: &str, host: &str) -> TlsSettings {
    let sec = security.to_ascii_lowercase();
    let enabled = matches!(sec.as_str(), "tls" | "reality");
    let insecure = q
        .get("allowInsecure")
        .or_else(|| q.get("insecure"))
        .or_else(|| q.get("allow_insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let sni = non_empty(q.get("sni"))
        .or_else(|| non_empty(q.get("peer")))
        .or_else(|| Some(host.to_string()));
    let alpn = q
        .get("alpn")
        .map(|s| split_csv(s))
        .unwrap_or_default();

    TlsSettings {
        enabled,
        security: if enabled { sec } else { "none".to_string() },
        server_name: if enabled { sni } else { None },
        insecure,
        alpn,
        fingerprint: non_empty(q.get("fp")),
        reality_public_key: non_empty(q.get("pbk")),
        reality_short_id: non_empty(q.get("sid")),
    }
}

fn build_transport(q: &HashMap<String, String>) -> TransportSettings {
    let net = q
        .get("type")
        .or_else(|| q.get("net"))
        .map(|s| normalize_network(s))
        .unwrap_or_else(|| "tcp".to_string());
    TransportSettings {
        mode: non_empty(q.get("mode")),
        network: net,
        host: non_empty(q.get("host")),
        path: non_empty(q.get("path")),
        service_name: non_empty(q.get("serviceName")),
        headers: Vec::new(),
    }
}

fn normalize_network(net: &str) -> String {
    match net.trim().to_ascii_lowercase().as_str() {
        "ws" | "websocket" => "ws".to_string(),
        "grpc" => "grpc".to_string(),
        "http" | "h2" | "http2" => "http".to_string(),
        "xhttp" | "splithttp" => "xhttp".to_string(),
        "httpupgrade" => "httpupgrade".to_string(),
        _ => "tcp".to_string(),
    }
}

fn assign_unique_id(profile: &mut ServerProfile, index_salt: usize) {
    let mut hasher = Sha256::new();
    hasher.update(profile.protocol.label().as_bytes());
    hasher.update(b":");
    hasher.update(profile.host.as_bytes());
    hasher.update(b":");
    hasher.update(profile.port.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(profile.credential.as_bytes());
    hasher.update(b":");
    hasher.update(profile.name.as_bytes());
    hasher.update(b":");
    hasher.update(index_salt.to_string().as_bytes());
    let digest = hex::encode(hasher.finalize());
    profile.id = format!("srv_{}", &digest[..12]);
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn fragment_name(url: &Url) -> Option<String> {
    url.fragment()
        .map(decode_percent)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn non_empty(v: Option<&String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn ensure_cidr_list(addrs: Vec<String>) -> Vec<String> {
    addrs
        .into_iter()
        .map(|a| {
            if a.contains('/') {
                a
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .collect()
}

fn parse_reserved(s: &str) -> Option<[u8; 3]> {
    let nums: Vec<u8> = s
        .split(',')
        .filter_map(|p| p.trim().parse::<u8>().ok())
        .collect();
    if nums.len() == 3 {
        Some([nums[0], nums[1], nums[2]])
    } else {
        None
    }
}

fn split_host_port(hostport: &str) -> Result<(String, u16), String> {
    let s = hostport.trim();
    if s.starts_with('[')
        && let Some((host, rest)) = s.split_once("]:")
    {
        let port = rest.parse::<u16>().map_err(|_| "Invalid IPv6 port")?;
        return Ok((host.trim_start_matches('[').to_string(), port));
    }
    let (host, port_str) = s.rsplit_once(':').ok_or("Missing port in host:port")?;
    let port = port_str.parse::<u16>().map_err(|_| "Invalid port number")?;
    Ok((host.to_string(), port))
}

fn json_str_field(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() { None } else { Some(t.to_string()) }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_u16_field(v: &Value, key: &str) -> Option<u16> {
    match v.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

pub fn decode_base64_utf8(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let engines = [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&cleaned)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Some(text);
        }
    }
    None
}

fn decode_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Infers a 2-letter ISO country code from flag emojis or common location keywords.
pub fn infer_country_code(name: &str) -> Option<String> {
    // Detect Unicode regional indicator pairs (e.g. 🇳🇱, 🇩🇪, 🇺🇸)
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        let code = c as u32;
        if (0x1F1E6..=0x1F1FF).contains(&code)
            && let Some(&next) = chars.peek()
        {
            let next_code = next as u32;
            if (0x1F1E6..=0x1F1FF).contains(&next_code) {
                let a = (b'A' + (code - 0x1F1E6) as u8) as char;
                let b = (b'A' + (next_code - 0x1F1E6) as u8) as char;
                return Some(format!("{a}{b}"));
            }
        }
    }

    let upper = name.to_ascii_uppercase();
    let tokens: &[(&[&str], &str)] = &[
        (&["NETHERLANDS", "AMSTERDAM", "[NL]", " NL ", "-NL"], "NL"),
        (&["GERMANY", "FRANKFURT", "BERLIN", "[DE]", " DE ", "-DE"], "DE"),
        (&["FINLAND", "HELSINKI", "[FI]", " FI ", "-FI"], "FI"),
        (&["UNITED STATES", "USA", "NEW YORK", "ASHBURN", "[US]", " US "], "US"),
        (&["UNITED KINGDOM", "LONDON", "[UK]", "[GB]", " UK ", " GB "], "GB"),
        (&["FRANCE", "PARIS", "[FR]", " FR "], "FR"),
        (&["SWEDEN", "STOCKHOLM", "[SE]", " SE "], "SE"),
        (&["SWITZERLAND", "ZURICH", "[CH]", " CH "], "CH"),
        (&["POLAND", "WARSAW", "[PL]", " PL "], "PL"),
        (&["TURKEY", "ISTANBUL", "[TR]", " TR "], "TR"),
        (&["SINGAPORE", "[SG]", " SG "], "SG"),
        (&["JAPAN", "TOKYO", "[JP]", " JP "], "JP"),
        (&["RUSSIA", "MOSCOW", "[RU]", " RU "], "RU"),
        (&["ESTONIA", "TALLINN", "[EE]", " EE "], "EE"),
        (&["LATVIA", "RIGA", "[LV]", " LV "], "LV"),
        (&["AUSTRIA", "VIENNA", "[AT]", " AT "], "AT"),
        (&["CANADA", "TORONTO", "[CA]", " CA "], "CA"),
    ];
    let padded = format!(" {upper} ");
    for (keys, cc) in tokens {
        if keys.iter().any(|k| padded.contains(k)) {
            return Some((*cc).to_string());
        }
    }
    None
}

/// Returns the stored raw URI or rebuilds a standard share URI from edited `ServerProfile` fields.
pub fn build_share_uri(server: &ServerProfile) -> String {
    if let Some(raw) = &server.raw_uri
        && !raw.trim().is_empty()
    {
        return raw.clone();
    }

    let host_part = if server.host.contains(':') && !server.host.starts_with('[') {
        format!("[{}]", server.host)
    } else {
        server.host.clone()
    };

    match server.protocol {
        Protocol::Vmess => {
            let v = serde_json::json!({
                "v": "2",
                "ps": server.name,
                "add": server.host,
                "port": server.port,
                "id": server.credential,
                "aid": server.alter_id,
                "scy": server.method.clone().unwrap_or_else(|| "auto".to_string()),
                "net": server.transport.network,
                "host": server.transport.host.clone().unwrap_or_default(),
                "path": server.transport.path.clone().unwrap_or_default(),
                "tls": if server.tls.enabled { "tls" } else { "" },
                "sni": server.tls.server_name.clone().unwrap_or_default(),
                "fp": server.tls.fingerprint.clone().unwrap_or_default(),
            });
            let b64 = general_purpose::STANDARD.encode(v.to_string().as_bytes());
            format!("vmess://{b64}")
        }
        Protocol::Shadowsocks => {
            let method = server.method.as_deref().unwrap_or("aes-256-gcm");
            let userinfo = general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{method}:{}", server.credential).as_bytes());
            if let Ok(mut url) = Url::parse(&format!("ss://{userinfo}@{host_part}:{}", server.port)) {
                url.set_fragment(Some(&server.name));
                return url.to_string();
            }
            format!("ss://{userinfo}@{host_part}:{}", server.port)
        }
        Protocol::Vless | Protocol::Trojan | Protocol::AnyTls | Protocol::Hysteria2 | Protocol::Tuic => {
            let scheme = match server.protocol {
                Protocol::Vless => "vless",
                Protocol::Trojan => "trojan",
                Protocol::AnyTls => "anytls",
                Protocol::Hysteria2 => "hysteria2",
                Protocol::Tuic => "tuic",
                _ => "vless",
            };
            let base = format!("https://{host_part}:{}", server.port);
            if let Ok(mut url) = Url::parse(&base) {
                if server.protocol == Protocol::Tuic {
                    let (u, p) = server.credential.split_once(':').unwrap_or((&server.credential, ""));
                    let _ = url.set_username(u);
                    let _ = url.set_password(Some(p));
                } else {
                    let _ = url.set_username(&server.credential);
                }
                {
                    let mut qp = url.query_pairs_mut();
                    qp.append_pair("type", &server.transport.network);
                    if let Some(mode) = &server.transport.mode { qp.append_pair("mode", mode); }
                    if !server.tls.alpn.is_empty() { qp.append_pair("alpn", &server.tls.alpn.join(",")); }
                    if let Some(pair)=&server.pair_id {qp.append_pair("pair",pair);}
                    qp.append_pair("security", &server.tls.security);
                    if let Some(sni) = &server.tls.server_name {
                        qp.append_pair("sni", sni);
                    }
                    if let Some(fp) = &server.tls.fingerprint {
                        qp.append_pair("fp", fp);
                    }
                    if let Some(pbk) = &server.tls.reality_public_key {
                        qp.append_pair("pbk", pbk);
                    }
                    if let Some(sid) = &server.tls.reality_short_id {
                        qp.append_pair("sid", sid);
                    }
                    if let Some(flow) = &server.flow {
                        qp.append_pair("flow", flow);
                    }
                    if let Some(host) = &server.transport.host {
                        qp.append_pair("host", host);
                    }
                    if let Some(path) = &server.transport.path {
                        qp.append_pair("path", path);
                    }
                    if let Some(obfs) = &server.obfs {
                        qp.append_pair("obfs", obfs);
                    }
                    if let Some(obfs_pw) = &server.obfs_password {
                        qp.append_pair("obfs-password", obfs_pw);
                    }
                    if server.tls.insecure {
                        qp.append_pair("insecure", "1");
                    }
                }
                url.set_fragment(Some(&server.name));
                let s = url.to_string();
                return format!("{scheme}{}", s.strip_prefix("https").unwrap_or(&s));
            }
            format!("{scheme}://{}@{host_part}:{}", server.credential, server.port)
        }
        Protocol::WireGuard => {
            let wg = server.wireguard.clone().unwrap_or_default();
            let base = format!("https://{host_part}:{}", server.port);
            if let Ok(mut url) = Url::parse(&base) {
                let _ = url.set_username(&wg.private_key);
                {
                    let mut qp = url.query_pairs_mut();
                    qp.append_pair("publickey", &wg.peer_public_key);
                    if !wg.local_addresses.is_empty() {
                        qp.append_pair("address", &wg.local_addresses.join(","));
                    }
                    if let Some(mtu) = wg.mtu {
                        qp.append_pair("mtu", &mtu.to_string());
                    }
                    if let Some(psk) = &wg.preshared_key {
                        qp.append_pair("presharedkey", psk);
                    }
                }
                url.set_fragment(Some(&server.name));
                let s = url.to_string();
                return format!("wireguard{}", s.strip_prefix("https").unwrap_or(&s));
            }
            format!("wireguard://{}@{host_part}:{}", wg.private_key, server.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=publickey123&sid=a1b2&type=tcp#NL%20Reality";
        let p = parse_single_uri(uri).unwrap();
        assert_eq!(p.protocol, Protocol::Vless);
        assert_eq!(p.name, "NL Reality");
        assert_eq!(p.country_code.as_deref(), Some("NL"));
        assert_eq!(p.tls.security, "reality");
        assert_eq!(p.tls.reality_public_key.as_deref(), Some("publickey123"));
        assert_eq!(p.flow.as_deref(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn anytls_roundtrip(){
        let mut p=parse_single_uri("anytls://pa%3Ass%40word@example.org?sni=www.example.org&alpn=anytls&pair=12345678901234567890123456789012#Demo").unwrap();
        assert_eq!(p.credential,"pa:ss@word");
        assert_eq!(p.port,443);
        assert!(p.tls.enabled && !p.tls.insecure);
        p.raw_uri=None;
        let back=parse_single_uri(&build_share_uri(&p)).unwrap();
        assert_eq!(back.protocol,Protocol::AnyTls);
        assert_eq!(back.credential,p.credential);
        assert_eq!(back.pair_id,p.pair_id);
        assert_eq!(back.tls.alpn,["anytls"]);
        assert_eq!(back.tls.server_name,p.tls.server_name);
    }

    #[test]
    fn accepts_chat_wrapped_vless() {
        let rows=parse_import_text("\u{feff}<vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&amp;security=tls&amp;mode=packet-up#Test>",None,None);
        assert_eq!(rows.len(),1);
        assert_eq!(rows[0].tls.security,"tls");
        assert_eq!(rows[0].transport.mode.as_deref(),Some("packet-up"));
    }

    #[test]
    fn normalizes_xhttp_and_rebuilds_share_uri() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=cdn.example.com&type=xhttp&mode=packet-up&alpn=h2&path=%2Fxhttp#%F0%9F%87%A9%F0%9F%87%AA%20Frankfurt";
        let mut p = parse_single_uri(uri).unwrap();
        assert_eq!(p.transport.network, "xhttp");
        assert_eq!(p.country_code.as_deref(), Some("DE"));
        p.raw_uri = None;
        let rebuilt = build_share_uri(&p);
        assert!(rebuilt.starts_with("vless://"));
        let p2 = parse_single_uri(&rebuilt).unwrap();
        assert_eq!(p2.host, "example.com");
        assert_eq!(p2.transport.mode.as_deref(), Some("packet-up"));
        assert_eq!(p2.tls.alpn, ["h2"]);
        assert_eq!(p2.transport.path.as_deref(), Some("/xhttp"));
    }

    #[test]
    fn parses_vmess_json() {
        let json = r#"{"v":"2","ps":"DE VMess","add":"de.example.com","port":"8443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}"#;
        let b64 = general_purpose::STANDARD.encode(json.as_bytes());
        let p = parse_single_uri(&format!("vmess://{b64}")).unwrap();
        assert_eq!(p.protocol, Protocol::Vmess);
        assert_eq!(p.port, 8443);
        assert_eq!(p.transport.network, "ws");
        assert!(p.tls.enabled);
    }

    #[test]
    fn parses_ss_trojan_hy2_tuic_wireguard() {
        let ss_user = general_purpose::STANDARD_NO_PAD.encode("aes-256-gcm:secretpass");
        let ss = parse_single_uri(&format!("ss://{ss_user}@1.2.3.4:8388#SG-SS")).unwrap();
        assert_eq!(ss.protocol, Protocol::Shadowsocks);
        assert_eq!(ss.method.as_deref(), Some("aes-256-gcm"));

        let tr = parse_single_uri("trojan://mypass@tr.example.com:443?sni=tr.example.com#Trojan").unwrap();
        assert_eq!(tr.protocol, Protocol::Trojan);

        let hy2 = parse_single_uri("hy2://pass123@hy.example.com:443?obfs=salamander&obfs-password=opw&sni=hy.example.com&insecure=1#HY2").unwrap();
        assert_eq!(hy2.protocol, Protocol::Hysteria2);
        assert!(hy2.tls.insecure);

        let tuic = parse_single_uri("tuic://11111111-1111-1111-1111-111111111111:secret@tuic.example.com:443?congestion_control=bbr&alpn=h3#TUIC").unwrap();
        assert_eq!(tuic.protocol, Protocol::Tuic);

        let wg = parse_wireguard_conf(
            "[Interface]\nPrivateKey = priv==\nAddress = 10.66.66.2/32\nMTU = 1420\n[Peer]\nPublicKey = pub==\nEndpoint = 5.6.7.8:51820\nAllowedIPs = 0.0.0.0/0\n",
            "My WG",
        )
        .unwrap();
        assert_eq!(wg.protocol, Protocol::WireGuard);
        assert_eq!(wg.port, 51820);
    }
}
