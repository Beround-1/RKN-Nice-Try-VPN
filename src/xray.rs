use crate::{
    config::bundled_core,
    models::{Protocol, ServerProfile},
    singbox::node_tag,
};
use serde_json::{Value, json};
use std::{
    net::{TcpListener, TcpStream},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct Bridge(Child);
impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// These variants only exist for the lifetime of a connection. Never save them
// to the subscription, expose them as new credentials or change TLS identity.
pub fn variants(nodes: &[ServerProfile], selected: &ServerProfile) -> Vec<ServerProfile> {
    if selected.protocol != Protocol::Vless || selected.credential.is_empty() {
        return Vec::new();
    }
    let mut variants = Vec::new();
    for s in nodes
        .iter()
        .filter(|s| s.protocol == Protocol::Vless && s.credential == selected.credential)
        .take(4)
    {
        let mut alt = s.clone();
        if s.transport.network == "xhttp"
            && s.tls.security == "tls"
            && s.transport.mode.as_deref() == Some("packet-up")
            && s.tls.alpn == ["h2"]
        {
            alt.id.push_str("_http1");
            alt.tls.alpn = vec!["http/1.1".into()];
            // Use only a unique, paired IPv4 endpoint. The original XHTTP hostname
            // and certificate verification stay in place even when DNS is down.
            let addresses: std::collections::HashSet<_> = nodes
                .iter()
                .filter(|n| {
                    n.protocol == Protocol::Vless
                        && n.credential == s.credential
                        && n.port == s.port
                        && n.tls.security == "reality"
                        && n.subscription_id == s.subscription_id
                        && n.group == s.group
                })
                .filter_map(|n| n.host.parse::<std::net::Ipv4Addr>().ok())
                .filter(|ip| {
                    !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_private()
                        && !ip.is_link_local()
                        && !ip.is_multicast()
                        && !ip.is_broadcast()
                })
                .collect();
            if addresses.len() == 1
                && let Some(address) = addresses.iter().next()
                && s.host.parse::<std::net::IpAddr>().is_err()
                && s.tls.server_name.as_ref().is_some_and(|n| !n.is_empty())
            {
                alt.host = address.to_string();
            }
        } else if s.transport.network == "tcp"
            && s.tls.security == "reality"
            && s.tls
                .reality_public_key
                .as_ref()
                .is_some_and(|k| k.len() == 43)
            && s.flow.as_deref() == Some("xtls-rprx-vision")
        {
            alt.id.push_str("_xr");
        } else {
            continue;
        }
        variants.push(alt);
    }
    variants
}
pub fn base_id(id: &str) -> &str {
    id.strip_suffix("_xr")
        .or_else(|| id.strip_suffix("_http1"))
        .unwrap_or(id)
}
pub fn label(s: &ServerProfile) -> String {
    if s.id.ends_with("_xr") {
        "REALITY · Xray".into()
    } else if s.id.ends_with("_http1") {
        if s.host.parse::<std::net::IpAddr>().is_ok() {
            "XHTTP · HTTP/1.1 · IP".into()
        } else {
            "XHTTP · HTTP/1.1".into()
        }
    } else if s.transport.network == "xhttp" {
        format!(
            "XHTTP · {}",
            s.tls.alpn.first().map(String::as_str).unwrap_or("auto")
        )
    } else if s.tls.security == "reality" {
        "REALITY · sing-box".into()
    } else {
        format!("{} · sing-box", s.protocol.label())
    }
}

pub fn outbound(s: &ServerProfile) -> Result<Value, String> {
    if s.id.ends_with("_xr") && s.protocol == Protocol::Vless && s.tls.security == "reality" {
        return Ok(json!({
            "tag":node_tag(&s.id),"protocol":"vless",
            "settings":{"address":s.host,"port":s.port,"id":s.credential,"encryption":"none","flow":s.flow},
            "streamSettings":{"network":"raw","security":"reality","realitySettings":{
                "serverName":s.tls.server_name.as_ref().unwrap_or(&s.host),
                "fingerprint":s.tls.fingerprint.as_deref().unwrap_or("chrome"),
                "password":s.tls.reality_public_key.as_ref().ok_or("Missing REALITY public key")?,
                "shortId":s.tls.reality_short_id.as_deref().unwrap_or("")
            }}
        }));
    }
    if s.protocol != Protocol::Vless || s.tls.security != "tls" {
        return Err("XHTTP поддерживает VLESS + TLS".into());
    }
    let name = s.tls.server_name.as_ref().unwrap_or(&s.host);
    let mut tls =
        json!({"serverName":name,"fingerprint":s.tls.fingerprint.as_deref().unwrap_or("chrome")});
    if s.id.ends_with("_http1") {
        tls = json!({"serverName":name});
    }
    if !s.tls.alpn.is_empty() {
        tls["alpn"] = json!(s.tls.alpn);
    }
    Ok(json!({
        "tag":node_tag(&s.id),"protocol":"vless",
        "settings":{"address":s.host,"port":s.port,"id":s.credential,"encryption":"none"},
        "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":tls,
            "xhttpSettings":{"mode":s.transport.mode.as_deref().unwrap_or("auto"),
            "host":s.transport.host.as_ref().unwrap_or(name),"path":s.transport.path.as_deref().unwrap_or("/")}}
    }))
}

// Each listener accepts only its own ephemeral credentials from sing-box.
pub fn prepare(cfg: &mut Value, servers: &[ServerProfile]) -> Result<Option<Bridge>, String> {
    let exe = bundled_core("xray.exe");
    let mut listeners = Vec::new();
    let mut ins = Vec::new();
    let mut outs = Vec::new();
    let mut rules = Vec::new();
    for ob in cfg["outbounds"].as_array_mut().ok_or("Missing outbounds")? {
        if ob["type"] != "xray-bridge" {
            continue;
        }
        let s = servers
            .iter()
            .find(|s| ob["tag"] == node_tag(&s.id))
            .ok_or("Unknown XHTTP profile")?;
        let tag = node_tag(&s.id);
        let sock = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
        let port = sock.local_addr().map_err(|e| e.to_string())?.port();
        listeners.push(sock);
        let mut secret = [0u8; 24];
        getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
        let pass = hex::encode(secret);
        let input = format!("in_{port}");
        ins.push(json!({"listen":"127.0.0.1","port":port,"protocol":"socks","tag":input,
            "settings":{"auth":"password","accounts":[{"user":"local","pass":pass}],"udp":true,"ip":"127.0.0.1"}}));
        let mut outbound = outbound(s)?;
        if s.personal_warp() {
            outbound["streamSettings"]["sockopt"] = json!({"domainStrategy":"ForceIPv4"});
        }
        outs.push(outbound);
        rules.push(json!({"type":"field","inboundTag":[input],"outboundTag":tag}));
        *ob = json!({"type":"socks","tag":tag,"server":"127.0.0.1","server_port":port,"version":"5","username":"local","password":pass});
    }
    if ins.is_empty() {
        return Ok(None);
    }
    if cfg["inbounds"]
        .as_array()
        .is_some_and(|v| v.iter().any(|i| i["type"] == "tun"))
    {
        cfg["route"]["rules"]
            .as_array_mut()
            .ok_or("Missing route rules")?
            .insert(
                0,
                json!({"process_path":[exe],"action":"route","outbound":"direct"}),
            );
    }
    let config = json!({"log":{"loglevel":"none"},"inbounds":ins,"outbounds":outs,"routing":{"rules":rules}});
    drop(listeners);
    let mut bridge = Bridge(
        Command::new(exe)
            .args(["run", "-c", "stdin:"])
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Xray: {e}"))?,
    );
    crate::care::track(&bridge.0);
    serde_json::to_writer(bridge.0.stdin.take().ok_or("Xray stdin")?, &config)
        .map_err(|e| e.to_string())?;
    let port = ins[0]["port"].as_u64().unwrap() as u16;
    for _ in 0..60 {
        if bridge.0.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Err("Xray не принял конфигурацию".into());
        }
        if TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(30))
            .is_ok()
        {
            return Ok(Some(bridge));
        }
        std::thread::sleep(Duration::from_millis(35));
    }
    Err("Xray не запустился вовремя".into())
}
