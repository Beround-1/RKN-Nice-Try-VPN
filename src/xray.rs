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

pub fn outbound(s: &ServerProfile) -> Result<Value, String> {
    if s.protocol != Protocol::Vless || s.tls.security != "tls" {
        return Err("XHTTP поддерживает VLESS + TLS".into());
    }
    let name = s.tls.server_name.as_ref().unwrap_or(&s.host);
    let mut tls =
        json!({"serverName":name,"fingerprint":s.tls.fingerprint.as_deref().unwrap_or("chrome")});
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
        if ob["type"] != "xray-xhttp" {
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
        outs.push(outbound(s)?);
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
