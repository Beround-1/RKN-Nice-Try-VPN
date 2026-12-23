//! Optional Windows helper. No service, no shell scripts and no user-supplied filter expressions.
use crate::{
    care,
    config::app_data_dir,
    models::{Protocol, VpnStatus},
    vpn_engine::{VpnEngine, is_running_as_admin},
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::Ipv4Addr,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::atomic::{AtomicU8, Ordering::SeqCst},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_TIMEOUT},
    System::Threading::*,
    UI::Shell::*,
};

const REV: &str = "12ca9245f2bac518ad412268e1387698f12e89d5";
const FILES: [(&str, usize, &str); 4] = [
    (
        "winws.exe",
        223232,
        "2da71e80878dc270ac83f5893ecbb841f9752a57f1da8ff9325636b4346bc632",
    ),
    (
        "WinDivert.dll",
        47616,
        "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
    ),
    (
        "WinDivert64.sys",
        94144,
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    ),
    (
        "cygwin1.dll",
        2954293,
        "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    ),
];
static STATE: AtomicU8 = AtomicU8::new(0);
pub fn busy() -> bool {
    STATE.load(SeqCst) != 0
}
pub fn status() -> &'static str {
    match STATE.load(SeqCst) {
        1 => "starting",
        2 => "active",
        3 => "stopping",
        _ => "off",
    }
}
pub fn blocked(mode: &str, public: bool) -> bool {
    busy() && (mode == "tun" || public)
}
pub fn stop() {
    let _ = STATE.try_update(SeqCst, SeqCst, |s| (s != 0).then_some(3));
}
fn cache() -> PathBuf {
    app_data_dir().join(format!("zapret-{REV}"))
}
fn valid(data: &[u8], size: usize, hash: &str) -> bool {
    data.len() == size && hex::encode(Sha256::digest(data)) == hash
}
async fn prepare() -> Result<()> {
    let dir = cache();
    fs::create_dir_all(&dir)?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(40))
        .build()?;
    for (name, size, hash) in FILES {
        if STATE.load(SeqCst) != 1 {
            bail!("Запуск отменён")
        }
        let path = dir.join(name);
        if path.metadata().is_ok_and(|m| m.len() == size as u64)
            && fs::read(&path).is_ok_and(|d| valid(&d, size, hash))
        {
            continue;
        }
        let mut req=http.get(format!("https://raw.githubusercontent.com/bol-van/zapret-win-bundle/{REV}/zapret-winws/{name}")).send().await?.error_for_status()?;
        let mut bytes = Vec::with_capacity(size);
        while let Some(b) = req.chunk().await? {
            ensure!(bytes.len() + b.len() <= size, "Неверный размер компонента");
            bytes.extend_from_slice(&b);
        }
        ensure!(valid(&bytes, size, hash), "Неверная контрольная сумма");
        let tmp = path.with_extension("download");
        fs::write(&tmp, bytes)?;
        fs::rename(tmp, path)?;
    }
    Ok(())
}
fn nonce() -> Result<String> {
    let mut b = [0; 16];
    getrandom::fill(&mut b).map_err(|_| anyhow::anyhow!("Не удалось создать идентификатор"))?;
    Ok(hex::encode(b))
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn owned(h: HANDLE) -> Result<OwnedHandle> {
    if h.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: callers pass newly created kernel handles, transferred exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}
fn event(id: &str, suffix: &str, create: bool) -> Result<OwnedHandle> {
    let name = wide(&format!("Local\\RknZapret-{id}-{suffix}"));
    unsafe {
        owned(if create {
            CreateEventW(null(), 1, 0, name.as_ptr())
        } else {
            OpenEventW(
                EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE,
                0,
                name.as_ptr(),
            )
        })
    }
}
fn signaled(h: &OwnedHandle, ms: u32) -> bool {
    unsafe { WaitForSingleObject(h.as_raw_handle(), ms) != WAIT_TIMEOUT }
}
fn args(ip: Ipv4Addr) -> Vec<String> {
    vec![
        format!(
            "--wf-raw=outbound and !loopback and !impostor and ip and tcp and ip.DstAddr == {ip} and tcp.DstPort == 443"
        ),
        format!("--ipset-ip={ip}"),
        "--filter-tcp=443".into(),
        "--filter-l7=tls".into(),
        "--dpi-desync=multisplit".into(),
        "--dpi-desync-split-pos=1,midsld".into(),
    ]
}
fn launch(ip: Ipv4Addr, exe: PathBuf) -> Result<()> {
    ensure!(crate::free::public_ip(ip), "Нужен внешний IPv4");
    let id = nonce()?;
    let ready = event(&id, "ready", true)?;
    let stop = event(&id, "stop", true)?;
    let args = wide(&format!("--zapret-worker {} {id} {ip}", std::process::id()));
    let file: Vec<_> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let verb = wide("runas");
    let mut info = SHELLEXECUTEINFOW::default();
    info.cbSize = std::mem::size_of_val(&info) as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = args.as_ptr();
    if STATE.load(SeqCst) != 1 {
        return Ok(());
    }
    // SAFETY: all strings remain allocated until ShellExecuteExW returns.
    ensure!(
        unsafe { ShellExecuteExW(&mut info) } != 0,
        "Запуск отменён или Windows не дала права администратора"
    );
    let process = owned(info.hProcess)?;
    let start = Instant::now();
    while !signaled(&process, 100) {
        if STATE.load(SeqCst) == 3
            || (STATE.load(SeqCst) == 1 && start.elapsed() > Duration::from_secs(25))
        {
            unsafe {
                SetEvent(stop.as_raw_handle());
            }
            if signaled(&process, 5000) {
                break;
            }
        } else if signaled(&ready, 0) {
            let _ = STATE.compare_exchange(1, 2, SeqCst, SeqCst);
        }
    }
    ensure!(
        STATE.load(SeqCst) == 3,
        "Zapret остановлен. Проверьте WinDivert, права Windows и другие экземпляры Zapret"
    );
    Ok(())
}
pub fn start(engine: VpnEngine, rt: &tokio::runtime::Handle) {
    if busy() {
        return;
    }
    let snap = engine.snapshot(None);
    if snap.config.vpn_mode == "tun"
        || engine.is_public()
        || snap.vpn_status == VpnStatus::Connecting
    {
        engine.push_toast("Для Zapret выберите личный VPN без TUN", true);
        return;
    }
    let Some(s) = snap.active_server.filter(|s| {
        s.port == 443
            && !crate::free::public(s)
            && matches!(
                s.protocol,
                Protocol::Hysteria2
                    | Protocol::Trojan
                    | Protocol::Vless
                    | Protocol::AnyTls
                    | Protocol::Vmess
            )
    }) else {
        engine.push_toast("Выберите личный профиль на порту 443", true);
        return;
    };
    if rfd::MessageDialog::new().set_title("Включить Zapret?").set_description(
 "Клиент загрузит компоненты winws и WinDivert из официального репозитория, проверит SHA-256 и запросит права Windows. Обработка затронет TCP 443 всех приложений к IPv4 выбранного сервера до выключения или выхода из клиента. UDP остаётся без изменений. Zapret не скрывает IP.").set_buttons(rfd::MessageButtons::YesNo).show()!=rfd::MessageDialogResult::Yes{return;}
    if STATE.compare_exchange(0, 1, SeqCst, SeqCst).is_err() {
        return;
    }
    rt.spawn(async move {
        let r: Result<()> = async {
            let ip = tokio::time::timeout(
                Duration::from_secs(6),
                tokio::net::lookup_host((s.host.as_str(), 443)),
            )
            .await
            .context("Тайм-аут DNS")?
            .context("Не удалось определить адрес")?
            .find_map(|a| match a.ip() {
                std::net::IpAddr::V4(ip) if crate::free::public_ip(ip) => Some(ip),
                _ => None,
            })
            .context("Нет публичного IPv4")?;
            prepare()
                .await
                .context("Не удалось получить или проверить компоненты Zapret")?;
            ensure!(
                !engine.is_public() && engine.snapshot(None).config.vpn_mode != "tun",
                "Сменился режим подключения"
            );
            tokio::task::spawn_blocking(move || launch(ip, std::env::current_exe()?)).await??;
            Ok(())
        }
        .await;
        let prev = STATE.swap(0, SeqCst);
        if prev != 3
            && let Err(e) = r
        {
            engine.push_toast(e.to_string(), true);
        }
    });
}

struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        for (name, _, _) in FILES {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
fn stage() -> Result<Stage> {
    let mut path = [0u16; 260];
    ensure!(
        unsafe {
            SHGetFolderPathW(
                null_mut(),
                CSIDL_PROGRAM_FILES as i32,
                null_mut(),
                0,
                path.as_mut_ptr(),
            )
        } == 0,
        "Program Files"
    );
    let dir = PathBuf::from(String::from_utf16(
        &path[..path.iter().position(|n| *n == 0).context("invalid path")?],
    )?)
    .join(format!("RknZapret-{}", nonce()?));
    // Never execute from the writable download cache. Copy exactly the verified bytes.
    fs::create_dir(&dir)?;
    let stage = Stage(dir);
    for (name, size, hash) in FILES {
        let path = cache().join(name);
        ensure!(fs::metadata(&path)?.len() == size as u64, "size");
        let data = fs::read(path)?;
        ensure!(valid(&data, size, hash), "hash");
        fs::write(stage.0.join(name), data)?;
    }
    Ok(stage)
}
pub fn worker() -> Result<()> {
    ensure!(is_running_as_admin(), "admin");
    let mut a = std::env::args().skip(2);
    let pid = a.next().context("pid")?.parse::<u32>()?;
    let id = a.next().context("id")?;
    let ip = a.next().context("address")?.parse::<Ipv4Addr>()?;
    ensure!(
        a.next().is_none()
            && id.len() == 32
            && id.bytes().all(|b| b.is_ascii_hexdigit())
            && crate::free::public_ip(ip),
        "parameters"
    );
    let parent = owned(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) })?;
    let ready = event(&id, "ready", false)?;
    let stop = event(&id, "stop", false)?;
    let should_stop = || signaled(&parent, 0) || signaled(&stop, 0);
    if should_stop() {
        return Ok(());
    }
    // Never terminate another user's or another application's WinDivert client.
    let mut system = [0u16; 260];
    let n = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            system.as_mut_ptr(),
            system.len() as u32,
        )
    } as usize;
    ensure!(n > 0 && n < system.len(), "system directory");
    let processes =
        Command::new(PathBuf::from(String::from_utf16(&system[..n])?).join("tasklist.exe"))
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(0x08000000)
            .output()?;
    ensure!(
        processes.status.success()
            && !String::from_utf8_lossy(&processes.stdout)
                .lines()
                .any(|line| {
                    let name = line.split(',').next().unwrap_or("").trim_matches('"');
                    name.eq_ignore_ascii_case("winws.exe")
                        || name.eq_ignore_ascii_case("winws2.exe")
                }),
        "another Zapret process"
    );
    let stage = stage()?;
    let mut cmd = Command::new(stage.0.join("winws.exe"));
    cmd.current_dir(&stage.0)
        .args(args(ip))
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    let result = (|| -> Result<()> {
        ensure!(care::track_checked(&child), "job");
        let started = Instant::now();
        while !should_stop() {
            ensure!(child.try_wait()?.is_none(), "winws");
            if started.elapsed() >= Duration::from_secs(2) {
                unsafe {
                    SetEvent(ready.as_raw_handle());
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        while !should_stop() {
            ensure!(child.try_wait()?.is_none(), "winws");
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_filter() {
        let cmd = args(Ipv4Addr::new(1, 1, 1, 1));
        assert!(cmd[0].contains("ip.DstAddr == 1.1.1.1 and tcp.DstPort == 443"));
        assert!(cmd[0].contains("!loopback") && !cmd.join(" ").contains("udp"));
        assert!(FILES.iter().all(|(_, _, h)| h.len() == 64));
        assert!(!valid(b"x", 1, FILES[0].2));
    }
    #[tokio::test]
    #[ignore = "Explicit UAC approval and private profile input required"]
    async fn live_zapret() {
        assert!(std::env::var_os("VPN_TEST_DATA").is_none());
        let ip = std::env::var("RKN_LIVE_ADDRESS").unwrap().parse().unwrap();
        STATE.store(1, SeqCst);
        assert!(
            blocked("tun", false)
                && blocked("system_proxy", true)
                && !blocked("system_proxy", false)
        );
        prepare().await.unwrap();
        let exe = std::env::current_dir()
            .unwrap()
            .join("target/release/aether-vpn.exe");
        let runner = std::thread::spawn(move || launch(ip, exe));
        for _ in 0..1200 {
            if runner.is_finished() || STATE.load(SeqCst) == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let ready = status() == "active";
        if ready {
            println!("ZAPRET_READY");
            let until = Instant::now() + Duration::from_secs(155);
            while Instant::now() < until
                && !runner.is_finished()
                && !std::path::Path::new("target/stop-zapret-test").exists()
            {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        stop();
        runner.join().unwrap().unwrap();
        STATE.store(0, SeqCst);
        assert!(ready);
        println!("ZAPRET_STOPPED");
    }
}
