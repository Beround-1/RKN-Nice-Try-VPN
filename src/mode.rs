use crate::{
    config::{AppConfig, app_data_dir},
    vpn_engine::is_running_as_admin,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    time::Duration,
};
use windows::{
    Win32::{
        System::{
            Com::{CLSCTX_LOCAL_SERVER, CoCreateInstance, IServiceProvider},
            Variant::VARIANT,
        },
        UI::Shell::{
            IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellWindows,
            SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellWindows,
        },
    },
    core::{BSTR, Interface},
};

// Keep the replacement process from starting a second proxy or opening the
// same WebView profile until the previous process finishes cleanup.
pub fn acquire() -> Result<File> {
    std::fs::create_dir_all(app_data_dir())?;
    let file = app_data_dir().join("client.lock");
    let retries = if requested().is_some() { 150 } else { 1 };
    for _ in 0..retries {
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&file)
        {
            Ok(f) => return Ok(f),
            Err(e) if e.raw_os_error() == Some(32) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("Клиент уже запущен. Откройте его через значок в трее.")
}

fn requested() -> Option<bool> {
    match std::env::args().nth(1).as_deref() {
        Some("--tun") => Some(true),
        Some("--user-proxy") => Some(false),
        _ => None,
    }
}

pub fn startup(cfg: &mut AppConfig) -> Result<bool> {
    let Some(tun) = requested() else {
        return Ok(cfg.auto_connect);
    };
    ensure!(
        tun == is_running_as_admin(),
        "Не удалось сменить права. Проверьте параметр «Запускать от имени администратора» в свойствах ярлыка и приложения."
    );
    cfg.vpn_mode = if tun { "tun" } else { "system_proxy" }.into();
    if !tun {
        cfg.autostart_elevated = false;
    }
    cfg.save()?;
    Ok(std::env::args().nth(2).as_deref() == Some("--resume"))
}

fn arguments(tun: bool, resume: bool) -> String {
    format!(
        "{}{}",
        if tun { "--tun" } else { "--user-proxy" },
        if resume { " --resume" } else { "" }
    )
}

// Executed on the WebView UI thread, which has an initialized COM apartment.
// Ask the desktop shell to launch as the interactive user, even if a different
// administrator supplied credentials for UAC. Only launch our own executable.
fn launch_standard(exe: &str, args: &str) -> Result<()> {
    unsafe {
        let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
        let mut hwnd = 0;
        let empty = VARIANT::default();
        let desktop = windows.FindWindowSW(
            &VARIANT::from(0i32),
            &empty,
            SWC_DESKTOP,
            &mut hwnd,
            SWFO_NEEDDISPATCH,
        )?;
        let services: IServiceProvider = desktop.cast()?;
        let browser: IShellBrowser = services.QueryService(&SID_STopLevelBrowser)?;
        let view = browser.QueryActiveShellView()?;
        let dispatch: windows::Win32::System::Com::IDispatch =
            view.GetItemObject(SVGIO_BACKGROUND)?;
        let folder: IShellFolderViewDual = dispatch.cast()?;
        let shell: IShellDispatch2 = folder.Application()?.cast()?;
        shell.ShellExecute(
            &BSTR::from(exe),
            &VARIANT::from(args),
            &empty,
            &VARIANT::from("open"),
            &VARIANT::from(1i32),
        )?;
    }
    Ok(())
}

pub fn request(tun: bool, resume: bool, config: &AppConfig) -> Result<bool> {
    let admin = is_running_as_admin();
    if tun == (config.vpn_mode == "tun") && tun == admin {
        return Ok(false);
    }
    let mut description=if tun{
        "Выбрать TUN для всего компьютера? Потребуются права администратора. Правила исключений сохранятся."
    }else{
        "Перейти на системный прокси без прав администратора? Через VPN будут работать приложения, которые используют прокси Windows."
    }.to_string();
    if !tun && config.autostart_elevated && config.autostart_windows {
        description.push_str("\nАвтозапуск будет переведён в обычный режим.");
    }
    description.push_str(if resume{"\nКлиент перезапустится и подключится заново. Во время перезапуска трафик может идти напрямую."}else{"\nКлиент перезапустится. VPN останется отключённым."});
    if rfd::MessageDialog::new()
        .set_title("Сменить режим VPN?")
        .set_description(&description)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        != rfd::MessageDialogResult::Yes
    {
        return Ok(false);
    }
    let exe = std::env::current_exe()?;
    let path = exe.to_str().context("Не удалось получить путь клиента")?;
    let args = arguments(tun, resume);
    if tun && !admin {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
        // SAFETY: valid UTF-16 strings remain alive until ShellExecuteW returns.
        let rc = unsafe {
            windows_sys::Win32::UI::Shell::ShellExecuteW(
                std::ptr::null_mut(),
                wide("runas").as_ptr(),
                wide(path).as_ptr(),
                wide(&args).as_ptr(),
                std::ptr::null(),
                1,
            )
        } as isize;
        ensure!(
            rc > 32,
            "Запуск TUN отменён или недоступен. Режим не изменён."
        );
    } else if !tun && admin {
        launch_standard(path,&args).context("Не удалось открыть клиент через Проводник. Закройте клиент и запустите без прав администратора.")?;
        if config.autostart_windows && config.autostart_elevated {
            crate::vpn_engine::apply_windows_autostart(true, false).map_err(anyhow::Error::msg)?;
        }
    } else {
        std::process::Command::new(exe)
            .args(args.split_whitespace())
            .spawn()?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    #[test]
    fn fixed_mode_args() {
        assert_eq!(super::arguments(true, true), "--tun --resume");
        assert_eq!(super::arguments(false, false), "--user-proxy");
        assert_eq!(super::arguments(false, true), "--user-proxy --resume");
    }
}
