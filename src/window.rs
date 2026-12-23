use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use raw_window_handle::HasWindowHandle;
use raw_window_handle::RawWindowHandle;
use tao::{
    dpi::{LogicalSize, PhysicalPosition},
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::run_return::EventLoopExtRunReturn,
    window::{ResizeDirection, Window, WindowBuilder},
};
use tokio::runtime::Handle;
use wry::{DragDropEvent, WebContext, WebViewBuilder};

use crate::{
    config::{AppConfig, webview_data_dir},
    icon,
    models::VpnStatus,
    tray::{SystemTray, fmt_speed_short},
    vpn_engine::VpnEngine,
};

#[derive(Debug, Clone)]
pub enum UserEvent {
    DragWindow,
    Minimize,
    ToggleMaximize,
    Close,
    QuitApp,
    ShowWindow,
    SyncTrayTooltip,
    Resize(ResizeDirection),
    ApplyThemeAndGlass,
    ToggleVpn,
    ConnectFastest,
    ToggleVpnMode,
    SetMode(bool),
    InstallUpdate,
    Zapret(bool),
    SetDropOverlay(bool),
}

pub fn run_app(
    port: u16,
    config: Arc<RwLock<AppConfig>>,
    engine: VpnEngine,
    runtime: Handle,
    connect_on_start: bool,
) -> anyhow::Result<Option<PathBuf>> {
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let cfg_init = config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let main_window = WindowBuilder::new()
        .with_title("RKN, Nice Try VPN")
        .with_inner_size(LogicalSize::new(1240.0, 780.0))
        .with_min_inner_size(LogicalSize::new(780.0, 520.0))
        .with_decorations(false)
        .with_transparent(true)
        .with_visible(true)
        .build(&event_loop)?;

    clamp_and_center_main_window(&main_window);
    apply_main_window_effects(&main_window, &cfg_init);

    let url = format!("http://127.0.0.1:{port}/");
    let mut web_ctx = WebContext::new(Some(webview_data_dir()));

    let ipc_proxy = proxy.clone();
    let dnd_proxy = proxy.clone();
    let dnd_engine = engine.clone();

    let main_webview = WebViewBuilder::new_with_web_context(&mut web_ctx)
        .with_url(&url)
        .with_transparent(true)
        .with_ipc_handler(move |msg| {
            let body = msg.body();
            match body.as_str() {
                "drag" => {
                    let _ = ipc_proxy.send_event(UserEvent::DragWindow);
                }
                "minimize" => {
                    let _ = ipc_proxy.send_event(UserEvent::Minimize);
                }
                "toggle_maximize" => {
                    let _ = ipc_proxy.send_event(UserEvent::ToggleMaximize);
                }
                "close" => {
                    let _ = ipc_proxy.send_event(UserEvent::Close);
                }
                "quit" => {
                    let _ = ipc_proxy.send_event(UserEvent::QuitApp);
                }
                "apply_visuals" => {
                    let _ = ipc_proxy.send_event(UserEvent::ApplyThemeAndGlass);
                }
                "zapret_on" | "zapret_off" => {
                    let _ = ipc_proxy.send_event(UserEvent::Zapret(body == "zapret_on"));
                }
                "install_update" => {
                    let _ = ipc_proxy.send_event(UserEvent::InstallUpdate);
                }
                "mode_tun" | "mode_proxy" => {
                    let _ = ipc_proxy.send_event(UserEvent::SetMode(body == "mode_tun"));
                }
                _ => {
                    if let Some(dir_name) = body.strip_prefix("resize:")
                        && let Some(dir) = parse_resize_direction(dir_name)
                    {
                        let _ = ipc_proxy.send_event(UserEvent::Resize(dir));
                    }
                }
            }
        })
        .with_drag_drop_handler(move |event| {
            match event {
                DragDropEvent::Enter { .. } => {
                    let _ = dnd_proxy.send_event(UserEvent::SetDropOverlay(true));
                }
                DragDropEvent::Leave => {
                    let _ = dnd_proxy.send_event(UserEvent::SetDropOverlay(false));
                }
                DragDropEvent::Drop { paths, .. } => {
                    let _ = dnd_proxy.send_event(UserEvent::SetDropOverlay(false));
                    for path in paths {
                        let ext = path
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(str::to_ascii_lowercase)
                            .unwrap_or_default();
                        if ext == "conf" {
                            match dnd_engine.import_wireguard_file(path.clone()) {
                                Ok(n) => dnd_engine
                                    .push_toast(format!("Импортировано WireGuard: {n}"), false),
                                Err(err) => dnd_engine.push_toast(err, true),
                            }
                        } else if matches!(ext.as_str(), "txt" | "sub" | "json") {
                            if let Ok(text) = std::fs::read_to_string(&path) {
                                let n = dnd_engine.import_text(&text, None);
                                if n > 0 {
                                    dnd_engine
                                        .push_toast(format!("Импортировано серверов: {n}"), false);
                                } else {
                                    dnd_engine.push_toast(
                                        "Не найдено поддерживаемых VPN-ссылок в файле",
                                        true,
                                    );
                                }
                            }
                        } else {
                            dnd_engine.push_toast(
                                "Перетащите файл .conf, .txt или изображение QR в окно импорта",
                                true,
                            );
                        }
                    }
                }
                _ => {}
            }
            false
        })
        .build(&main_window)?;

    let tooltip_proxy = proxy.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(1500));
            if tooltip_proxy
                .send_event(UserEvent::SyncTrayTooltip)
                .is_err()
            {
                break;
            }
        }
    });

    if connect_on_start {
        let eng = engine.clone();
        runtime.spawn(async move {
            let _ = eng.connect(None).await;
        });
    }

    let update_proxy = proxy.clone();
    let mut tray = Some(SystemTray::new(proxy, Arc::clone(&config), engine.clone()));
    let main_id = main_window.id();
    let mut drop_overlay_shown = false;
    let mut was_maximized = main_window.is_maximized();
    let mut tray_hint_shown = false;

    event_loop.run_return(|event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } if window_id == main_id => {
                handle_main_close(
                    &main_window,
                    &config,
                    &mut tray,
                    &mut tray_hint_shown,
                    control_flow,
                );
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Resized(_),
                ..
            } if window_id == main_id => {
                suppress_native_caption_buttons(&main_window);
                let is_max = main_window.is_maximized();
                if is_max != was_maximized {
                    was_maximized = is_max;
                    set_window_corner_preference(&main_window, is_max);
                    let js = if is_max {
                        "window.__setMaximized && window.__setMaximized(true);"
                    } else {
                        "window.__setMaximized && window.__setMaximized(false);"
                    };
                    let _ = main_webview.evaluate_script(js);
                }
            }
            Event::UserEvent(user_ev) => match user_ev {
                UserEvent::DragWindow => {
                    let _ = main_window.drag_window();
                }
                UserEvent::Minimize => {
                    main_window.set_minimized(true);
                }
                UserEvent::ToggleMaximize => {
                    main_window.set_maximized(!main_window.is_maximized());
                }
                UserEvent::Close => {
                    handle_main_close(
                        &main_window,
                        &config,
                        &mut tray,
                        &mut tray_hint_shown,
                        control_flow,
                    );
                }
                UserEvent::QuitApp => {
                    engine.shutdown();
                    tray.take();
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::ShowWindow => {
                    main_window.set_visible(true);
                    main_window.set_minimized(false);
                    main_window.set_focus();
                    suppress_native_caption_buttons(&main_window);
                }
                UserEvent::SyncTrayTooltip => {
                    if let Some(t) = tray.as_ref() {
                        let lang = config
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .language
                            .clone();
                        let snap = engine.snapshot(None);
                        let is_conn = snap.vpn_status == VpnStatus::Connected;
                        let srv = snap
                            .active_server
                            .as_ref()
                            .map(|s| s.name.as_str())
                            .unwrap_or("—");
                        let down = fmt_speed_short(snap.download_bps, &lang);
                        let up = fmt_speed_short(snap.upload_bps, &lang);
                        let tip = match (lang.as_str(), is_conn) {
                            ("ru", true) => format!("RKN, Nice Try VPN — {srv}\n↓ {down} · ↑ {up}"),
                            ("ru", false) => "RKN, Nice Try VPN — Отключено".to_string(),
                            ("fr", true) => format!("RKN, Nice Try VPN — {srv}\n↓ {down} · ↑ {up}"),
                            ("fr", false) => "RKN, Nice Try VPN — Déconnecté".to_string(),
                            (_, true) => format!("RKN, Nice Try VPN — {srv}\n↓ {down} · ↑ {up}"),
                            (_, false) => "RKN, Nice Try VPN — Disconnected".to_string(),
                        };
                        t.update_tooltip(&tip);
                    }
                }
                UserEvent::Resize(dir) => {
                    if !main_window.is_maximized() {
                        let _ = main_window.drag_resize_window(dir);
                    }
                }
                UserEvent::ApplyThemeAndGlass => {
                    let cfg = config.read().unwrap_or_else(|e| e.into_inner()).clone();
                    apply_main_window_effects(&main_window, &cfg);
                    if let Some(t) = tray.as_mut() {
                        t.update_theme_icon(&cfg.theme);
                    }
                }
                UserEvent::ToggleVpn => {
                    let snap = engine.snapshot(None);
                    if matches!(
                        snap.vpn_status,
                        VpnStatus::Connected | VpnStatus::Connecting
                    ) {
                        engine.disconnect();
                    } else {
                        let eng = engine.clone();
                        runtime.spawn(async move {
                            let _ = eng.connect(None).await;
                        });
                    }
                }
                UserEvent::ConnectFastest => {
                    let eng = engine.clone();
                    runtime.spawn(async move {
                        let _ = eng.connect_fastest().await;
                    });
                }
                UserEvent::Zapret(on) => {
                    if on {
                        crate::zapret::start(engine.clone(), &runtime);
                    } else {
                        crate::zapret::stop();
                    }
                }
                UserEvent::ToggleVpnMode | UserEvent::SetMode(_) if crate::zapret::busy() => {
                    engine.push_toast("Сначала выключите Zapret", true);
                }
                UserEvent::ToggleVpnMode | UserEvent::SetMode(_) => {
                    let cfg = config.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let tun = match user_ev {
                        UserEvent::SetMode(value) => value,
                        _ => cfg.vpn_mode != "tun",
                    };
                    let status = engine.snapshot(None).vpn_status;
                    if status == VpnStatus::Connecting {
                        engine.push_toast("Дождитесь подключения или отключите VPN", true);
                    } else {
                        match crate::mode::request(tun, status == VpnStatus::Connected, &cfg) {
                            Ok(true) => {
                                engine.shutdown();
                                tray.take();
                                *control_flow = ControlFlow::Exit;
                            }
                            Ok(false) => {}
                            Err(e) => engine.push_toast(e.to_string(), true),
                        }
                    }
                }
                UserEvent::InstallUpdate if crate::zapret::busy() => {
                    engine.push_toast("Перед обновлением выключите Zapret", true);
                }
                UserEvent::InstallUpdate => {
                    let eng = engine.clone();
                    let events = update_proxy.clone();
                    runtime.spawn(async move {
                        match crate::updater::install(&eng).await {
                            Ok(true) => {
                                let _ = events.send_event(UserEvent::QuitApp);
                            }
                            Ok(false) => {}
                            Err(e) => eng.push_toast(e.to_string(), true),
                        }
                    });
                }
                UserEvent::SetDropOverlay(visible) => {
                    if visible != drop_overlay_shown {
                        drop_overlay_shown = visible;
                        let js = if visible {
                            "window.__setDropOverlay && window.__setDropOverlay(true);"
                        } else {
                            "window.__setDropOverlay && window.__setDropOverlay(false);"
                        };
                        let _ = main_webview.evaluate_script(js);
                    }
                }
            },
            _ => {}
        }
    });

    Ok(None)
}

fn handle_main_close(
    main_window: &Window,
    config: &Arc<RwLock<AppConfig>>,
    tray: &mut Option<SystemTray>,
    tray_hint_shown: &mut bool,
    control_flow: &mut ControlFlow,
) {
    let (close_to_tray, lang) = {
        let guard = config.read().unwrap_or_else(|e| e.into_inner());
        (guard.close_to_tray, guard.language.clone())
    };
    if close_to_tray {
        main_window.set_visible(false);
        if !*tray_hint_shown {
            *tray_hint_shown = true;
            if let Some(t) = tray.as_ref() {
                let (title, body) = match lang.as_str() {
                    "ru" => (
                        "RKN, Nice Try VPN работает в фоне",
                        "Туннель активен. Нажмите на щит в трее, чтобы открыть окно.",
                    ),
                    "fr" => (
                        "RKN, Nice Try VPN fonctionne en arrière-plan",
                        "Le tunnel reste actif. Cliquez sur l'icône pour rouvrir.",
                    ),
                    _ => (
                        "RKN, Nice Try VPN is running in background",
                        "Tunnel continues in tray. Click the shield icon to restore.",
                    ),
                };
                t.show_balloon(title, body);
            }
        }
    } else {
        tray.take();
        *control_flow = ControlFlow::Exit;
    }
}

fn parse_resize_direction(s: &str) -> Option<ResizeDirection> {
    match s {
        "North" => Some(ResizeDirection::North),
        "South" => Some(ResizeDirection::South),
        "East" => Some(ResizeDirection::East),
        "West" => Some(ResizeDirection::West),
        "NorthEast" => Some(ResizeDirection::NorthEast),
        "NorthWest" => Some(ResizeDirection::NorthWest),
        "SouthEast" => Some(ResizeDirection::SouthEast),
        "SouthWest" => Some(ResizeDirection::SouthWest),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn win32_hwnd(window: &Window) -> Option<windows_sys::Win32::Foundation::HWND> {
    let handle = window.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => {
            Some(win32.hwnd.get() as windows_sys::Win32::Foundation::HWND)
        }
        _ => None,
    }
}

fn suppress_native_caption_buttons(window: &Window) {
    #[cfg(target_os = "windows")]
    if let Some(hwnd) = win32_hwnd(window) {
        use windows_sys::Win32::UI::{
            Controls::{
                SetWindowThemeAttribute, WTA_NONCLIENT, WTA_OPTIONS, WTNCA_NODRAWCAPTION,
                WTNCA_NODRAWICON, WTNCA_NOMIRRORHELP, WTNCA_NOSYSMENU,
            },
            WindowsAndMessaging::{
                GWL_STYLE, GetWindowLongW, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
                SWP_NOSIZE, SWP_NOZORDER, SetWindowLongW, SetWindowPos, WS_SYSMENU,
            },
        };

        let mask = WTNCA_NODRAWCAPTION | WTNCA_NODRAWICON | WTNCA_NOSYSMENU | WTNCA_NOMIRRORHELP;
        let opts = WTA_OPTIONS {
            dwFlags: mask,
            dwMask: mask,
        };
        // SAFETY: Valid top-level Win32 window and stack `WTA_OPTIONS`.
        unsafe {
            let _ = SetWindowThemeAttribute(
                hwnd,
                WTA_NONCLIENT,
                (&raw const opts).cast(),
                std::mem::size_of::<WTA_OPTIONS>() as u32,
            );
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            if (style & WS_SYSMENU) != 0 {
                SetWindowLongW(hwnd, GWL_STYLE, (style & !WS_SYSMENU) as i32);
                let _ = SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = window;
}

#[cfg(target_os = "windows")]
fn set_dwm_attr(hwnd: windows_sys::Win32::Foundation::HWND, attr: u32, value: i32) {
    unsafe {
        let _ = windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute(
            hwnd,
            attr,
            (&raw const value).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

fn set_window_corner_preference(window: &Window, maximized: bool) {
    #[cfg(target_os = "windows")]
    if let Some(hwnd) = win32_hwnd(window) {
        const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
        const DWMWCP_DONOTROUND: i32 = 1;
        const DWMWCP_ROUND: i32 = 2;
        set_dwm_attr(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            if maximized {
                DWMWCP_DONOTROUND
            } else {
                DWMWCP_ROUND
            },
        );
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (window, maximized);
}

fn clamp_and_center_main_window(window: &Window) {
    let Some(monitor) = window
        .current_monitor()
        .or_else(|| window.primary_monitor())
    else {
        return;
    };
    let scale = monitor.scale_factor().max(1.0);
    let m_logical = monitor.size().to_logical::<f64>(scale);
    let target_w = (m_logical.width * 0.90).clamp(780.0, 1240.0);
    let target_h = (m_logical.height * 0.88).clamp(520.0, 780.0);
    if target_w < 1240.0 || target_h < 780.0 {
        window.set_inner_size(LogicalSize::new(target_w, target_h));
    }
    let m_pos = monitor.position();
    let m_size = monitor.size();
    let w_size = window.outer_size();
    let x = m_pos.x + (m_size.width as i32 - w_size.width as i32) / 2;
    let y = m_pos.y + (m_size.height as i32 - w_size.height as i32) / 2;
    window.set_outer_position(PhysicalPosition::new(x.max(0), y.max(0)));
}

#[cfg(target_os = "windows")]
fn apply_glass_or_fallback(window: &Window, config: &AppConfig, is_dark: bool) {
    if window_vibrancy::apply_mica(window, Some(is_dark)).is_ok() {
        if let Some(hwnd) = win32_hwnd(window) {
            const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
            const DWMSBT_TRANSIENTWINDOW: i32 = 3;
            set_dwm_attr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_TRANSIENTWINDOW);
        }
        return;
    }
    let (r, g, b, _) = config.theme_solid_bg();
    if window_vibrancy::apply_acrylic(window, Some((r, g, b, 224))).is_ok() {
        return;
    }
    window.set_background_color(Some(config.theme_solid_bg()));
}

pub fn apply_main_window_effects(window: &Window, config: &AppConfig) {
    suppress_native_caption_buttons(window);
    window.set_background_color(Some(if config.glass_effect {
        (0, 0, 0, 0)
    } else {
        config.theme_solid_bg()
    }));
    window.set_window_icon(icon::build_tao_icon(&config.theme).ok());

    #[cfg(target_os = "windows")]
    {
        const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
        const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
        const DWMSBT_NONE: i32 = 1;

        let is_dark = config.is_dark_theme();
        set_window_corner_preference(window, window.is_maximized());

        if let Some(hwnd) = win32_hwnd(window) {
            set_dwm_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, i32::from(is_dark));

            let margins = if config.glass_effect {
                windows_sys::Win32::UI::Controls::MARGINS {
                    cxLeftWidth: -1,
                    cxRightWidth: -1,
                    cyTopHeight: -1,
                    cyBottomHeight: -1,
                }
            } else {
                windows_sys::Win32::UI::Controls::MARGINS {
                    cxLeftWidth: 0,
                    cxRightWidth: 0,
                    cyTopHeight: 0,
                    cyBottomHeight: 0,
                }
            };
            unsafe {
                let _ =
                    windows_sys::Win32::Graphics::Dwm::DwmExtendFrameIntoClientArea(hwnd, &margins);
            }
        }

        if config.glass_effect {
            apply_glass_or_fallback(window, config, is_dark);
        } else {
            if let Some(hwnd) = win32_hwnd(window) {
                set_dwm_attr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_NONE);
            }
            let _ = window_vibrancy::clear_mica(window);
            let _ = window_vibrancy::clear_acrylic(window);
        }
    }
}
