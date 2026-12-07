#[cfg(target_os = "windows")]
mod imp {
    use std::ptr::{null, null_mut};
    use std::sync::{Arc, RwLock};

    use tao::event_loop::EventLoopProxy;
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Shell::{
                NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
                NIM_MODIFY, NOTIFYICONDATAW, NOTIFYICONDATAW_0, Shell_NotifyIconW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
                DestroyMenu, DestroyWindow, GWLP_USERDATA, GetCursorPos, HICON, HMENU, HWND_MESSAGE,
                MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, PostMessageW, RegisterClassW,
                SetForegroundWindow, TPM_NONOTIFY, TPM_RETURNCMD, TrackPopupMenu, WM_CONTEXTMENU,
                WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_USER, WNDCLASSW,
            },
        },
    };

    use crate::{
        config::AppConfig,
        icon,
        models::VpnStatus,
        vpn_engine::VpnEngine,
        window::UserEvent,
    };

    const TRAY_ICON_ID: u32 = 1;
    const TRAY_CALLBACK_MSG: u32 = WM_USER + 1;
    const CMD_SHOW: u32 = 1001;
    const CMD_TOGGLE_VPN: u32 = 1002;
    const CMD_FASTEST: u32 = 1003;
    const CMD_SWITCH_MODE: u32 = 1004;
    const CMD_QUIT: u32 = 1005;

    struct TrayState {
        proxy: EventLoopProxy<UserEvent>,
        config: Arc<RwLock<AppConfig>>,
        engine: VpnEngine,
    }

    pub struct SystemTray {
        hwnd: HWND,
        hicon: HICON,
    }

    impl SystemTray {
        pub fn new(
            proxy: EventLoopProxy<UserEvent>,
            config: Arc<RwLock<AppConfig>>,
            engine: VpnEngine,
        ) -> Self {
            let (theme, lang) = {
                let guard = config.read().unwrap_or_else(|e| e.into_inner());
                (guard.theme.clone(), guard.language.clone())
            };

            let class_name = wide("AetherVpnTrayClass");
            // SAFETY: Registers a message-only window class and spawns a message-only HWND for tray callbacks.
            let hwnd = unsafe {
                let hinst = GetModuleHandleW(null());
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(tray_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinst,
                    hIcon: null_mut(),
                    hCursor: null_mut(),
                    hbrBackground: null_mut(),
                    lpszMenuName: null(),
                    lpszClassName: class_name.as_ptr(),
                };
                RegisterClassW(&wc);

                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    null_mut(),
                    hinst,
                    null(),
                );
                if !hwnd.is_null() {
                    let state = Box::new(TrayState {
                        proxy,
                        config,
                        engine,
                    });
                    set_userdata_ptr(hwnd, Box::into_raw(state));
                }
                hwnd
            };

            let hicon = icon::build_win32_hicon(&theme, 32).unwrap_or(null_mut());
            let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_ICON_ID;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = TRAY_CALLBACK_MSG;
            nid.hIcon = hicon;
            let initial_tip = match lang.as_str() {
                "ru" => "RKN, Nice Try VPN — Отключено",
                "fr" => "RKN, Nice Try VPN — Déconnecté",
                _ => "RKN, Nice Try VPN — Disconnected",
            };
            nid.szTip = wide_fixed(initial_tip);

            // SAFETY: Adds tray icon backed by `hwnd`.
            unsafe {
                Shell_NotifyIconW(NIM_ADD, &nid);
            }

            Self { hwnd, hicon }
        }

        pub fn update_tooltip(&self, text: &str) {
            if self.hwnd.is_null() {
                return;
            }
            let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = self.hwnd;
            nid.uID = TRAY_ICON_ID;
            nid.uFlags = NIF_TIP;
            nid.szTip = wide_fixed(text);

            // SAFETY: Updates tooltip on active tray icon.
            unsafe {
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }

        pub fn update_theme_icon(&mut self, theme: &str) {
            if self.hwnd.is_null() {
                return;
            }
            if let Some(new_icon) = icon::build_win32_hicon(theme, 32) {
                let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = self.hwnd;
                nid.uID = TRAY_ICON_ID;
                nid.uFlags = NIF_ICON;
                nid.hIcon = new_icon;

                // SAFETY: Swaps icon handle then destroys previous HICON.
                unsafe {
                    Shell_NotifyIconW(NIM_MODIFY, &nid);
                    if !self.hicon.is_null() {
                        DestroyIcon(self.hicon);
                    }
                }
                self.hicon = new_icon;
            }
        }

        pub fn show_balloon(&self, title: &str, body: &str) {
            if self.hwnd.is_null() {
                return;
            }
            let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = self.hwnd;
            nid.uID = TRAY_ICON_ID;
            nid.uFlags = NIF_INFO;
            nid.Anonymous = NOTIFYICONDATAW_0 { uTimeout: 4000 };
            nid.dwInfoFlags = NIIF_INFO;
            nid.szInfoTitle = wide_fixed(title);
            nid.szInfo = wide_fixed(body);

            // SAFETY: Shows Windows tray notification balloon.
            unsafe {
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }
    }

    impl Drop for SystemTray {
        fn drop(&mut self) {
            // SAFETY: Removes tray icon, reclaims boxed state, destroys HWND and HICON.
            unsafe {
                if !self.hwnd.is_null() {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = self.hwnd;
                    nid.uID = TRAY_ICON_ID;
                    Shell_NotifyIconW(NIM_DELETE, &nid);

                    let ptr = get_userdata_ptr(self.hwnd);
                    if !ptr.is_null() {
                        set_userdata_ptr(self.hwnd, null_mut());
                        drop(Box::from_raw(ptr));
                    }
                    DestroyWindow(self.hwnd);
                    self.hwnd = null_mut();
                }
                if !self.hicon.is_null() {
                    DestroyIcon(self.hicon);
                    self.hicon = null_mut();
                }
            }
        }
    }

    unsafe fn set_userdata_ptr(hwnd: HWND, ptr: *mut TrayState) {
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                ptr as isize,
            );
        }
    }

    unsafe fn get_userdata_ptr(hwnd: HWND) -> *mut TrayState {
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(hwnd, GWLP_USERDATA)
                as *mut TrayState
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == TRAY_CALLBACK_MSG {
            let ev = (lparam as u32) & 0xFFFF;
            // SAFETY: Valid for lifetime of `SystemTray`.
            let state_ptr = unsafe { get_userdata_ptr(hwnd) };
            if !state_ptr.is_null() {
                let state = unsafe { &*state_ptr };
                match ev {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                        let _ = state.proxy.send_event(UserEvent::ShowWindow);
                    }
                    WM_RBUTTONUP | WM_CONTEXTMENU => {
                        show_context_menu(hwnd, state);
                    }
                    _ => {}
                }
            }
            return 0;
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn show_context_menu(hwnd: HWND, state: &TrayState) {
        let (vpn_mode, lang) = {
            let guard = state.config.read().unwrap_or_else(|e| e.into_inner());
            (guard.vpn_mode.clone(), guard.language.clone())
        };
        let snap = state.engine.snapshot(None);
        let is_connected = matches!(
            snap.vpn_status,
            VpnStatus::Connected | VpnStatus::Connecting
        );
        let srv_name = snap
            .active_server
            .as_ref()
            .map(|s| s.name.as_str())
            .unwrap_or("—");
        let down = fmt_speed_short(snap.download_bps, &lang);
        let up = fmt_speed_short(snap.upload_bps, &lang);

        let (lbl_status, lbl_open, lbl_toggle, lbl_fastest, lbl_mode, lbl_quit) =
            match lang.as_str() {
                "ru" => (
                    if is_connected {
                        format!("RKN, Nice Try VPN · {srv_name} · ↓ {down} ↑ {up}")
                    } else {
                        "RKN, Nice Try VPN · Отключено".to_string()
                    },
                    "Открыть RKN, Nice Try VPN",
                    if is_connected {
                        "Отключить VPN"
                    } else {
                        "Подключить VPN"
                    },
                    "Быстрый сервер (авто)",
                    if vpn_mode == "tun" {
                        "Режим: TUN (Весь ПК)"
                    } else {
                        "Режим: Системный прокси"
                    },
                    "Выход из RKN, Nice Try VPN",
                ),
                "fr" => (
                    if is_connected {
                        format!("RKN, Nice Try VPN · {srv_name} · ↓ {down} ↑ {up}")
                    } else {
                        "RKN, Nice Try VPN · Déconnecté".to_string()
                    },
                    "Ouvrir RKN, Nice Try VPN",
                    if is_connected {
                        "Déconnecter"
                    } else {
                        "Connecter"
                    },
                    "Serveur le plus rapide",
                    if vpn_mode == "tun" {
                        "Mode : TUN"
                    } else {
                        "Mode : Proxy système"
                    },
                    "Quitter RKN, Nice Try VPN",
                ),
                _ => (
                    if is_connected {
                        format!("RKN, Nice Try VPN · {srv_name} · ↓ {down} ↑ {up}")
                    } else {
                        "RKN, Nice Try VPN · Disconnected".to_string()
                    },
                    "Open RKN, Nice Try VPN",
                    if is_connected {
                        "Disconnect VPN"
                    } else {
                        "Connect VPN"
                    },
                    "Connect Fastest Server",
                    if vpn_mode == "tun" {
                        "Mode: TUN Interface"
                    } else {
                        "Mode: System Proxy"
                    },
                    "Quit RKN, Nice Try VPN",
                ),
            };

        // SAFETY: Builds popup menu and reads selection.
        unsafe {
            let menu: HMENU = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            append_item(menu, MF_STRING | MF_GRAYED, 0, &lbl_status);
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            append_item(menu, MF_STRING, CMD_SHOW as usize, lbl_open);
            append_item(
                menu,
                MF_STRING | if is_connected { MF_CHECKED } else { 0 },
                CMD_TOGGLE_VPN as usize,
                lbl_toggle,
            );
            append_item(menu, MF_STRING, CMD_FASTEST as usize, lbl_fastest);
            append_item(menu, MF_STRING, CMD_SWITCH_MODE as usize, lbl_mode);
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            append_item(menu, MF_STRING, CMD_QUIT as usize, lbl_quit);

            let mut pt = POINT { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            );
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(menu);

            match cmd as u32 {
                CMD_SHOW => {
                    let _ = state.proxy.send_event(UserEvent::ShowWindow);
                }
                CMD_TOGGLE_VPN => {
                    let _ = state.proxy.send_event(UserEvent::ToggleVpn);
                }
                CMD_FASTEST => {
                    let _ = state.proxy.send_event(UserEvent::ConnectFastest);
                }
                CMD_SWITCH_MODE => {
                    let _ = state.proxy.send_event(UserEvent::ToggleVpnMode);
                }
                CMD_QUIT => {
                    let _ = state.proxy.send_event(UserEvent::QuitApp);
                }
                _ => {}
            }
        }
    }

    pub fn fmt_speed_short(bps: u64, lang: &str) -> String {
        let units = match lang {
            "ru" => ["Б/с", "КБ/с", "МБ/с", "ГБ/с"],
            "fr" => ["o/s", "Ko/s", "Mo/s", "Go/s"],
            _ => ["B/s", "KB/s", "MB/s", "GB/s"],
        };
        if bps == 0 {
            return format!("0 {}", units[0]);
        }
        let mut val = bps as f64;
        let mut i = 0usize;
        while val >= 1024.0 && i + 1 < units.len() {
            val /= 1024.0;
            i += 1;
        }
        if i == 0 {
            format!("{val:.0} {}", units[i])
        } else {
            format!("{val:.1} {}", units[i])
        }
    }

    unsafe fn append_item(menu: HMENU, flags: u32, id: usize, label: &str) {
        let w = wide(label);
        unsafe {
            AppendMenuW(menu, flags, id, w.as_ptr());
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn wide_fixed<const N: usize>(s: &str) -> [u16; N] {
        let mut buf = [0u16; N];
        for (dst, src) in buf.iter_mut().take(N.saturating_sub(1)).zip(s.encode_utf16()) {
            *dst = src;
        }
        buf
    }
}

#[cfg(target_os = "windows")]
pub use imp::{SystemTray, fmt_speed_short};

#[cfg(not(target_os = "windows"))]
pub struct SystemTray;

#[cfg(not(target_os = "windows"))]
impl SystemTray {
    pub fn new(
        _proxy: tao::event_loop::EventLoopProxy<crate::window::UserEvent>,
        _config: std::sync::Arc<std::sync::RwLock<crate::config::AppConfig>>,
        _engine: crate::vpn_engine::VpnEngine,
    ) -> Self {
        Self
    }
    pub fn update_tooltip(&self, _text: &str) {}
    pub fn update_theme_icon(&mut self, _theme: &str) {}
    pub fn show_balloon(&self, _title: &str, _body: &str) {}
}

#[cfg(not(target_os = "windows"))]
pub fn fmt_speed_short(bps: u64, _lang: &str) -> String {
    format!("{bps} B/s")
}
