use crate::manager::{ConnectionState, ManagerCmd};
use crate::AppState;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Wry};

const TRAY_ONLINE: &[u8] = include_bytes!("../icons/tray-online.png");
const TRAY_BUSY: &[u8] = include_bytes!("../icons/tray-busy.png");
const TRAY_ERROR: &[u8] = include_bytes!("../icons/tray-error.png");
const TRAY_IDLE: &[u8] = include_bytes!("../icons/tray-idle.png");

pub struct TrayState {
    logout_item: MenuItem<Wry>,
}

fn tray_image_for_state(state: &ConnectionState) -> Option<Image<'static>> {
    let bytes = match state {
        ConnectionState::Online => TRAY_ONLINE,
        ConnectionState::Authenticating
        | ConnectionState::Probing
        | ConnectionState::Reconnecting => TRAY_BUSY,
        ConnectionState::PortConflict => TRAY_ERROR,
        ConnectionState::Disconnected => TRAY_IDLE,
    };
    Image::from_bytes(bytes).ok()
}

pub fn update_tray_state(
    app: &AppHandle,
    state: &ConnectionState,
    status_text: &str,
    active_mode: Option<&str>,
    reconnect_count: u32,
) {
    if let Some(tray) = app.tray_by_id("main-tray") {
        if let Some(img) = tray_image_for_state(state) {
            let _ = tray.set_icon(Some(img));
        }
        let tip = if reconnect_count > 0 {
            format!("Dr.Lite · {status_text}（已重连 {reconnect_count} 次）")
        } else {
            format!("Dr.Lite · {status_text}")
        };
        let _ = tray.set_tooltip(Some(tip));
    }
    if let Some(tray_state) = app.try_state::<TrayState>() {
        let label = if *state == ConnectionState::Disconnected {
            "注销 / 停止保活"
        } else if active_mode.is_some_and(|m| m.contains("无线")) {
            "停止保活"
        } else if active_mode.is_some() {
            "注销下线"
        } else {
            "注销 / 停止保活"
        };
        let _ = tray_state.logout_item.set_text(label);
    }
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "打开面板", true, None::<&str>)?;
    let login_item = MenuItem::with_id(app, "login", "立即登录", true, None::<&str>)?;
    let logout_item = MenuItem::with_id(app, "logout", "注销 / 停止保活", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出程序", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&show_item, &login_item, &logout_item, &quit_item])?;
    app.manage(TrayState {
        logout_item: logout_item.clone(),
    });

    let mut builder = TrayIconBuilder::with_id("main-tray")
        .menu(&menu)
        .tooltip("Dr.Lite · 未连接")
        .show_menu_on_left_click(false);

    if let Some(icon) = tray_image_for_state(&ConnectionState::Disconnected)
        .or_else(|| app.default_window_icon().cloned())
    {
        builder = builder.icon(icon);
    }

    builder
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main_window(app),
            "login" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    crate::trigger_login_from_saved_config(app_handle).await;
                });
            }
            "logout" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = app_handle.try_state::<AppState>() {
                        let _ = st.manager.send(ManagerCmd::Logout).await;
                    }
                });
            }
            "quit" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = app_handle.try_state::<AppState>() {
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        if st.manager.send(ManagerCmd::Shutdown(tx)).await.is_ok() {
                            let _ = tokio::time::timeout(Duration::from_millis(500), rx).await;
                        }
                    }
                    app_handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}
