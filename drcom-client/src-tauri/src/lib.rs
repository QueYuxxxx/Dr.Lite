pub mod autostart;
pub mod diag;
pub mod manager;
pub mod netcheck;
pub mod protocol;
pub mod single_instance;
pub mod storage;
pub mod tray;
pub mod updater;
pub mod wifi;

use crate::manager::{
    build_credentials, pick_adapter_for_mode, ClientSnapshot, ConnectionManager, ConnectionState,
    EventSink, ManagerCmd, ProbePolicy, CAMPUS_WIFI_SSID,
};
use crate::netcheck::{list_active_adapters, NetworkAdapterInfo, RealNetChecker};
use crate::protocol::dual::DualModeProvider;
use crate::protocol::AuthMode;
use crate::storage::{
    decrypt_secret, default_config_path, default_log_path, encrypt_secret, load_config,
    save_config, AppConfig,
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

struct AppState {
    manager: ConnectionManager,
    config_path: PathBuf,
}

struct TauriSink {
    app: AppHandle,
    last_tray_key: std::sync::Mutex<Option<(ConnectionState, String, Option<String>, u32)>>,
}

impl EventSink for TauriSink {
    fn on_snapshot(&self, snapshot: &ClientSnapshot) {
        let _ = self.app.emit("state-changed", snapshot);
        let next_key = (
            snapshot.state.clone(),
            snapshot.status_text.clone(),
            snapshot.active_mode.clone(),
            snapshot.reconnect_count,
        );
        let mut guard = self.last_tray_key.lock().unwrap();
        if guard.as_ref() != Some(&next_key) {
            *guard = Some(next_key);
            tray::update_tray_state(
                &self.app,
                &snapshot.state,
                &snapshot.status_text,
                snapshot.active_mode.as_deref(),
                snapshot.reconnect_count,
            );
        }
    }

    fn on_log(&self, line: &str) {
        let _ = self.app.emit("log-entry", line);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    pub username: String,
    pub password: String,
    pub server_ip: String,
    pub auto_login: bool,
    pub auto_reconnect: bool,
    pub ipv6_enabled: bool,
    pub auth_mode: AuthMode,
    pub selected_adapter: Option<String>,
}

#[tauri::command]
async fn get_state(state: State<'_, AppState>) -> Result<ClientSnapshot, String> {
    Ok(state.manager.get_snapshot().await)
}

#[tauri::command]
async fn get_logs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.manager.get_logs().await)
}

#[tauri::command]
async fn get_config(state: State<'_, AppState>) -> Result<UiConfig, String> {
    let cfg = load_config(&state.config_path);
    let password = if cfg.encrypted_password.is_empty() {
        String::new()
    } else {
        decrypt_secret(&cfg.encrypted_password).unwrap_or_default()
    };
    Ok(UiConfig {
        username: cfg.username,
        password,
        server_ip: cfg.server_ip,
        auto_login: cfg.auto_login,
        auto_reconnect: cfg.auto_reconnect,
        ipv6_enabled: cfg.ipv6_enabled,
        auth_mode: cfg.auth_mode,
        selected_adapter: cfg.selected_adapter,
    })
}

#[tauri::command]
async fn save_ui_config(state: State<'_, AppState>, cfg: UiConfig) -> Result<(), String> {
    let encrypted_password = if cfg.password.is_empty() {
        String::new()
    } else {
        encrypt_secret(&cfg.password)?
    };
    let disk = AppConfig {
        username: cfg.username,
        encrypted_password,
        server_ip: cfg.server_ip,
        auto_login: cfg.auto_login,
        auto_reconnect: cfg.auto_reconnect,
        ipv6_enabled: cfg.ipv6_enabled,
        auth_mode: cfg.auth_mode,
        selected_adapter: cfg.selected_adapter,
    };
    save_config(&state.config_path, &disk)
}

#[tauri::command]
async fn list_adapters() -> Result<Vec<NetworkAdapterInfo>, String> {
    Ok(list_active_adapters())
}

async fn resolve_adapter_for_login(
    selected_adapter: Option<&str>,
    auth_mode: AuthMode,
    max_wait_secs: u64,
) -> Result<NetworkAdapterInfo, String> {
    let adapters = list_active_adapters();
    if let Some(a) = pick_adapter_for_mode(&adapters, selected_adapter, auth_mode) {
        return Ok(a.clone());
    }

    match auth_mode {
        AuthMode::Wired => {
            Err("当前未检测到有效有线网络连接，请检查网线是否插好".to_string())
        }
        AuthMode::Wireless => {
            tokio::task::spawn_blocking(|| wifi::connect_wifi(CAMPUS_WIFI_SSID))
                .await
                .map_err(|e| format!("Wi-Fi 连接任务异常: {e}"))??;
            for _ in 0..max_wait_secs {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let adapters = list_active_adapters();
                if let Some(a) = pick_adapter_for_mode(&adapters, selected_adapter, auth_mode) {
                    return Ok(a.clone());
                }
            }
            Err(
                "已尝试自动连接 XSYU_WLAN，但尚未获取到有效 IPv4，请确认在校园 Wi-Fi 信号范围内且已在系统中连接过一次 XSYU_WLAN"
                    .to_string(),
            )
        }
    }
}

#[tauri::command]
async fn login(state: State<'_, AppState>, cfg: UiConfig) -> Result<(), String> {
    save_ui_config(state.clone(), cfg.clone()).await?;

    let server_ip: Ipv4Addr = cfg
        .server_ip
        .trim()
        .parse()
        .map_err(|_| format!("无效的认证服务器 IP: {}", cfg.server_ip))?;

    let adapter = resolve_adapter_for_login(cfg.selected_adapter.as_deref(), cfg.auth_mode, 12).await?;

    let creds = build_credentials(
        cfg.username,
        cfg.password,
        server_ip,
        &adapter,
        cfg.ipv6_enabled,
        cfg.auth_mode,
    )?;
    state
        .manager
        .send(ManagerCmd::Login {
            creds,
            auto_reconnect: cfg.auto_reconnect,
            adapter_name: adapter.name.clone(),
            selected_adapter: cfg.selected_adapter,
        })
        .await
}

#[tauri::command]
async fn logout(state: State<'_, AppState>) -> Result<(), String> {
    state.manager.send(ManagerCmd::Logout).await
}

#[tauri::command]
async fn probe_now(state: State<'_, AppState>) -> Result<(), String> {
    state.manager.send(ManagerCmd::ProbeNow).await
}

#[tauri::command]
fn get_autostart() -> bool {
    autostart::is_autostart_enabled()
}

#[tauri::command]
fn set_autostart(enable: bool) -> Result<(), String> {
    autostart::set_autostart_enabled(enable)
}

#[tauri::command]
async fn export_diagnostics(state: State<'_, AppState>) -> Result<String, String> {
    let snap = state.manager.get_snapshot().await;
    let logs = state.manager.get_logs().await;
    let path = tokio::task::spawn_blocking(move || {
        diag::export_diagnostic_report(
            env!("CARGO_PKG_VERSION"),
            &snap.status_text,
            snap.active_mode.as_deref(),
            &snap.server_ip,
            snap.last_probe.as_ref(),
            &logs,
        )
    })
    .await
    .map_err(|e| format!("导出诊断报告任务异常: {e}"))??;
    Ok(path.display().to_string())
}

#[tauri::command]
async fn run_network_checkup(state: State<'_, AppState>) -> Result<diag::NetworkCheckup, String> {
    let server_ip = state.manager.get_snapshot().await.server_ip;
    let res = diag::run_network_checkup(&server_ip).await;
    let detail = res
        .items
        .iter()
        .map(|i| format!("{}={}", i.label, i.value))
        .collect::<Vec<_>>()
        .join(" | ");
    let _ = state
        .manager
        .send(ManagerCmd::Log(format!("校园网体检：{}（{detail}）", res.summary)))
        .await;
    Ok(res)
}

#[tauri::command]
async fn check_update() -> Result<updater::UpdateInfo, String> {
    updater::check_for_updates(env!("CARGO_PKG_VERSION")).await
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    updater::open_allowed_url(&url)
}

#[tauri::command]
async fn download_and_apply_update(
    app: AppHandle,
    state: State<'_, AppState>,
    url: String,
    expected_sha256: Option<String>,
    latest_version: String,
) -> Result<String, String> {
    let new_exe =
        updater::download_update_binary(&url, expected_sha256.as_deref(), &latest_version).await?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    if state.manager.send(ManagerCmd::Shutdown(tx)).await.is_ok() {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), rx).await;
    }
    updater::launch_updated_binary(&new_exe)?;
    let path_str = new_exe.display().to_string();
    app.exit(0);
    Ok(path_str)
}

pub async fn trigger_login_from_saved_config(app: AppHandle) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    let cfg = load_config(&st.config_path);
    let password = if cfg.encrypted_password.is_empty() {
        String::new()
    } else {
        decrypt_secret(&cfg.encrypted_password).unwrap_or_default()
    };
    if cfg.username.trim().is_empty() || password.is_empty() {
        tray::show_main_window(&app);
        return;
    }
    let server_ip: Ipv4Addr = match cfg.server_ip.trim().parse() {
        Ok(ip) => ip,
        Err(_) => {
            let _ = st
                .manager
                .send(ManagerCmd::Log(format!(
                    "托盘登录失败：无效的认证服务器 IP {}",
                    cfg.server_ip
                )))
                .await;
            tray::show_main_window(&app);
            return;
        }
    };
    let adapter = match resolve_adapter_for_login(cfg.selected_adapter.as_deref(), cfg.auth_mode, 12)
        .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = st
                .manager
                .send(ManagerCmd::Log(format!("托盘登录失败：{err}")))
                .await;
            tray::show_main_window(&app);
            return;
        }
    };
    match build_credentials(
        cfg.username,
        password,
        server_ip,
        &adapter,
        cfg.ipv6_enabled,
        cfg.auth_mode,
    ) {
        Ok(creds) => {
            let _ = st
                .manager
                .send(ManagerCmd::Login {
                    creds,
                    auto_reconnect: cfg.auto_reconnect,
                    adapter_name: adapter.name.clone(),
                    selected_adapter: cfg.selected_adapter,
                })
                .await;
        }
        Err(err) => {
            let _ = st
                .manager
                .send(ManagerCmd::Log(format!("托盘登录失败：{err}")))
                .await;
            tray::show_main_window(&app);
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let after_update = std::env::args().any(|a| a == "--after-update");
    let Some(_instance_guard) = single_instance::SingleInstanceGuard::acquire_with_retry(
        "Local\\DrLiteSingleInstanceMutex",
        if after_update { 5000 } else { 0 },
    ) else {
        return;
    };

    let start_minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .setup(move |app| {
            tray::setup_tray(app.handle())?;

            let manager = tauri::async_runtime::block_on(async {
                ConnectionManager::spawn_with_options(
                    DualModeProvider::new(),
                    RealNetChecker::new(),
                    TauriSink {
                        app: app.handle().clone(),
                        last_tray_key: std::sync::Mutex::new(None),
                    },
                    Some(default_log_path()),
                    ProbePolicy::default(),
                )
            });

            let config_path = default_config_path();
            app.manage(AppState {
                manager,
                config_path: config_path.clone(),
            });

            if matches!(autostart::sync_autostart_if_enabled(), Ok(true)) {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let st = app_handle.state::<AppState>();
                    let _ = st
                        .manager
                        .send(ManagerCmd::Log(
                            "检测到程序路径变更，已自动更新开机自启路径".to_string(),
                        ))
                        .await;
                });
            }

            if start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            // Auto-login on startup if configured
            let cfg = load_config(&config_path);
            if cfg.auto_login && !cfg.username.is_empty() && !cfg.encrypted_password.is_empty() {
                if let Ok(password) = decrypt_secret(&cfg.encrypted_password) {
                    if let Ok(server_ip) = cfg.server_ip.parse::<Ipv4Addr>() {
                        let app_handle = app.handle().clone();
                        let username = cfg.username;
                        let selected_adapter = cfg.selected_adapter;
                        let auth_mode = cfg.auth_mode;
                        let ipv6_enabled = cfg.ipv6_enabled;
                        let auto_reconnect = cfg.auto_reconnect;
                        tauri::async_runtime::spawn(async move {
                            let st = app_handle.state::<AppState>();
                            let _ = st
                                .manager
                                .send(ManagerCmd::Log(
                                    "开机/启动自动登录：正在准备网络连接...".to_string(),
                                ))
                                .await;

                            let mut chosen_adapter = None;
                            for attempt in 1..=6u32 {
                                if st.manager.get_snapshot().await.state
                                    != ConnectionState::Disconnected
                                {
                                    return;
                                }
                                match resolve_adapter_for_login(
                                    selected_adapter.as_deref(),
                                    auth_mode,
                                    10,
                                )
                                .await
                                {
                                    Ok(a) => {
                                        chosen_adapter = Some(a);
                                        break;
                                    }
                                    Err(err) => {
                                        let _ = st
                                            .manager
                                            .send(ManagerCmd::Log(format!(
                                                "启动自动登录等待中 ({attempt}/6): {err}"
                                            )))
                                            .await;
                                        if attempt < 6 {
                                            tokio::time::sleep(std::time::Duration::from_secs(5))
                                                .await;
                                        }
                                    }
                                }
                            }

                            if let Some(adapter) = chosen_adapter {
                                if st.manager.get_snapshot().await.state
                                    != ConnectionState::Disconnected
                                {
                                    return;
                                }
                                match build_credentials(
                                    username,
                                    password,
                                    server_ip,
                                    &adapter,
                                    ipv6_enabled,
                                    auth_mode,
                                ) {
                                    Ok(creds) => {
                                        let _ = st
                                            .manager
                                            .send(ManagerCmd::Login {
                                                creds,
                                                auto_reconnect,
                                                adapter_name: adapter.name.clone(),
                                                selected_adapter,
                                            })
                                            .await;
                                    }
                                    Err(err) => {
                                        let _ = st
                                            .manager
                                            .send(ManagerCmd::Log(format!(
                                                "启动自动登录参数准备失败: {err}"
                                            )))
                                            .await;
                                    }
                                }
                            } else {
                                let _ = st
                                    .manager
                                    .send(ManagerCmd::Log(
                                        "启动自动登录未能获取到可用网络，请确认网络就绪后点击立即登录"
                                            .to_string(),
                                    ))
                                    .await;
                            }
                        });
                    }
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_logs,
            get_config,
            save_ui_config,
            list_adapters,
            login,
            logout,
            probe_now,
            get_autostart,
            set_autostart,
            export_diagnostics,
            run_network_checkup,
            check_update,
            open_external_url,
            download_and_apply_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
