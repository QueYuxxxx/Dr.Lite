use crate::netcheck::{local_hostname, NetChecker, NetworkAdapterInfo, ProbeKind, ProbeResult};
use crate::protocol::{AuthMode, AuthProvider, LoginCredentials, ProtocolError};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConnectionState {
    Disconnected,
    PortConflict,
    Authenticating,
    Probing,
    Online,
    Reconnecting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSnapshot {
    pub state: ConnectionState,
    pub status_text: String,
    pub server_ip: String,
    pub client_ip: Option<String>,
    pub client_ipv6: Option<String>,
    pub mac: Option<String>,
    pub adapter_name: Option<String>,
    pub active_mode: Option<String>,
    pub online_seconds: u64,
    pub last_heartbeat_at: Option<String>,
    pub last_probe: Option<ProbeResult>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub reconnect_count: u32,
}

impl Default for ClientSnapshot {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            status_text: "未连接".to_string(),
            server_ip: "192.168.255.249".to_string(),
            client_ip: None,
            client_ipv6: None,
            mac: None,
            adapter_name: None,
            active_mode: None,
            online_seconds: 0,
            last_heartbeat_at: None,
            last_probe: None,
            last_error: None,
            reconnect_count: 0,
        }
    }
}

pub trait EventSink: Send + Sync {
    fn on_snapshot(&self, snapshot: &ClientSnapshot);
    fn on_log(&self, line: &str);
}

pub struct NoopSink;
impl EventSink for NoopSink {
    fn on_snapshot(&self, _snapshot: &ClientSnapshot) {}
    fn on_log(&self, _line: &str) {}
}

#[derive(Debug)]
pub enum ManagerCmd {
    Login {
        creds: LoginCredentials,
        auto_reconnect: bool,
        adapter_name: String,
        selected_adapter: Option<String>,
    },
    Logout,
    ProbeNow,
    Log(String),
    SystemResumed,
    Shutdown(oneshot::Sender<()>),
}

#[derive(Debug, Clone)]
pub struct ProbePolicy {
    pub max_attempts: usize,
    pub interval: Duration,
    pub initial_keepalive_delay: Duration,
    pub keepalive_interval: Duration,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            max_attempts: 15,
            interval: Duration::from_secs(2),
            initial_keepalive_delay: Duration::from_millis(200),
            keepalive_interval: Duration::from_secs(20),
        }
    }
}

pub struct ConnectionManager {
    snapshot: Arc<RwLock<ClientSnapshot>>,
    logs: Arc<RwLock<VecDeque<String>>>,
    cmd_tx: mpsc::Sender<ManagerCmd>,
}

impl ConnectionManager {
    pub fn spawn<P, N, S>(provider: P, net_checker: N, sink: S) -> Self
    where
        P: AuthProvider + 'static,
        N: NetChecker + 'static,
        S: EventSink + 'static,
    {
        Self::spawn_with_options(provider, net_checker, sink, None, ProbePolicy::default())
    }

    pub fn spawn_with_options<P, N, S>(
        provider: P,
        net_checker: N,
        sink: S,
        log_file: Option<PathBuf>,
        probe_policy: ProbePolicy,
    ) -> Self
    where
        P: AuthProvider + 'static,
        N: NetChecker + 'static,
        S: EventSink + 'static,
    {
        let snapshot = Arc::new(RwLock::new(ClientSnapshot::default()));
        let logs = Arc::new(RwLock::new(VecDeque::with_capacity(300)));
        let (cmd_tx, cmd_rx) = mpsc::channel(32);

        let actor = ManagerActor {
            provider: Mutex::new(provider),
            net_checker,
            sink,
            snapshot: snapshot.clone(),
            logs: logs.clone(),
            log_file,
            probe_policy,
            active_creds: None,
            last_auth_mode: None,
            selected_adapter: None,
            auto_reconnect: true,
            online_since: None,
            consecutive_probe_failures: 0,
            consecutive_keepalive_failures: 0,
            reconnect_attempt: 0,
            next_reconnect_at: None,
            last_wall_clock: SystemTime::now(),
            total_reconnects: 0,
            is_reconnecting_login: false,
        };

        tokio::spawn(actor.run(cmd_rx));

        Self {
            snapshot,
            logs,
            cmd_tx,
        }
    }

    pub async fn get_snapshot(&self) -> ClientSnapshot {
        self.snapshot.read().await.clone()
    }

    pub async fn get_logs(&self) -> Vec<String> {
        self.logs.read().await.iter().cloned().collect()
    }

    pub async fn send(&self, cmd: ManagerCmd) -> Result<(), String> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|e| format!("发送控制指令失败: {e}"))
    }
}

struct ManagerActor<P, N, S> {
    provider: Mutex<P>,
    net_checker: N,
    sink: S,
    snapshot: Arc<RwLock<ClientSnapshot>>,
    logs: Arc<RwLock<VecDeque<String>>>,
    log_file: Option<PathBuf>,
    probe_policy: ProbePolicy,
    active_creds: Option<LoginCredentials>,
    last_auth_mode: Option<AuthMode>,
    selected_adapter: Option<String>,
    auto_reconnect: bool,
    online_since: Option<Instant>,
    consecutive_probe_failures: u32,
    consecutive_keepalive_failures: u32,
    reconnect_attempt: u32,
    next_reconnect_at: Option<Instant>,
    last_wall_clock: SystemTime,
    total_reconnects: u32,
    is_reconnecting_login: bool,
}

impl<P: AuthProvider, N: NetChecker, S: EventSink> ManagerActor<P, N, S> {
    async fn run(mut self, mut cmd_rx: mpsc::Receiver<ManagerCmd>) {
        let mut keepalive_interval = tokio::time::interval(self.probe_policy.keepalive_interval);
        let mut probe_interval = tokio::time::interval(Duration::from_secs(30));
        let mut ui_interval = tokio::time::interval(Duration::from_secs(1));
        keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ui_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                Some(cmd) = cmd_rx.recv() => {
                    if self.handle_cmd(cmd).await {
                        break;
                    }
                }
                _ = keepalive_interval.tick() => {
                    self.on_keepalive_tick().await;
                }
                _ = probe_interval.tick() => {
                    self.on_probe_tick().await;
                }
                _ = ui_interval.tick() => {
                    self.on_ui_tick().await;
                }
            }
        }
    }

    async fn handle_cmd(&mut self, cmd: ManagerCmd) -> bool {
        match cmd {
            ManagerCmd::Login {
                creds,
                auto_reconnect,
                adapter_name,
                selected_adapter,
            } => {
                self.auto_reconnect = auto_reconnect;
                self.selected_adapter = selected_adapter;
                self.last_auth_mode = Some(creds.auth_mode);
                self.active_creds = Some(creds.clone());
                self.consecutive_keepalive_failures = 0;
                self.reconnect_attempt = 0;
                self.is_reconnecting_login = false;
                self.next_reconnect_at = None;
                let is_wireless = creds.auth_mode == AuthMode::Wireless;
                self.update_snapshot(|s| {
                    s.server_ip = creds.server_ip.to_string();
                    s.client_ip = Some(creds.client_ip.to_string());
                    s.mac = Some(
                        creds
                            .mac
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(":"),
                    );
                    s.adapter_name = Some(adapter_name);
                    s.active_mode = Some(if is_wireless {
                        "无线 ePortal".to_string()
                    } else {
                        "有线 0x 双栈".to_string()
                    });
                    s.last_error = None;
                    if is_wireless {
                        s.last_heartbeat_at = None;
                    }
                })
                .await;
                self.perform_login(&creds).await;
                self.last_wall_clock = SystemTime::now();
            }
            ManagerCmd::Logout => {
                self.auto_reconnect = false;
                self.active_creds = None;
                self.online_since = None;
                self.consecutive_probe_failures = 0;
                self.consecutive_keepalive_failures = 0;
                self.next_reconnect_at = None;
                let is_wireless = self.last_auth_mode == Some(AuthMode::Wireless);
                if is_wireless {
                    self.log("已停止无线后台保活").await;
                    self.update_snapshot(|s| {
                        s.state = ConnectionState::Disconnected;
                        s.status_text = "已停止保活".to_string();
                        s.active_mode = None;
                        s.online_seconds = 0;
                        s.last_error = None;
                    })
                    .await;
                } else {
                    let was_active = matches!(
                        self.snapshot.read().await.state,
                        ConnectionState::Online | ConnectionState::Probing
                    );
                    let res = self.provider.lock().await.logout().await;
                    if !was_active {
                        self.log("已停止自动重连并释放本地会话").await;
                    } else {
                        match res {
                            Ok(()) => self.log("AC 已确认注销 (0x04)，已释放 UDP/61440").await,
                            Err(e) => {
                                self.log(&format!("注销未获 AC 确认 ({e})，已释放本地 UDP/61440"))
                                    .await;
                            }
                        }
                    }
                    self.update_snapshot(|s| {
                        s.state = ConnectionState::Disconnected;
                        s.status_text = "已注销".to_string();
                        s.active_mode = None;
                        s.online_seconds = 0;
                        s.last_error = None;
                    })
                    .await;
                }
            }
            ManagerCmd::ProbeNow => {
                let probe = self.net_checker.probe_http().await;
                self.log(&format!("手动联网探测: {:?} - {}", probe.kind, probe.detail))
                    .await;
                self.update_snapshot(|s| {
                    s.last_probe = Some(probe);
                })
                .await;
            }
            ManagerCmd::Log(msg) => {
                self.log(&msg).await;
            }
            ManagerCmd::SystemResumed => {
                self.handle_system_resume().await;
            }
            ManagerCmd::Shutdown(tx) => {
                self.auto_reconnect = false;
                self.active_creds = None;
                self.next_reconnect_at = None;
                self.provider.lock().await.release_local();
                let _ = tx.send(());
                return true;
            }
        }
        false
    }

    async fn perform_login(&mut self, creds: &LoginCredentials) {
        let is_wireless = creds.auth_mode == AuthMode::Wireless;
        self.update_snapshot(|s| {
            s.state = ConnectionState::Authenticating;
            s.status_text = "正在登录校园网...".to_string();
            s.last_error = None;
        })
        .await;
        if is_wireless {
            self.log(&format!(
                "开始无线门户登录: 账号={} SSID={} 本机IP={}",
                creds.username, CAMPUS_WIFI_SSID, creds.client_ip
            ))
            .await;
        } else {
            self.log(&format!(
                "开始有线登录: 账号={} 服务器={}:61440 本机IP={}",
                creds.username, creds.server_ip, creds.client_ip
            ))
            .await;
        }

        let res = self.provider.lock().await.login(creds).await;
        match res {
            Ok(info) => {
                if is_wireless {
                    self.log("无线门户认证通过，正在探测外网连通性...").await;
                } else {
                    self.log("AC 认证报文通过，发送首轮保活并探测外网连通性...")
                        .await;
                }
                self.update_snapshot(|s| {
                    s.state = ConnectionState::Probing;
                    s.status_text = "认证通过，正在探测外网连通性...".to_string();
                    s.client_ipv6 = info.server_ipv6;
                    s.active_mode = Some(info.mode_label);
                })
                .await;

                if !is_wireless {
                    if !self.probe_policy.initial_keepalive_delay.is_zero() {
                        tokio::time::sleep(self.probe_policy.initial_keepalive_delay).await;
                    }
                    match self.provider.lock().await.keepalive_tick().await {
                        Ok(()) => {
                            self.log("已发送登录后首轮保活 (0xff + 0x07)").await;
                            self.update_snapshot(|s| {
                                s.last_heartbeat_at =
                                    Some(Local::now().format("%H:%M:%S").to_string());
                            })
                            .await;
                        }
                        Err(ProtocolError::Rejected { code, message }) => {
                            let msg = format!(
                                "认证被服务器拒绝 (0x{code:02x}): {message}，已停止自动重连，请检查学号密码或账号状态"
                            );
                            self.log(&msg).await;
                            self.active_creds = None;
                            self.online_since = None;
                            self.next_reconnect_at = None;
                            self.reconnect_attempt = 0;
                            self.consecutive_keepalive_failures = 0;
                            self.update_snapshot(|s| {
                                s.state = ConnectionState::Disconnected;
                                s.status_text = "认证被拒绝".to_string();
                                s.active_mode = None;
                                s.last_error = Some(format!("服务器拒绝认证: {message}"));
                                s.online_seconds = 0;
                            })
                            .await;
                            return;
                        }
                        Err(e) => {
                            self.log(&format!("登录后首轮保活异常: {e}")).await;
                        }
                    }
                }

                // AC firewall release can take 20-30s on XSYU
                let mut online = false;
                let mut last_probe: Option<ProbeResult> = None;
                let max_attempts = self.probe_policy.max_attempts.max(1);
                for attempt in 0..max_attempts {
                    if attempt > 0 {
                        tokio::time::sleep(self.probe_policy.interval).await;
                    }
                    if !is_wireless && attempt == 8 {
                        if let Ok(()) = self.provider.lock().await.keepalive_tick().await {
                            self.update_snapshot(|s| {
                                s.last_heartbeat_at =
                                    Some(Local::now().format("%H:%M:%S").to_string());
                            })
                            .await;
                        }
                    }
                    let p = self.net_checker.probe_http().await;
                    let is_ok = p.kind == ProbeKind::Online;
                    if !is_ok && (attempt == 0 || attempt % 5 == 0 || attempt + 1 == max_attempts) {
                        self.log(&format!(
                            "外网探测 ({}/{}): {:?} - {}",
                            attempt + 1,
                            max_attempts,
                            p.kind,
                            p.detail
                        ))
                        .await;
                    }
                    last_probe = Some(p);
                    if is_ok {
                        online = true;
                        break;
                    }
                }

                if online {
                    let was_reconnect = self.is_reconnecting_login;
                    self.is_reconnecting_login = false;
                    if was_reconnect {
                        self.total_reconnects = self.total_reconnects.saturating_add(1);
                    }
                    let rc = self.total_reconnects;
                    self.online_since = Some(Instant::now());
                    self.consecutive_probe_failures = 0;
                    self.consecutive_keepalive_failures = 0;
                    self.reconnect_attempt = 0;
                    self.log("外网 HTTP 探测成功（真实在线）").await;
                    self.update_snapshot(|s| {
                        s.state = ConnectionState::Online;
                        s.status_text = "已在线".to_string();
                        s.last_probe = last_probe;
                        s.reconnect_count = rc;
                        if !is_wireless {
                            s.last_heartbeat_at = Some(Local::now().format("%H:%M:%S").to_string());
                        }
                    })
                    .await;
                } else {
                    let reason = last_probe
                        .as_ref()
                        .map(|p| format!("外网探测未通过: {}", p.detail))
                        .unwrap_or_else(|| "外网探测未通过".to_string());
                    if is_wireless {
                        self.log(&format!("无线门户返回成功但{reason}")).await;
                    } else {
                        self.log(&format!("AC 返回成功但{reason}")).await;
                    }
                    if self.auto_reconnect {
                        self.schedule_reconnect(&reason).await;
                        self.update_snapshot(|s| {
                            s.last_probe = last_probe;
                        })
                        .await;
                    } else {
                        self.update_snapshot(|s| {
                            s.state = ConnectionState::Disconnected;
                            s.status_text = "外网探测未通过".to_string();
                            s.online_seconds = 0;
                            s.last_error = Some(reason);
                            s.last_probe = last_probe;
                        })
                        .await;
                    }
                }
            }
            Err(ProtocolError::PortInUse(port)) => {
                let msg = format!(
                    "UDP/{port} 已被占用，请先关闭官方 Dr.COM 客户端后再重试"
                );
                self.log(&msg).await;
                self.active_creds = None; // Do not spin-reconnect on port conflict
                self.online_since = None;
                self.update_snapshot(|s| {
                    s.state = ConnectionState::PortConflict;
                    s.status_text = format!("端口 UDP/{port} 冲突");
                    s.last_error = Some(msg);
                    s.online_seconds = 0;
                })
                .await;
            }
            Err(ProtocolError::Rejected { code, message }) => {
                let msg = format!(
                    "认证被服务器拒绝 (0x{code:02x}): {message}，已停止自动重连，请检查学号密码或账号状态"
                );
                self.log(&msg).await;
                self.active_creds = None;
                self.online_since = None;
                self.next_reconnect_at = None;
                self.reconnect_attempt = 0;
                self.consecutive_keepalive_failures = 0;
                self.update_snapshot(|s| {
                    s.state = ConnectionState::Disconnected;
                    s.status_text = "认证被拒绝".to_string();
                    s.last_error = Some(format!("服务器拒绝认证: {message}"));
                    s.online_seconds = 0;
                })
                .await;
            }
            Err(e) => {
                let msg = e.to_string();
                self.log(&format!("登录失败: {msg}")).await;
                if self.auto_reconnect {
                    self.schedule_reconnect(&msg).await;
                } else {
                    self.update_snapshot(|s| {
                        s.state = ConnectionState::Disconnected;
                        s.status_text = "登录失败".to_string();
                        s.last_error = Some(msg);
                    })
                    .await;
                }
            }
        }
    }

    async fn on_keepalive_tick(&mut self) {
        if self.last_auth_mode == Some(AuthMode::Wireless) {
            return;
        }
        let state = self.snapshot.read().await.state.clone();
        if !matches!(state, ConnectionState::Online | ConnectionState::Probing) {
            return;
        }
        let res = self.provider.lock().await.keepalive_tick().await;
        match res {
            Ok(()) => {
                self.consecutive_keepalive_failures = 0;
                self.update_snapshot(|s| {
                    s.last_heartbeat_at = Some(Local::now().format("%H:%M:%S").to_string());
                })
                .await;
            }
            Err(ProtocolError::Rejected { code, message }) => {
                let msg = format!(
                    "认证被服务器拒绝 (0x{code:02x}): {message}，已停止自动重连，请检查学号密码或账号状态"
                );
                self.log(&msg).await;
                self.active_creds = None;
                self.online_since = None;
                self.next_reconnect_at = None;
                self.reconnect_attempt = 0;
                self.consecutive_keepalive_failures = 0;
                self.update_snapshot(|s| {
                    s.state = ConnectionState::Disconnected;
                    s.status_text = "认证被拒绝".to_string();
                    s.last_error = Some(format!("服务器拒绝认证: {message}"));
                    s.online_seconds = 0;
                })
                .await;
            }
            Err(e) => {
                self.consecutive_keepalive_failures += 1;
                self.log(&format!(
                    "心跳异常 ({}/3): {e}",
                    self.consecutive_keepalive_failures
                ))
                .await;
                if self.consecutive_keepalive_failures >= 3 && self.auto_reconnect {
                    self.consecutive_keepalive_failures = 0;
                    self.schedule_reconnect("心跳连续失败").await;
                }
            }
        }
    }

    async fn on_probe_tick(&mut self) {
        let state = self.snapshot.read().await.state.clone();
        if state != ConnectionState::Online {
            return;
        }
        let probe = self.net_checker.probe_http().await;
        let ok = probe.kind == ProbeKind::Online;
        self.update_snapshot(|s| {
            s.last_probe = Some(probe.clone());
        })
        .await;

        if ok {
            self.consecutive_probe_failures = 0;
        } else if probe.kind == ProbeKind::Portal && self.auto_reconnect {
            self.log("检测到校园网门户拦截 (Portal)，立即触发自动重连...")
                .await;
            if self.last_auth_mode != Some(AuthMode::Wireless) {
                let _ = self.provider.lock().await.logout().await;
            }
            self.consecutive_probe_failures = 0;
            self.reconnect_attempt = 0;
            self.schedule_reconnect("检测到门户拦截").await;
        } else {
            self.consecutive_probe_failures += 1;
            self.log(&format!(
                "外网探测异常 ({}/2): {:?}",
                self.consecutive_probe_failures, probe.kind
            ))
            .await;
            if self.consecutive_probe_failures >= 2 && self.auto_reconnect {
                self.log("检测到连续掉线/假在线，准备自动重连...").await;
                if self.last_auth_mode != Some(AuthMode::Wireless) {
                    let _ = self.provider.lock().await.logout().await;
                }
                self.schedule_reconnect("真实外网探测连续失败").await;
            }
        }
    }

    async fn handle_system_resume(&mut self) {
        let state = self.snapshot.read().await.state.clone();
        match state {
            ConnectionState::Reconnecting if self.active_creds.is_some() => {
                self.log("检测到系统休眠唤醒，立即尝试重连...").await;
                self.reconnect_attempt = 0;
                self.next_reconnect_at = Some(Instant::now());
            }
            ConnectionState::Online => {
                self.log("检测到系统休眠唤醒，立即检测网络连通性...").await;
                let probe = self.net_checker.probe_http().await;
                let is_ok = probe.kind == ProbeKind::Online;
                self.update_snapshot(|s| {
                    s.last_probe = Some(probe);
                })
                .await;
                if !is_ok && self.auto_reconnect && self.active_creds.is_some() {
                    self.log("休眠唤醒后检测到网络已断开，立即开始重连...").await;
                    self.online_since = None;
                    self.consecutive_probe_failures = 0;
                    self.consecutive_keepalive_failures = 0;
                    self.reconnect_attempt = 0;
                    self.next_reconnect_at = Some(Instant::now());
                    self.update_snapshot(|s| {
                        s.state = ConnectionState::Reconnecting;
                        s.status_text = "唤醒重连中...".to_string();
                        s.online_seconds = 0;
                        s.last_error = Some("休眠唤醒后网络已断开".to_string());
                    })
                    .await;
                }
            }
            _ => {}
        }
        self.last_wall_clock = SystemTime::now();
    }

    async fn on_ui_tick(&mut self) {
        let now_wall = SystemTime::now();
        let wall_delta = now_wall
            .duration_since(self.last_wall_clock)
            .unwrap_or_default();
        self.last_wall_clock = now_wall;
        if wall_delta >= Duration::from_secs(25) {
            self.handle_system_resume().await;
        }

        if let Some(since) = self.online_since {
            let secs = since.elapsed().as_secs();
            self.update_snapshot(|s| {
                s.online_seconds = secs;
            })
            .await;
        }

        if let Some(when) = self.next_reconnect_at {
            if Instant::now() >= when {
                self.next_reconnect_at = None;
                if let Some(mut creds) = self.active_creds.clone() {
                    let adapters = self.net_checker.active_adapters();
                    let picked = pick_adapter_for_mode(
                        &adapters,
                        self.selected_adapter.as_deref(),
                        creds.auth_mode,
                    );

                    let Some(adapter) = picked else {
                        if creds.auth_mode == AuthMode::Wireless {
                            let _ = tokio::task::spawn_blocking(|| {
                                crate::wifi::connect_wifi(CAMPUS_WIFI_SSID)
                            })
                            .await;
                            self.log(
                                "重连等待：未检测到已连校园 Wi-Fi，已尝试自动连接 XSYU_WLAN，稍后重试",
                            )
                            .await;
                            self.schedule_reconnect("等待连接 XSYU_WLAN 并获取 IPv4").await;
                        } else {
                            self.log("重连等待：当前尚未获取到有效 IPv4，稍后重试").await;
                            self.schedule_reconnect("等待网卡获取 IPv4").await;
                        }
                        return;
                    };

                    if let Some(ip_str) = adapter.ipv4.as_deref() {
                        if let Ok(new_ip) = ip_str.parse::<Ipv4Addr>() {
                            let new_ip6 = adapter
                                .ipv6
                                .as_deref()
                                .and_then(|s| s.parse::<Ipv6Addr>().ok());
                            if new_ip != creds.client_ip
                                || adapter.mac_bytes != creds.mac
                                || adapter.if_index != creds.if_index
                                || (creds.ipv6_enabled && new_ip6 != creds.client_ipv6)
                            {
                                self.log(&format!(
                                    "重连前检测到网卡地址更新: {} -> {} (MAC={})",
                                    creds.client_ip, new_ip, adapter.mac
                                ))
                                .await;
                                creds.client_ip = new_ip;
                                creds.mac = adapter.mac_bytes;
                                creds.client_ipv6 = new_ip6;
                                creds.if_index = adapter.if_index;
                                self.active_creds = Some(creds.clone());
                                let new_mac_str = adapter.mac.clone();
                                let new_adapter_name = adapter.name.clone();
                                let new_ip6_str = adapter.ipv6.clone();
                                self.update_snapshot(|s| {
                                    s.client_ip = Some(new_ip.to_string());
                                    s.client_ipv6 = new_ip6_str;
                                    s.mac = Some(new_mac_str);
                                    s.adapter_name = Some(new_adapter_name);
                                })
                                .await;
                            }
                        }
                    }

                    self.is_reconnecting_login = true;
                    self.perform_login(&creds).await;
                    self.last_wall_clock = SystemTime::now();
                }
            }
        }
    }

    async fn schedule_reconnect(&mut self, reason: &str) {
        self.online_since = None;
        self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
        let backoff_secs = match self.reconnect_attempt {
            1 => 3,
            2 => 8,
            3 => 15,
            4 => 30,
            _ => 60,
        };
        self.next_reconnect_at = Some(Instant::now() + Duration::from_secs(backoff_secs));
        let msg = format!("{reason}，{backoff_secs} 秒后第 {} 次重连", self.reconnect_attempt);
        self.log(&msg).await;
        self.update_snapshot(|s| {
            s.state = ConnectionState::Reconnecting;
            s.status_text = format!("等待重连 ({backoff_secs}s)...");
            s.online_seconds = 0;
            s.last_error = Some(reason.to_string());
        })
        .await;
    }

    async fn update_snapshot(&self, f: impl FnOnce(&mut ClientSnapshot)) {
        let mut guard = self.snapshot.write().await;
        f(&mut guard);
        self.sink.on_snapshot(&guard);
    }

    async fn log(&self, msg: &str) {
        let now = Local::now();
        let line = format!("[{}] {}", now.format("%H:%M:%S"), msg);
        {
            let mut guard = self.logs.write().await;
            if guard.len() >= 300 {
                guard.pop_front();
            }
            guard.push_back(line.clone());
        }
        if let Some(ref path) = self.log_file {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(meta) = fs::metadata(path) {
                if meta.len() > 1024 * 1024 {
                    let _ = fs::write(path, b"");
                }
            }
            let file_line = format!("[{}] {}", now.format("%Y-%m-%d %H:%M:%S"), msg);
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{file_line}");
            }
        }
        self.sink.on_log(&line);
    }
}

pub const CAMPUS_WIFI_SSID: &str = "XSYU_WLAN";

pub fn pick_adapter_for_mode<'a>(
    adapters: &'a [NetworkAdapterInfo],
    selected: Option<&str>,
    auth_mode: AuthMode,
) -> Option<&'a NetworkAdapterInfo> {
    if let Some(target) = selected {
        if let Some(found) = adapters.iter().find(|a| a.name == target && a.ipv4.is_some()) {
            return Some(found);
        }
    }
    match auth_mode {
        AuthMode::Wired => adapters
            .iter()
            .find(|a| !a.is_virtual && a.is_ethernet && a.ipv4.is_some()),
        AuthMode::Wireless => adapters
            .iter()
            .find(|a| !a.is_virtual && a.is_wifi && a.ipv4.is_some()),
    }
}

pub fn build_credentials(
    username: String,
    password: String,
    server_ip: Ipv4Addr,
    adapter: &NetworkAdapterInfo,
    ipv6_enabled: bool,
    auth_mode: AuthMode,
) -> Result<LoginCredentials, String> {
    let ip_str = adapter
        .ipv4
        .as_deref()
        .ok_or_else(|| "当前网卡没有有效的 IPv4 地址".to_string())?;
    let client_ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("无效的 IPv4 地址: {ip_str}"))?;
    let client_ipv6 = adapter
        .ipv6
        .as_deref()
        .and_then(|s| s.parse::<Ipv6Addr>().ok());
    let wifi_ssid = if auth_mode == AuthMode::Wireless {
        Some(CAMPUS_WIFI_SSID.to_string())
    } else {
        None
    };

    Ok(LoginCredentials {
        username,
        password,
        server_ip,
        client_ip,
        mac: adapter.mac_bytes,
        hostname: local_hostname(),
        primary_dns: Ipv4Addr::new(114, 114, 114, 114),
        adapter_num: 0x02,
        ipv6_enabled,
        client_ipv6,
        auth_mode,
        is_wifi_adapter: adapter.is_wifi,
        portal_url: None,
        wifi_ssid,
        if_index: adapter.if_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netcheck::BoxFuture as NetBoxFuture;
    use crate::protocol::{BoxFuture as ProtoBoxFuture, LoginSessionInfo};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockProvider {
        port_busy: Arc<AtomicBool>,
        login_calls: Arc<AtomicUsize>,
        keepalive_calls: Arc<AtomicUsize>,
        logout_calls: Arc<AtomicUsize>,
    }

    impl AuthProvider for MockProvider {
        fn name(&self) -> &'static str {
            "MockDrcom"
        }
        fn login<'a>(
            &'a mut self,
            creds: &'a LoginCredentials,
        ) -> ProtoBoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
            Box::pin(async move {
                self.login_calls.fetch_add(1, Ordering::SeqCst);
                if self.port_busy.load(Ordering::SeqCst) {
                    return Err(ProtocolError::PortInUse(61440));
                }
                Ok(LoginSessionInfo {
                    server_ip: creds.server_ip,
                    client_ip: creds.client_ip,
                    server_ipv6: None,
                    mode_label: "Mock".to_string(),
                })
            })
        }
        fn keepalive_tick<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async move {
                self.keepalive_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
        fn logout<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async move {
                self.logout_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    struct MockNetChecker {
        online: Arc<AtomicBool>,
        current_ip: Arc<std::sync::Mutex<String>>,
    }

    impl MockNetChecker {
        fn new(online: Arc<AtomicBool>, ip: &str) -> Self {
            Self {
                online,
                current_ip: Arc::new(std::sync::Mutex::new(ip.to_string())),
            }
        }
    }

    impl NetChecker for MockNetChecker {
        fn active_adapters(&self) -> Vec<NetworkAdapterInfo> {
            let ip = self.current_ip.lock().unwrap().clone();
            vec![NetworkAdapterInfo {
                name: "以太网".to_string(),
                description: "Mock Ethernet".to_string(),
                if_type: 6,
                if_index: 0,
                ipv4: Some(ip),
                ipv6: None,
                mac: "00:01:02:03:04:05".to_string(),
                mac_bytes: [0, 1, 2, 3, 4, 5],
                is_ethernet: true,
                is_wifi: false,
                is_virtual: false,
            }]
        }

        fn probe_http(&self) -> NetBoxFuture<'_, ProbeResult> {
            Box::pin(async move {
                if self.online.load(Ordering::SeqCst) {
                    ProbeResult {
                        kind: ProbeKind::Online,
                        latency_ms: Some(12),
                        detail: "OK".to_string(),
                        portal_url: None,
                    }
                } else {
                    ProbeResult {
                        kind: ProbeKind::Portal,
                        latency_ms: Some(8),
                        detail: "Portal".to_string(),
                        portal_url: None,
                    }
                }
            })
        }
    }

    fn dummy_creds() -> LoginCredentials {
        LoginCredentials {
            username: "202600000001".to_string(),
            password: "pw".to_string(),
            server_ip: Ipv4Addr::new(192, 168, 255, 249),
            client_ip: Ipv4Addr::new(10, 6, 25, 21),
            mac: [0, 1, 2, 3, 4, 5],
            hostname: "TEST-HOST".to_string(),
            primary_dns: Ipv4Addr::new(114, 114, 114, 114),
            adapter_num: 0x02,
            ipv6_enabled: false,
            client_ipv6: None,
            auth_mode: AuthMode::Wired,
            is_wifi_adapter: false,
            portal_url: None,
            wifi_ssid: None,
            if_index: 0,
        }
    }

    #[tokio::test]
    async fn login_probe_online_and_logout_flow() {
        let port_busy = Arc::new(AtomicBool::new(false));
        let online = Arc::new(AtomicBool::new(true));
        let login_calls = Arc::new(AtomicUsize::new(0));
        let keepalive_calls = Arc::new(AtomicUsize::new(0));
        let logout_calls = Arc::new(AtomicUsize::new(0));

        let mgr = ConnectionManager::spawn_with_options(
            MockProvider {
                port_busy: port_busy.clone(),
                login_calls: login_calls.clone(),
                keepalive_calls: keepalive_calls.clone(),
                logout_calls: logout_calls.clone(),
            },
            MockNetChecker::new(online.clone(), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 2,
                interval: Duration::from_millis(10),
                initial_keepalive_delay: Duration::from_millis(10),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Online);
        assert_eq!(login_calls.load(Ordering::SeqCst), 1);
        assert!(keepalive_calls.load(Ordering::SeqCst) >= 1);

        mgr.send(ManagerCmd::Logout).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap2 = mgr.get_snapshot().await;
        assert_eq!(snap2.state, ConnectionState::Disconnected);
        assert_eq!(logout_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn port_conflict_transitions_to_port_conflict_state() {
        let mgr = ConnectionManager::spawn(
            MockProvider {
                port_busy: Arc::new(AtomicBool::new(true)),
                login_calls: Arc::new(AtomicUsize::new(0)),
                keepalive_calls: Arc::new(AtomicUsize::new(0)),
                logout_calls: Arc::new(AtomicUsize::new(0)),
            },
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21"),
            NoopSink,
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::PortConflict);
        assert!(snap.last_error.unwrap_or_default().contains("61440"));
    }

    struct FlakyIpRecordingProvider {
        fail_first: Arc<AtomicBool>,
        seen_ips: Arc<std::sync::Mutex<Vec<Ipv4Addr>>>,
    }

    impl AuthProvider for FlakyIpRecordingProvider {
        fn name(&self) -> &'static str {
            "FlakyIpMock"
        }
        fn login<'a>(
            &'a mut self,
            creds: &'a LoginCredentials,
        ) -> ProtoBoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
            Box::pin(async move {
                self.seen_ips.lock().unwrap().push(creds.client_ip);
                if self.fail_first.swap(false, Ordering::SeqCst) {
                    return Err(ProtocolError::Timeout);
                }
                Ok(LoginSessionInfo {
                    server_ip: creds.server_ip,
                    client_ip: creds.client_ip,
                    server_ipv6: None,
                    mode_label: "Mock".to_string(),
                })
            })
        }
        fn keepalive_tick<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
        fn logout<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn reconnect_refreshes_adapter_ipv4_before_retry() {
        let seen_ips = Arc::new(std::sync::Mutex::new(Vec::new()));
        let net = MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21");
        let ip_ref = net.current_ip.clone();

        let mgr = ConnectionManager::spawn_with_options(
            FlakyIpRecordingProvider {
                fail_first: Arc::new(AtomicBool::new(true)),
                seen_ips: seen_ips.clone(),
            },
            net,
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 2,
                interval: Duration::from_millis(10),
                initial_keepalive_delay: Duration::from_millis(10),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: Some("以太网".to_string()),
        })
        .await
        .unwrap();

        // First attempt fails with Timeout and schedules 3s backoff
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mgr.get_snapshot().await.state, ConnectionState::Reconnecting);

        // Simulate DHCP giving the adapter a new IPv4 before the retry fires
        *ip_ref.lock().unwrap() = "10.6.25.99".to_string();

        // Advance virtual time past the 3s backoff + 1s ui_tick
        tokio::time::sleep(Duration::from_secs(5)).await;

        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Online);
        assert_eq!(snap.client_ip.as_deref(), Some("10.6.25.99"));
        assert_eq!(
            *seen_ips.lock().unwrap(),
            vec![Ipv4Addr::new(10, 6, 25, 21), Ipv4Addr::new(10, 6, 25, 99)]
        );
    }

    #[tokio::test]
    async fn wireless_login_and_logout_emit_no_wired_protocol_logs() {
        let port_busy = Arc::new(AtomicBool::new(false));
        let online = Arc::new(AtomicBool::new(true));
        let login_calls = Arc::new(AtomicUsize::new(0));
        let keepalive_calls = Arc::new(AtomicUsize::new(0));
        let logout_calls = Arc::new(AtomicUsize::new(0));

        let mgr = ConnectionManager::spawn_with_options(
            MockProvider {
                port_busy,
                login_calls: login_calls.clone(),
                keepalive_calls: keepalive_calls.clone(),
                logout_calls: logout_calls.clone(),
            },
            MockNetChecker::new(online, "10.0.0.10"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 2,
                interval: Duration::from_millis(10),
                initial_keepalive_delay: Duration::from_millis(10),
                ..ProbePolicy::default()
            },
        );

        let mut creds = dummy_creds();
        creds.auth_mode = AuthMode::Wireless;
        creds.is_wifi_adapter = true;
        creds.wifi_ssid = Some(CAMPUS_WIFI_SSID.to_string());

        mgr.send(ManagerCmd::Login {
            creds,
            auto_reconnect: true,
            adapter_name: "WLAN".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Online);
        assert_eq!(login_calls.load(Ordering::SeqCst), 1);
        assert_eq!(keepalive_calls.load(Ordering::SeqCst), 0);
        assert!(snap.last_heartbeat_at.is_none());

        mgr.send(ManagerCmd::Logout).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap2 = mgr.get_snapshot().await;
        assert_eq!(snap2.state, ConnectionState::Disconnected);
        assert_eq!(snap2.status_text, "已停止保活");
        assert_eq!(logout_calls.load(Ordering::SeqCst), 0);

        let logs = mgr.get_logs().await;
        assert!(logs.iter().any(|l| l.contains("已停止无线后台保活")));
        for line in &logs {
            assert!(
                !line.contains("0xff") && !line.contains("0x07") && !line.contains("61440"),
                "unexpected wired protocol token in wireless log: {line}"
            );
        }
    }

    struct FlakyKeepaliveProvider {
        fail_queue: Arc<std::sync::Mutex<VecDeque<bool>>>,
    }

    impl AuthProvider for FlakyKeepaliveProvider {
        fn name(&self) -> &'static str {
            "FlakyKeepaliveMock"
        }
        fn login<'a>(
            &'a mut self,
            creds: &'a LoginCredentials,
        ) -> ProtoBoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
            Box::pin(async move {
                Ok(LoginSessionInfo {
                    server_ip: creds.server_ip,
                    client_ip: creds.client_ip,
                    server_ipv6: None,
                    mode_label: "Mock".to_string(),
                })
            })
        }
        fn keepalive_tick<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async move {
                let should_fail = self.fail_queue.lock().unwrap().pop_front().unwrap_or(false);
                if should_fail {
                    Err(ProtocolError::TimeoutStage("心跳保活 (0xff)"))
                } else {
                    Ok(())
                }
            })
        }
        fn logout<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn wired_keepalive_tolerates_transient_failures_before_reconnecting() {
        // Sequence of keepalive results:
        // initial keepalive: ok (false)
        // tick 1: fail (true) -> 1/3, stay Online
        // tick 2: fail (true) -> 2/3, stay Online
        // tick 3: ok (false)  -> reset counter to 0
        // tick 4: fail (true) -> 1/3, stay Online
        // tick 5: fail (true) -> 2/3, stay Online
        // tick 6: fail (true) -> 3/3 -> Reconnecting
        let fail_queue = Arc::new(std::sync::Mutex::new(VecDeque::from([
            false, true, true, false, true, true, true,
        ])));

        let mgr = ConnectionManager::spawn_with_options(
            FlakyKeepaliveProvider {
                fail_queue: fail_queue.clone(),
            },
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                keepalive_interval: Duration::from_millis(40),
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        // Wait until first two failures and reset have happened (~180ms), still Online
        tokio::time::sleep(Duration::from_millis(190)).await;
        let snap_mid = mgr.get_snapshot().await;
        assert_eq!(snap_mid.state, ConnectionState::Online);

        // Wait until the next 3 consecutive failures fire (~180ms more)
        tokio::time::sleep(Duration::from_millis(180)).await;
        let snap_end = mgr.get_snapshot().await;
        assert_eq!(snap_end.state, ConnectionState::Reconnecting);
        let logs = mgr.get_logs().await;
        assert!(logs.iter().any(|l| l.contains("心跳异常 (1/3)")));
        assert!(logs.iter().any(|l| l.contains("心跳异常 (2/3)")));
        assert!(logs.iter().any(|l| l.contains("心跳异常 (3/3)")));
    }

    #[tokio::test]
    async fn wired_logout_while_reconnecting_logs_stop_not_ac_confirmed() {
        let mgr = ConnectionManager::spawn_with_options(
            FlakyIpRecordingProvider {
                fail_first: Arc::new(AtomicBool::new(true)),
                seen_ips: Arc::new(std::sync::Mutex::new(Vec::new())),
            },
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mgr.get_snapshot().await.state, ConnectionState::Reconnecting);

        mgr.send(ManagerCmd::Logout).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Disconnected);
        let logs = mgr.get_logs().await;
        assert!(logs.iter().any(|l| l.contains("已停止自动重连并释放本地会话")));
        assert!(!logs.iter().any(|l| l.contains("AC 已确认注销")));
    }

    struct RejectingProvider;
    impl AuthProvider for RejectingProvider {
        fn name(&self) -> &'static str {
            "RejectingMock"
        }
        fn login<'a>(
            &'a mut self,
            _creds: &'a LoginCredentials,
        ) -> ProtoBoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
            Box::pin(async {
                Err(ProtocolError::Rejected {
                    code: 0x05,
                    message: "密码错误或账号欠费".to_string(),
                })
            })
        }
        fn keepalive_tick<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
        fn logout<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn rejected_login_stops_auto_reconnect() {
        let mgr = ConnectionManager::spawn_with_options(
            RejectingProvider,
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(60)).await;
        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Disconnected);
        assert_eq!(snap.status_text, "认证被拒绝");
        assert!(snap.last_error.unwrap_or_default().contains("密码错误"));
        let logs = mgr.get_logs().await;
        assert!(logs.iter().any(|l| l.contains("已停止自动重连")));
    }

    #[tokio::test]
    async fn system_resume_triggers_immediate_reconnect_when_offline() {
        let online = Arc::new(AtomicBool::new(true));
        let login_calls = Arc::new(AtomicUsize::new(0));
        let keepalive_calls = Arc::new(AtomicUsize::new(0));
        let logout_calls = Arc::new(AtomicUsize::new(0));

        let mgr = ConnectionManager::spawn_with_options(
            MockProvider {
                port_busy: Arc::new(AtomicBool::new(false)),
                login_calls: login_calls.clone(),
                keepalive_calls,
                logout_calls,
            },
            MockNetChecker::new(online.clone(), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 2,
                interval: Duration::from_millis(10),
                initial_keepalive_delay: Duration::from_millis(10),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(mgr.get_snapshot().await.state, ConnectionState::Online);
        assert_eq!(login_calls.load(Ordering::SeqCst), 1);

        // Simulate sleep -> offline -> resume
        online.store(false, Ordering::SeqCst);
        mgr.send(ManagerCmd::SystemResumed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Back online before 1s ui_tick triggers immediate reconnect
        online.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1250)).await;

        assert_eq!(mgr.get_snapshot().await.state, ConnectionState::Online);
        assert!(login_calls.load(Ordering::SeqCst) >= 2);
    }

    struct ReleaseTrackingProvider {
        logout_calls: Arc<AtomicUsize>,
        release_calls: Arc<AtomicUsize>,
    }

    impl AuthProvider for ReleaseTrackingProvider {
        fn name(&self) -> &'static str {
            "ReleaseTrackingMock"
        }
        fn login<'a>(
            &'a mut self,
            creds: &'a LoginCredentials,
        ) -> ProtoBoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
            Box::pin(async move {
                Ok(LoginSessionInfo {
                    server_ip: creds.server_ip,
                    client_ip: creds.client_ip,
                    server_ipv6: None,
                    mode_label: "Mock".to_string(),
                })
            })
        }
        fn keepalive_tick<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
        fn logout<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async move {
                self.logout_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
        fn release_local(&mut self) {
            self.release_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn shutdown_releases_local_without_sending_logout() {
        let logout_calls = Arc::new(AtomicUsize::new(0));
        let release_calls = Arc::new(AtomicUsize::new(0));
        let mgr = ConnectionManager::spawn_with_options(
            ReleaseTrackingProvider {
                logout_calls: logout_calls.clone(),
                release_calls: release_calls.clone(),
            },
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
        );

        let (tx, rx) = oneshot::channel();
        mgr.send(ManagerCmd::Shutdown(tx)).await.unwrap();
        rx.await.unwrap();
        assert_eq!(release_calls.load(Ordering::SeqCst), 1);
        assert_eq!(logout_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn login_presets_active_mode_and_logout_clears_it() {
        let mgr = ConnectionManager::spawn_with_options(
            FlakyIpRecordingProvider {
                fail_first: Arc::new(AtomicBool::new(true)),
                seen_ips: Arc::new(std::sync::Mutex::new(Vec::new())),
            },
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.0.0.10"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
        );

        let mut creds = dummy_creds();
        creds.auth_mode = AuthMode::Wireless;
        creds.is_wifi_adapter = true;
        mgr.send(ManagerCmd::Login {
            creds,
            auto_reconnect: true,
            adapter_name: "WLAN".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap1 = mgr.get_snapshot().await;
        assert_eq!(snap1.state, ConnectionState::Reconnecting);
        assert_eq!(snap1.active_mode.as_deref(), Some("无线 ePortal"));

        mgr.send(ManagerCmd::Logout).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap2 = mgr.get_snapshot().await;
        assert_eq!(snap2.state, ConnectionState::Disconnected);
        assert!(snap2.active_mode.is_none());
    }

    #[tokio::test]
    async fn portal_probe_triggers_immediate_reconnect_without_waiting_two_strikes() {
        let online = Arc::new(AtomicBool::new(true));
        let login_calls = Arc::new(AtomicUsize::new(0));
        let keepalive_calls = Arc::new(AtomicUsize::new(0));
        let logout_calls = Arc::new(AtomicUsize::new(0));
        let net = MockNetChecker::new(online.clone(), "10.6.25.21");
        let snapshot = Arc::new(RwLock::new(ClientSnapshot::default()));
        let logs = Arc::new(RwLock::new(VecDeque::with_capacity(300)));
        let mut actor = ManagerActor {
            provider: Mutex::new(MockProvider {
                port_busy: Arc::new(AtomicBool::new(false)),
                login_calls: login_calls.clone(),
                keepalive_calls,
                logout_calls: logout_calls.clone(),
            }),
            net_checker: net,
            sink: NoopSink,
            snapshot: snapshot.clone(),
            logs: logs.clone(),
            log_file: None,
            probe_policy: ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
            active_creds: None,
            last_auth_mode: None,
            selected_adapter: None,
            auto_reconnect: true,
            online_since: None,
            consecutive_probe_failures: 0,
            consecutive_keepalive_failures: 0,
            reconnect_attempt: 0,
            next_reconnect_at: None,
            last_wall_clock: SystemTime::now(),
            total_reconnects: 0,
            is_reconnecting_login: false,
        };

        actor
            .handle_cmd(ManagerCmd::Login {
                creds: dummy_creds(),
                auto_reconnect: true,
                adapter_name: "以太网".to_string(),
                selected_adapter: None,
            })
            .await;
        assert_eq!(snapshot.read().await.state, ConnectionState::Online);
        assert_eq!(login_calls.load(Ordering::SeqCst), 1);

        // Switch mock probe to return Portal (redirect), single on_probe_tick must trigger Reconnecting immediately
        online.store(false, Ordering::SeqCst);
        actor.on_probe_tick().await;
        assert_eq!(snapshot.read().await.state, ConnectionState::Reconnecting);
        assert_eq!(logout_calls.load(Ordering::SeqCst), 1);
        assert!(logs
            .read()
            .await
            .iter()
            .any(|l| l.contains("检测到校园网门户拦截 (Portal)")));
    }

    #[test]
    fn pick_adapter_skips_virtual_and_vpn_unless_explicitly_selected() {
        let radmin = NetworkAdapterInfo {
            name: "Radmin VPN".to_string(),
            description: "Famatech Radmin VPN Ethernet Adapter".to_string(),
            if_type: 6,
            if_index: 12,
            ipv4: Some("26.156.160.130".to_string()),
            ipv6: None,
            mac: "02:50:41:00:00:01".to_string(),
            mac_bytes: [0x02, 0x50, 0x41, 0x00, 0x00, 0x01],
            is_ethernet: true,
            is_wifi: false,
            is_virtual: true,
        };
        let physical = NetworkAdapterInfo {
            name: "以太网".to_string(),
            description: "Realtek PCIe GbE Family Controller".to_string(),
            if_type: 6,
            if_index: 5,
            ipv4: Some("10.6.25.45".to_string()),
            ipv6: None,
            mac: "AA:BB:CC:DD:EE:FF".to_string(),
            mac_bytes: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            is_ethernet: true,
            is_wifi: false,
            is_virtual: false,
        };

        assert!(pick_adapter_for_mode(&[radmin.clone()], None, AuthMode::Wired).is_none());

        let both = [radmin.clone(), physical.clone()];
        let auto_picked = pick_adapter_for_mode(&both, None, AuthMode::Wired).unwrap();
        assert_eq!(auto_picked.name, "以太网");

        let manual_picked =
            pick_adapter_for_mode(&both, Some("Radmin VPN"), AuthMode::Wired).unwrap();
        assert_eq!(manual_picked.name, "Radmin VPN");
    }

    #[tokio::test]
    async fn probe_failure_does_not_reconnect_when_auto_reconnect_disabled() {
        let mgr = ConnectionManager::spawn_with_options(
            MockProvider {
                port_busy: Arc::new(AtomicBool::new(false)),
                login_calls: Arc::new(AtomicUsize::new(0)),
                keepalive_calls: Arc::new(AtomicUsize::new(0)),
                logout_calls: Arc::new(AtomicUsize::new(0)),
            },
            MockNetChecker::new(Arc::new(AtomicBool::new(false)), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 1,
                interval: Duration::from_millis(5),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: false,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Disconnected);
        assert_eq!(snap.status_text, "外网探测未通过");
    }

    struct KeepaliveRejectProvider;
    impl AuthProvider for KeepaliveRejectProvider {
        fn name(&self) -> &'static str {
            "KeepaliveRejectMock"
        }
        fn login<'a>(
            &'a mut self,
            creds: &'a LoginCredentials,
        ) -> ProtoBoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
            Box::pin(async move {
                Ok(LoginSessionInfo {
                    server_ip: creds.server_ip,
                    client_ip: creds.client_ip,
                    server_ipv6: None,
                    mode_label: "Mock".to_string(),
                })
            })
        }
        fn keepalive_tick<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async {
                Err(ProtocolError::Rejected {
                    code: 0x05,
                    message: "账号已被踢出".to_string(),
                })
            })
        }
        fn logout<'a>(&'a mut self) -> ProtoBoxFuture<'a, Result<(), ProtocolError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn initial_keepalive_rejected_stops_login_immediately() {
        let mgr = ConnectionManager::spawn_with_options(
            KeepaliveRejectProvider,
            MockNetChecker::new(Arc::new(AtomicBool::new(true)), "10.6.25.21"),
            NoopSink,
            None,
            ProbePolicy {
                max_attempts: 2,
                interval: Duration::from_millis(10),
                initial_keepalive_delay: Duration::from_millis(5),
                ..ProbePolicy::default()
            },
        );

        mgr.send(ManagerCmd::Login {
            creds: dummy_creds(),
            auto_reconnect: true,
            adapter_name: "以太网".to_string(),
            selected_adapter: None,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap = mgr.get_snapshot().await;
        assert_eq!(snap.state, ConnectionState::Disconnected);
        assert_eq!(snap.status_text, "认证被拒绝");
        assert!(snap.active_mode.is_none());
    }
}
