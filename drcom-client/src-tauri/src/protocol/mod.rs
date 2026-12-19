pub mod drcom0x;
pub mod dual;
pub mod eportal;

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("UDP 端口 {0} 已被占用（可能官方 Dr.COM 客户端正在运行，请先退出官方客户端）")]
    PortInUse(u16),
    #[error("网络 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("认证超时（服务器无响应）")]
    Timeout,
    #[error("{0}超时（服务器无响应）")]
    TimeoutStage(&'static str),
    #[error("服务器拒绝认证 (0x{code:02x}): {message}")]
    Rejected { code: u8, message: String },
    #[error("无效的协议报文: {0}")]
    InvalidPacket(String),
    #[error("当前未登录")]
    NotLoggedIn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    Wired,
    #[serde(alias = "auto")]
    Wireless,
}

impl Default for AuthMode {
    fn default() -> Self {
        Self::Wireless
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginCredentials {
    pub username: String,
    pub password: String,
    pub server_ip: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub hostname: String,
    pub primary_dns: Ipv4Addr,
    pub adapter_num: u8,
    pub ipv6_enabled: bool,
    pub client_ipv6: Option<Ipv6Addr>,
    pub auth_mode: AuthMode,
    pub is_wifi_adapter: bool,
    pub portal_url: Option<String>,
    pub wifi_ssid: Option<String>,
    #[serde(default)]
    pub if_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginSessionInfo {
    pub server_ip: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub server_ipv6: Option<String>,
    pub mode_label: String,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction for campus network authentication providers (Dr.COM 0x wired, wireless ePortal).
pub trait AuthProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn login<'a>(
        &'a mut self,
        creds: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<LoginSessionInfo, ProtocolError>>;
    fn keepalive_tick<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>>;
    fn logout<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>>;
    fn release_local(&mut self) {}
}
