use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProbeKind {
    Online,
    Portal,
    NoInternet,
    NoIp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub kind: ProbeKind,
    pub latency_ms: Option<u64>,
    pub detail: String,
    pub portal_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub description: String,
    pub if_type: u32,
    #[serde(default)]
    pub if_index: u32,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub mac: String,
    pub mac_bytes: [u8; 6],
    pub is_ethernet: bool,
    pub is_wifi: bool,
    #[serde(default)]
    pub is_virtual: bool,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait NetChecker: Send + Sync {
    fn probe_http(&self) -> BoxFuture<'_, ProbeResult>;
    fn active_adapters(&self) -> Vec<NetworkAdapterInfo>;
}

pub struct RealNetChecker {
    client: reqwest::Client,
}

impl Default for RealNetChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl RealNetChecker {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    async fn probe_single(&self, url: &str, expect_204: bool, is_fallback: bool) -> ProbeResult {
        let t0 = Instant::now();
        let resp = self.client.get(url).send().await;

        match resp {
            Ok(r) => {
                let ms = t0.elapsed().as_millis() as u64;
                let status = r.status();
                if status.is_redirection() {
                    let portal_url = r
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    return ProbeResult {
                        kind: ProbeKind::Portal,
                        latency_ms: Some(ms),
                        detail: format!("HTTP {} 重定向（门户拦截）", status.as_u16()),
                        portal_url,
                    };
                }
                if expect_204 && status.as_u16() == 204 {
                    return ProbeResult {
                        kind: ProbeKind::Online,
                        latency_ms: Some(ms),
                        detail: "外网 HTTP 探测通过（备用节点）".to_string(),
                        portal_url: None,
                    };
                }
                let body = r.text().await.unwrap_or_default();
                if !expect_204 && status.is_success() && body.contains("Microsoft") {
                    ProbeResult {
                        kind: ProbeKind::Online,
                        latency_ms: Some(ms),
                        detail: if is_fallback {
                            "外网 HTTP 探测通过（备用节点）".to_string()
                        } else {
                            "外网 HTTP 探测通过".to_string()
                        },
                        portal_url: None,
                    }
                } else if body.to_lowercase().contains("<html") || body.contains("Dr.COM") {
                    ProbeResult {
                        kind: ProbeKind::Portal,
                        latency_ms: Some(ms),
                        detail: "被校园网认证门户拦截".to_string(),
                        portal_url: extract_meta_refresh(&body),
                    }
                } else {
                    ProbeResult {
                        kind: ProbeKind::NoInternet,
                        latency_ms: Some(ms),
                        detail: format!("非预期响应 HTTP {}", status.as_u16()),
                        portal_url: None,
                    }
                }
            }
            Err(e) => ProbeResult {
                kind: ProbeKind::NoInternet,
                latency_ms: None,
                detail: format!("探测失败: {e}"),
                portal_url: None,
            },
        }
    }
}

impl NetChecker for RealNetChecker {
    fn active_adapters(&self) -> Vec<NetworkAdapterInfo> {
        list_active_adapters()
    }

    fn probe_http(&self) -> BoxFuture<'_, ProbeResult> {
        Box::pin(async move {
            let adapters = list_active_adapters();
            if !adapters.iter().any(|a| a.ipv4.is_some()) {
                return ProbeResult {
                    kind: ProbeKind::NoIp,
                    latency_ms: None,
                    detail: "未检测到有效 IPv4 地址".to_string(),
                    portal_url: None,
                };
            }

            let primary = self
                .probe_single("http://www.msftconnecttest.com/connecttest.txt", false, false)
                .await;
            if primary.kind != ProbeKind::NoInternet {
                return primary;
            }

            for fallback_url in [
                "http://connect.rom.miui.com/generate_204",
                "http://connectivitycheck.platform.hicloud.com/generate_204",
            ] {
                let res = self.probe_single(fallback_url, true, true).await;
                if res.kind != ProbeKind::NoInternet {
                    return res;
                }
            }

            primary
        })
    }
}

/// Enumerate active non-loopback network adapters using Windows IP Helper API.
pub fn list_active_adapters() -> Vec<NetworkAdapterInfo> {
    let mut size: u32 = 16384;
    let mut buf = vec![0u8; size as usize];

    let flags = GAA_FLAG_INCLUDE_PREFIX;
    let mut ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        )
    };
    if ret == ERROR_BUFFER_OVERFLOW {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
    }
    if ret != 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !ptr.is_null() {
        let a = unsafe { &*ptr };
        // IfType 24 = loopback; only keep up interfaces with 6-byte MAC
        if a.IfType != 24 && a.OperStatus == IfOperStatusUp && a.PhysicalAddressLength == 6 {
            let mut mac_bytes = [0u8; 6];
            mac_bytes.copy_from_slice(&a.PhysicalAddress[..6]);
            let mac = mac_bytes
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":");

            let name = pwstr_to_string(a.FriendlyName);
            let description = pwstr_to_string(a.Description);

            let mut ipv4: Option<String> = None;
            let mut ipv6: Option<String> = None;
            let mut uptr = a.FirstUnicastAddress;
            while !uptr.is_null() {
                let ua = unsafe { &*uptr };
                if !ua.Address.lpSockaddr.is_null() {
                    let family = unsafe { (*ua.Address.lpSockaddr).sa_family };
                    if family == AF_INET {
                        let sin = unsafe { &*(ua.Address.lpSockaddr as *const SOCKADDR_IN) };
                        let octets = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
                        let ip = Ipv4Addr::from(octets);
                        if !ip.is_link_local() && !ip.is_loopback() && ipv4.is_none() {
                            ipv4 = Some(ip.to_string());
                        }
                    } else if family == AF_INET6 {
                        let sin6 = unsafe { &*(ua.Address.lpSockaddr as *const SOCKADDR_IN6) };
                        let octets = unsafe { sin6.sin6_addr.u.Byte };
                        let ip6 = Ipv6Addr::from(octets);
                        // Prefer global unicast (2000::/3) over link-local
                        if !ip6.is_loopback() && !ip6.is_unicast_link_local() && ipv6.is_none() {
                            ipv6 = Some(ip6.to_string());
                        }
                    }
                }
                uptr = ua.Next;
            }

            if ipv4.is_some() || ipv6.is_some() {
                let is_ethernet = a.IfType == 6; // IF_TYPE_ETHERNET_CSMACD
                let is_wifi = a.IfType == 71; // IF_TYPE_IEEE80211
                let is_virtual = is_virtual_adapter(&name, &description, ipv4.as_deref());
                let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
                out.push(NetworkAdapterInfo {
                    name,
                    description,
                    if_type: a.IfType,
                    if_index,
                    ipv4,
                    ipv6,
                    mac,
                    mac_bytes,
                    is_ethernet,
                    is_wifi,
                    is_virtual,
                });
            }
        }
        ptr = a.Next;
    }

    // Sort physical adapters first (ethernet then Wi-Fi), virtual/VPN/tethering adapters last
    out.sort_by_key(|a| (a.is_virtual, !a.is_ethernet, !a.is_wifi, a.name.clone()));
    out
}

/// Detect VPN, tunnel, VM, Bluetooth, or USB-tethering (Remote NDIS) adapters
/// that Windows often reports as `IF_TYPE_ETHERNET_CSMACD` (IfType = 6).
pub fn is_virtual_adapter(name: &str, description: &str, ipv4: Option<&str>) -> bool {
    const KEYWORDS: &[&str] = &[
        "radmin",
        "tap-windows",
        "tap-win",
        "wintun",
        "wireguard",
        "zerotier",
        "tailscale",
        "openvpn",
        "clash",
        "mihomo",
        "meta tunnel",
        "sing-box",
        "tunnel",
        "vpn",
        "vmware",
        "virtualbox",
        "vbox",
        "hyper-v",
        "vethernet",
        "virtual",
        "remote ndis",
        "rndis",
        "bluetooth",
        "蓝牙",
        "npcap",
        "loopback",
        "teredo",
        "isatap",
        "6to4",
        "sangfor",
        "easyconnect",
        "hamachi",
    ];
    let name_low = name.to_lowercase();
    let desc_low = description.to_lowercase();
    if KEYWORDS
        .iter()
        .any(|kw| name_low.contains(kw) || desc_low.contains(kw))
    {
        return true;
    }
    if let Some(ip_str) = ipv4 {
        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
            let octets = ip.octets();
            // 198.18.0.0/15 is commonly used by Clash/Meta TUN Fake-IP
            if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                return true;
            }
        }
    }
    false
}

fn extract_meta_refresh(html: &str) -> Option<String> {
    let low = html.to_lowercase();
    let idx = low.find("http://").or_else(|| low.find("https://"))?;
    let rest = &html[idx..];
    let end = rest
        .find(|c: char| matches!(c, '"' | '\'' | '<' | '>' | ' ' | '\r' | '\n'))
        .unwrap_or(rest.len());
    let url = &rest[..end];
    if url.len() > 10 {
        Some(url.to_string())
    } else {
        None
    }
}

pub fn local_hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "DESKTOP-XSYU".to_string())
}

fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_virtual_vpn_and_tethering_adapters() {
        assert!(!is_virtual_adapter(
            "以太网",
            "Realtek PCIe GbE Family Controller",
            Some("10.6.25.45")
        ));
        assert!(!is_virtual_adapter(
            "WLAN",
            "Intel(R) Wi-Fi 6 AX201",
            Some("10.10.1.23")
        ));

        assert!(is_virtual_adapter(
            "Radmin VPN",
            "Famatech Radmin VPN Ethernet Adapter",
            Some("26.156.160.130")
        ));
        assert!(is_virtual_adapter(
            "Meta",
            "Meta Tunnel",
            Some("198.18.0.1")
        ));
        assert!(is_virtual_adapter(
            "以太网 3",
            "Remote NDIS based Internet Sharing Device",
            Some("192.168.42.10")
        ));
        assert!(is_virtual_adapter(
            "VMware Network Adapter VMnet8",
            "VMware Virtual Ethernet Adapter",
            Some("192.168.100.1")
        ));
        assert!(is_virtual_adapter(
            "vEthernet (Default Switch)",
            "Hyper-V Virtual Ethernet Adapter",
            Some("172.22.144.1")
        ));
        assert!(is_virtual_adapter(
            "Tailscale",
            "Tailscale Tunnel",
            Some("100.64.0.5")
        ));
        assert!(is_virtual_adapter(
            "Custom Adapter",
            "Generic NIC",
            Some("198.19.0.1")
        ));
    }
}
