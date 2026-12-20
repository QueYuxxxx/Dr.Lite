use super::{AuthProvider, BoxFuture, LoginCredentials, LoginSessionInfo, ProtocolError};
use crate::wifi;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_PORT: u16 = 801;
const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalEndpoint {
    pub host: String,
    pub port: u16,
    pub ac_name: String,
    pub query_ip: String,
    pub query_mac: String,
}

pub fn parse_portal_url(portal_url: Option<&str>, fallback_host: Ipv4Addr) -> PortalEndpoint {
    let mut ep = PortalEndpoint {
        host: fallback_host.to_string(),
        port: DEFAULT_PORT,
        ac_name: String::new(),
        query_ip: String::new(),
        query_mac: String::new(),
    };
    let Some(raw) = portal_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return ep;
    };
    let Ok(url) = reqwest::Url::parse(raw) else {
        return ep;
    };
    if let Some(h) = url.host_str() {
        ep.host = h.to_string();
    }
    if let Some(p) = url.port() {
        ep.port = p;
    }
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "wlanacname" | "acname" | "nasname" if ep.ac_name.is_empty() => {
                ep.ac_name = v.into_owned();
            }
            "wlanuserip" | "userip" | "uaddress" | "ip" if ep.query_ip.is_empty() => {
                ep.query_ip = v.into_owned();
            }
            "usermac" | "mac" if ep.query_mac.is_empty() => {
                ep.query_mac = v.into_owned();
            }
            _ => {}
        }
    }
    ep
}

/// Extract a captive-portal redirect URL from an intercepted HTML/JS body.
pub fn sniff_portal_url_from_html(body: &str) -> Option<String> {
    let low = body.to_lowercase();
    for marker in [
        "location.href",
        "location.replace",
        "window.location",
        "url=",
        "action=",
        "http://",
        "https://",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = low[search_from..].find(marker) {
            let start = search_from + rel;
            let rest = &body[start..];
            if let Some(http_rel) = rest.to_lowercase().find("http://").or_else(|| rest.to_lowercase().find("https://")) {
                let url_slice = &rest[http_rel..];
                let end = url_slice
                    .find(|c: char| matches!(c, '"' | '\'' | '<' | '>' | ' ' | '\r' | '\n' | ';' | ')'))
                    .unwrap_or(url_slice.len());
                let candidate = url_slice[..end].trim();
                if candidate.len() > 10 && reqwest::Url::parse(candidate).is_ok() {
                    return Some(candidate.to_string());
                }
            }
            search_from = start + marker.len();
            if search_from >= body.len() {
                break;
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortalDiscovery {
    AlreadyOnline,
    Redirect(String),
    Unknown,
}

pub fn parse_jsonp_body(text: &str) -> Result<serde_json::Value, String> {
    let trimmed = text.trim();
    let payload = if let (Some(l), Some(r)) = (trimmed.find('('), trimmed.rfind(')')) {
        if l < r {
            &trimmed[l + 1..r]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    serde_json::from_str(payload).map_err(|e| format!("ePortal 返回非 JSON 内容: {e}"))
}

pub fn decode_b64_msg(msg: &str) -> String {
    if msg.is_empty() {
        return String::new();
    }
    let padded = match msg.len() % 4 {
        2 => format!("{msg}=="),
        3 => format!("{msg}="),
        _ => msg.to_string(),
    };
    if let Ok(raw) = B64.decode(padded.as_bytes()) {
        if let Ok(txt) = String::from_utf8(raw) {
            if !txt.is_empty() && txt.chars().all(|c| !c.is_control()) {
                return format!("{msg} ({txt})");
            }
        }
    }
    msg.to_string()
}

fn format_mac_dash(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

pub fn build_login_url(
    ep: &PortalEndpoint,
    username: &str,
    password: &str,
    ip: &str,
    mac: &str,
) -> Result<reqwest::Url, ProtocolError> {
    let cb = format!(
        "dr{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(1000)
    );
    let base = format!("http://{}:{}/eportal/", ep.host, ep.port);
    let mut url = reqwest::Url::parse(&base)
        .map_err(|e| ProtocolError::InvalidPacket(format!("无效的门户地址: {e}")))?;
    url.query_pairs_mut()
        .append_pair("c", "Portal")
        .append_pair("a", "login")
        .append_pair("callback", &cb)
        .append_pair("login_method", "1")
        .append_pair("user_account", username)
        .append_pair("user_password", password)
        .append_pair("wlan_user_ip", ip)
        .append_pair("wlan_user_mac", mac)
        .append_pair("wlan_ac_name", &ep.ac_name)
        .append_pair("jsVersion", "3.0");
    Ok(url)
}

pub struct EportalSession {
    client: reqwest::Client,
    last_endpoint: Option<PortalEndpoint>,
    last_ip: Option<String>,
    last_mac: Option<String>,
}

impl Default for EportalSession {
    fn default() -> Self {
        Self::new()
    }
}

impl EportalSession {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .user_agent(BROWSER_UA)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            last_endpoint: None,
            last_ip: None,
            last_mac: None,
        }
    }

    async fn discover_portal_url(&self) -> PortalDiscovery {
        let probes = [
            (
                "http://www.msftconnecttest.com/connecttest.txt",
                Some("Microsoft"),
                None,
            ),
            ("http://connect.rom.miui.com/generate_204", None, Some(204u16)),
            ("http://1.1.1.1/", None, None),
        ];
        for (probe_url, expect_body, expect_status) in probes {
            let Ok(resp) = self.client.get(probe_url).send().await else {
                continue;
            };
            let status = resp.status();
            if status.is_redirection() {
                if let Some(loc) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                {
                    return PortalDiscovery::Redirect(loc.to_string());
                }
            }
            if expect_status == Some(status.as_u16()) {
                return PortalDiscovery::AlreadyOnline;
            }
            if status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                if let Some(exp) = expect_body {
                    if body.contains(exp) {
                        return PortalDiscovery::AlreadyOnline;
                    }
                }
                if let Some(found) = sniff_portal_url_from_html(&body) {
                    return PortalDiscovery::Redirect(found);
                }
            }
        }
        PortalDiscovery::Unknown
    }

    async fn send_login_once(
        &self,
        ep: &PortalEndpoint,
        creds: &LoginCredentials,
        live_ip: &str,
        live_mac: &str,
        referer: Option<&str>,
    ) -> Result<(u16, Option<String>, String), String> {
        let url = build_login_url(ep, &creds.username, &creds.password, live_ip, live_mac)
            .map_err(|e| e.to_string())?;
        let mut req = self.client.get(url);
        if let Some(ref_url) = referer.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header(reqwest::header::REFERER, ref_url);
        }
        let resp = req.send().await.map_err(|e| format!("连接门户失败: {e}"))?;
        let http_status = resp.status().as_u16();
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp
            .text()
            .await
            .map_err(|e| format!("读取门户响应失败 (HTTP {http_status}): {e}"))?;
        Ok((http_status, location, text))
    }
}

impl AuthProvider for EportalSession {
    fn name(&self) -> &'static str {
        "Dr.COM ePortal (无线门户)"
    }

    fn login<'a>(
        &'a mut self,
        creds: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
        Box::pin(async move {
            if let Some(ref ssid) = creds.wifi_ssid {
                let ssid_owned = ssid.clone();
                let _ = tokio::task::spawn_blocking(move || wifi::connect_wifi(&ssid_owned)).await;
            }

            let live_ip = creds.client_ip.to_string();
            let live_mac = format_mac_dash(&creds.mac);

            let wifi_st = tokio::task::spawn_blocking(wifi::query_wifi_status)
                .await
                .unwrap_or_default();
            let portal_hint = match creds.portal_url.clone() {
                Some(u) => Some(u),
                None => match self.discover_portal_url().await {
                    PortalDiscovery::AlreadyOnline => {
                        self.last_endpoint = Some(parse_portal_url(None, creds.server_ip));
                        self.last_ip = Some(live_ip);
                        self.last_mac = Some(live_mac);
                        return Ok(LoginSessionInfo {
                            server_ip: creds.server_ip,
                            client_ip: creds.client_ip,
                            server_ipv6: creds.client_ipv6.map(|ip| ip.to_string()),
                            mode_label: "无线 ePortal".to_string(),
                        });
                    }
                    PortalDiscovery::Redirect(u) => Some(u),
                    PortalDiscovery::Unknown => None,
                },
            };
            let mut ep = parse_portal_url(portal_hint.as_deref(), creds.server_ip);

            let (mut http_status, mut location, mut text) = self
                .send_login_once(&ep, creds, &live_ip, &live_mac, portal_hint.as_deref())
                .await
                .map_err(|msg| {
                    ProtocolError::InvalidPacket(format!(
                        "{msg} | portal_url={} host={}:{}",
                        portal_hint.as_deref().unwrap_or("(fallback)"),
                        ep.host,
                        ep.port
                    ))
                })?;

            // Follow one 3xx redirect if login hit a redirecting portal/AC
            if (300..400).contains(&http_status) {
                if let Some(ref loc) = location {
                    let redirected_ep = parse_portal_url(Some(loc), creds.server_ip);
                    if redirected_ep.host != ep.host || redirected_ep.port != ep.port || !redirected_ep.ac_name.is_empty() {
                        ep = redirected_ep;
                        if let Ok((st2, loc2, txt2)) = self
                            .send_login_once(&ep, creds, &live_ip, &live_mac, Some(loc.as_str()))
                            .await
                        {
                            http_status = st2;
                            location = loc2;
                            text = txt2;
                        }
                    }
                }
            }

            let diag_ctx = format!(
                "wifi=[avail={} conn={} ssid={} state={} degraded={}] portal_url={} loc={} req=[http://{}:{}/eportal/?c=Portal&a=login ip={} mac={} ac={} pwd=***]",
                wifi_st.available,
                wifi_st.connected,
                if wifi_st.ssid.is_empty() { "-" } else { &wifi_st.ssid },
                if wifi_st.state.is_empty() { "-" } else { &wifi_st.state },
                wifi_st.degraded,
                portal_hint.as_deref().unwrap_or("(fallback)"),
                location.as_deref().unwrap_or("-"),
                ep.host,
                ep.port,
                live_ip,
                live_mac,
                if ep.ac_name.is_empty() { "-" } else { &ep.ac_name },
            );

            let snippet: String = text.replace(['\r', '\n'], " ").chars().take(300).collect();
            let obj = parse_jsonp_body(&text).map_err(|e| {
                ProtocolError::InvalidPacket(format!(
                    "{e} (HTTP {http_status}, body={snippet}) | {diag_ctx}"
                ))
            })?;

            let result = obj
                .get("result")
                .and_then(|v| v.as_str().map(str::to_string).or_else(|| Some(v.to_string())))
                .unwrap_or_default();
            let ret_code = obj
                .get("ret_code")
                .and_then(|v| v.as_str().map(str::to_string).or_else(|| Some(v.to_string())))
                .unwrap_or_default();
            let raw_msg = obj
                .get("msg")
                .and_then(|v| v.as_str())
                .unwrap_or_default();

            if result == "1" || result.eq_ignore_ascii_case("ok") || ret_code == "2" {
                self.last_endpoint = Some(ep);
                self.last_ip = Some(live_ip);
                self.last_mac = Some(live_mac);
                return Ok(LoginSessionInfo {
                    server_ip: creds.server_ip,
                    client_ip: creds.client_ip,
                    server_ipv6: creds.client_ipv6.map(|ip| ip.to_string()),
                    mode_label: "无线 ePortal".to_string(),
                });
            }

            if ret_code == "1" {
                return Err(ProtocolError::Rejected {
                    code: 1,
                    message: format!("账号或密码错误 (HTTP {http_status}) | {diag_ctx}"),
                });
            }

            let decoded = decode_b64_msg(raw_msg);
            let message = if decoded.is_empty() {
                format!("门户认证失败 (HTTP {http_status}, body={snippet}) | {diag_ctx}")
            } else {
                format!("{decoded} (HTTP {http_status}, body={snippet}) | {diag_ctx}")
            };
            Err(ProtocolError::InvalidPacket(message))
        })
    }

    fn keepalive_tick<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>> {
        Box::pin(async { Ok(()) })
    }

    fn logout<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>> {
        Box::pin(async move {
            let Some(ep) = self.last_endpoint.take() else {
                return Ok(());
            };
            let ip = self.last_ip.take().unwrap_or_default();
            let mac = self.last_mac.take().unwrap_or_default();
            let cb = format!(
                "dr{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(1000)
            );
            let base = format!("http://{}:{}/eportal/", ep.host, ep.port);
            if let Ok(mut url) = reqwest::Url::parse(&base) {
                url.query_pairs_mut()
                    .append_pair("c", "Portal")
                    .append_pair("a", "logout")
                    .append_pair("callback", &cb)
                    .append_pair("login_method", "1")
                    .append_pair("user_account", "drcom")
                    .append_pair("user_password", "123")
                    .append_pair("wlan_user_ip", &ip)
                    .append_pair("wlan_user_mac", &mac)
                    .append_pair("wlan_ac_name", &ep.ac_name)
                    .append_pair("jsVersion", "3.0");
                let _ = self.client.get(url).send().await;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::AuthMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_portal_url_extracts_host_port_and_acname() {
        let ep = parse_portal_url(
            Some("http://192.168.255.249:801/eportal/?wlanuserip=10.6.1.2&wlanacname=XSYU-AC&usermac=AABBCCDDEEFF"),
            Ipv4Addr::new(192, 168, 255, 249),
        );
        assert_eq!(ep.host, "192.168.255.249");
        assert_eq!(ep.port, 801);
        assert_eq!(ep.ac_name, "XSYU-AC");
        assert_eq!(ep.query_ip, "10.6.1.2");
        assert_eq!(ep.query_mac, "AABBCCDDEEFF");
    }

    #[test]
    fn sniff_portal_url_handles_js_and_meta_redirects() {
        let js_html = "<script>window.location.href='http://10.10.0.1:8080/eportal/index.jsp?wlanuserip=10.0.0.10&wlanacname=AC_WLAN';</script>";
        assert_eq!(
            sniff_portal_url_from_html(js_html).as_deref(),
            Some("http://10.10.0.1:8080/eportal/index.jsp?wlanuserip=10.0.0.10&wlanacname=AC_WLAN")
        );

        let meta_html = r#"<meta http-equiv="refresh" content="0;url=http://172.16.1.1/a79.htm">"#;
        assert_eq!(
            sniff_portal_url_from_html(meta_html).as_deref(),
            Some("http://172.16.1.1/a79.htm")
        );
    }

    #[test]
    fn build_login_url_has_single_portal_query_params() {
        let ep = PortalEndpoint {
            host: "10.10.0.1".to_string(),
            port: 801,
            ac_name: "AC_WLAN".to_string(),
            query_ip: String::new(),
            query_mac: String::new(),
        };
        let url = build_login_url(&ep, "20260001", "pw", "10.0.0.10", "AA-BB-CC-DD-EE-FF").unwrap();
        let s = url.as_str();
        assert_eq!(s.matches("c=Portal").count(), 1);
        assert_eq!(s.matches("a=login").count(), 1);
        assert!(s.contains("wlan_user_mac=AA-BB-CC-DD-EE-FF"));
    }

    #[test]
    fn parse_jsonp_body_error_has_no_duplicate_prefix() {
        let err = parse_jsonp_body("").unwrap_err();
        assert!(err.starts_with("ePortal 返回非 JSON 内容"));
        assert!(!err.contains("无效的协议报文"));
    }

    #[tokio::test]
    async fn eportal_login_and_logout_against_mock_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            for idx in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = match idx {
                    0 => "dr123({\"result\":\"1\",\"msg\":\"ok\"})",
                    1 => "dr124({\"result\":\"0\",\"ret_code\":\"1\",\"msg\":\"\"})",
                    _ => "dr125({\"result\":\"1\",\"msg\":\"logout\"})",
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut sess = EportalSession::new();
        let creds = LoginCredentials {
            username: "202600000001".to_string(),
            password: "pw".to_string(),
            server_ip: Ipv4Addr::new(127, 0, 0, 1),
            client_ip: Ipv4Addr::new(10, 6, 25, 21),
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            hostname: "TEST".to_string(),
            primary_dns: Ipv4Addr::new(114, 114, 114, 114),
            adapter_num: 0x02,
            ipv6_enabled: false,
            client_ipv6: None,
            auth_mode: AuthMode::Wireless,
            is_wifi_adapter: true,
            portal_url: Some(format!("http://127.0.0.1:{port}/eportal/?wlanacname=AC1")),
            wifi_ssid: None,
            if_index: 0,
        };

        let info = sess.login(&creds).await.unwrap();
        assert_eq!(info.mode_label, "无线 ePortal");

        let err = sess.login(&creds).await.unwrap_err();
        assert!(matches!(err, ProtocolError::Rejected { code: 1, .. }));

        sess.logout().await.unwrap();
        server.await.unwrap();
    }
}
