use super::super::{AuthProvider, BoxFuture, LoginCredentials, LoginSessionInfo, ProtocolError};
use super::packet::{
    build_alive_pkt1, build_alive_pkt2, build_challenge, build_login_330, build_logout_80,
    md5_a, parse_challenge, parse_login_reply, LoginPacketParams, DRCOM_PORT,
};
use rand::Rng;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET};

const RECV_TIMEOUT: Duration = Duration::from_secs(4);

fn bind_socket_to_interface(sock: &UdpSocket, if_index: u32) {
    if if_index == 0 {
        return;
    }
    // Windows IP_UNICAST_IF expects interface index in network byte order (big-endian).
    let if_idx_be = if_index.to_be();
    unsafe {
        setsockopt(
            sock.as_raw_socket() as SOCKET,
            IPPROTO_IP as i32,
            IP_UNICAST_IF as i32,
            (&if_idx_be as *const u32) as *const u8,
            std::mem::size_of::<u32>() as i32,
        );
    }
}

pub struct Drcom0xSession {
    socket: Option<UdpSocket>,
    server_addr: Option<SocketAddr>,
    creds: Option<LoginCredentials>,
    salt: [u8; 4],
    md5a: [u8; 16],
    auth_info: [u8; 16],
    tail: [u8; 4],
    seq: u16,
    alive_counter: u8,
    alive_ran: [u8; 2],
    tick_count: u64,
}

impl Default for Drcom0xSession {
    fn default() -> Self {
        Self::new()
    }
}

impl Drcom0xSession {
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        Self {
            socket: None,
            server_addr: None,
            creds: None,
            salt: [0; 4],
            md5a: [0; 16],
            auth_info: [0; 16],
            tail: [0; 4],
            seq: rng.gen_range(0x0100..0x7fff),
            alive_counter: 0,
            alive_ran: [rng.gen(), rng.gen()],
            tick_count: 0,
        }
    }

    fn drain_rx(&self) {
        let Some(sock) = self.socket.as_ref() else {
            return;
        };
        let mut trash = [0u8; 2048];
        while sock.try_recv_from(&mut trash).is_ok() {}
    }

    async fn send_recv_expect(
        &self,
        payload: &[u8],
        expected_opcodes: &[u8],
        stage: &'static str,
    ) -> Result<Vec<u8>, ProtocolError> {
        let sock = self.socket.as_ref().ok_or(ProtocolError::NotLoggedIn)?;
        let addr = self.server_addr.ok_or(ProtocolError::NotLoggedIn)?;
        self.drain_rx();
        sock.send_to(payload, addr).await?;

        let deadline = Instant::now() + RECV_TIMEOUT;
        let mut buf = vec![0u8; 2048];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ProtocolError::TimeoutStage(stage));
            }
            let (n, _) = timeout(remaining, sock.recv_from(&mut buf))
                .await
                .map_err(|_| ProtocolError::TimeoutStage(stage))??;
            if n > 0 && expected_opcodes.contains(&buf[0]) {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }

    fn reset_socket(&mut self) {
        self.socket = None;
        self.server_addr = None;
        self.creds = None;
        self.tail = [0; 4];
        self.alive_counter = 0;
        self.tick_count = 0;
    }

    async fn challenge_ipv6(seq: u16, server_ipv6: Ipv6Addr) -> Result<Ipv6Addr, ProtocolError> {
        let bind_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, DRCOM_PORT, 0, 0));
        let sock = match UdpSocket::bind(bind_v6).await {
            Ok(s) => s,
            Err(_) => {
                let any_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
                UdpSocket::bind(any_v6).await?
            }
        };
        let target = SocketAddr::V6(SocketAddrV6::new(server_ipv6, DRCOM_PORT, 0, 0));
        let req = build_challenge(seq, 0x02, 0x31);
        sock.send_to(&req, target).await?;

        let mut buf = vec![0u8; 512];
        let (n, _) = timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .map_err(|_| ProtocolError::Timeout)??;
        let reply = parse_challenge(&buf[..n])?;
        reply
            .client_ipv6
            .ok_or_else(|| ProtocolError::InvalidPacket("IPv6 挑战应答未包含客户端 IPv6".into()))
    }
}

impl AuthProvider for Drcom0xSession {
    fn name(&self) -> &'static str {
        "Dr.COM 0x (有线原生)"
    }

    fn login<'a>(
        &'a mut self,
        creds: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
        Box::pin(async move {
            self.reset_socket();

            let bind_ip = if creds.client_ip.is_unspecified() {
                Ipv4Addr::UNSPECIFIED
            } else {
                creds.client_ip
            };
            let bind_addr = SocketAddr::V4(SocketAddrV4::new(bind_ip, DRCOM_PORT));
            let sock = match UdpSocket::bind(bind_addr).await {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    return Err(ProtocolError::PortInUse(DRCOM_PORT));
                }
                Err(e) => return Err(ProtocolError::Io(e)),
            };
            bind_socket_to_interface(&sock, creds.if_index);

            let server_addr = SocketAddr::V4(SocketAddrV4::new(creds.server_ip, DRCOM_PORT));
            self.socket = Some(sock);
            self.server_addr = Some(server_addr);

            // 1. Challenge (0x01 -> 0x02)
            self.seq = self.seq.wrapping_add(1);
            let chal_req = build_challenge(self.seq, 0x05, 0x31);
            let chal_raw = match self
                .send_recv_expect(&chal_req, &[0x02], "挑战握手 (0x01)")
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };
            let chal = match parse_challenge(&chal_raw) {
                Ok(c) => c,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };
            self.salt = chal.salt;

            // 1.5 Optional IPv6 challenge ([07] -> [08]) to discover/bind client global IPv6
            let mut client_ipv6 = if creds.ipv6_enabled {
                creds.client_ipv6
            } else {
                None
            };
            if creds.ipv6_enabled {
                if let Some(srv_v6) = chal.server_ipv6 {
                    if let Ok(discovered) = Self::challenge_ipv6(self.seq, srv_v6).await {
                        client_ipv6 = Some(discovered);
                    }
                }
            }

            // 2. Full Dr.COM 6.0 03 01 login (with optional 0x80 0x10 + 16B IPv6)
            let params = LoginPacketParams {
                salt: self.salt,
                username: &creds.username,
                password: &creds.password,
                client_ip: creds.client_ip,
                mac: creds.mac,
                adapter_num: creds.adapter_num,
                hostname: &creds.hostname,
                primary_dns: creds.primary_dns,
                dhcp_server: Ipv4Addr::UNSPECIFIED,
                secondary_dns: Ipv4Addr::UNSPECIFIED,
                client_ipv6,
            };
            let login_pkt = build_login_330(&params);
            let login_raw = match self
                .send_recv_expect(&login_pkt, &[0x04, 0x05], "登录认证 (03 01)")
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };
            let ack = match parse_login_reply(&login_raw) {
                Ok(a) => a,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };

            self.md5a = md5_a([0x03, 0x01], self.salt, &creds.password);
            self.auth_info = ack.auth_info;
            self.creds = Some(creds.clone());
            self.alive_counter = 0;
            self.tick_count = 0;

            Ok(LoginSessionInfo {
                server_ip: creds.server_ip,
                client_ip: creds.client_ip,
                server_ipv6: client_ipv6
                    .or(chal.server_ipv6)
                    .map(|ip| ip.to_string()),
                mode_label: "有线 0x 双栈".to_string(),
            })
        })
    }

    fn keepalive_tick<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>> {
        Box::pin(async move {
            let creds = self.creds.as_ref().ok_or(ProtocolError::NotLoggedIn)?.clone();

            // Send 0xff alive_pkt1 and filter for 0x07 reply
            let time_seq = (self.seq.wrapping_add(self.tick_count as u16)) & 0xffff;
            let pkt1 = build_alive_pkt1(self.md5a, self.auth_info, time_seq);
            let r1 = self
                .send_recv_expect(&pkt1, &[0x07], "心跳保活 (0xff)")
                .await?;
            if r1.len() >= 12 && r1[8..12] != [0, 0, 0, 0] {
                self.tail.copy_from_slice(&r1[8..12]);
            }

            // Send 40B alive_pkt2 pair: type 1 followed by type 3
            for kind in [1u8, 3u8] {
                self.alive_counter = self.alive_counter.wrapping_add(1);
                let pkt2 = build_alive_pkt2(
                    self.alive_counter,
                    kind,
                    self.alive_ran,
                    self.tail,
                    creds.client_ip,
                );
                let reply = self
                    .send_recv_expect(&pkt2, &[0x07], "心跳保活 (0x07)")
                    .await?;
                if reply.len() >= 20 {
                    self.tail.copy_from_slice(&reply[16..20]);
                }
            }

            self.tick_count += 1;
            Ok(())
        })
    }

    fn logout<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>> {
        Box::pin(async move {
            let Some(creds) = self.creds.clone() else {
                self.reset_socket();
                return Ok(());
            };

            self.seq = self.seq.wrapping_add(1);
            let chal_req = build_challenge(self.seq, 0x04, 0x31);
            let chal_raw = match self
                .send_recv_expect(&chal_req, &[0x02], "注销请求 (06 01)")
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };
            let chal = match parse_challenge(&chal_raw) {
                Ok(c) => c,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };

            let logout_pkt = build_logout_80(
                chal.salt,
                &creds.username,
                &creds.password,
                creds.mac,
                self.auth_info,
            );
            let reply = match self
                .send_recv_expect(&logout_pkt, &[0x04, 0x05], "注销请求 (06 01)")
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.reset_socket();
                    return Err(e);
                }
            };

            self.reset_socket();
            if reply[0] == 0x04 {
                Ok(())
            } else {
                let code = reply.get(4).copied().unwrap_or(0);
                Err(ProtocolError::Rejected {
                    code,
                    message: format!("注销被服务器拒绝 (0x{code:02x})"),
                })
            }
        })
    }

    fn release_local(&mut self) {
        self.reset_socket();
    }
}
